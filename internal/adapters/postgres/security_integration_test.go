//go:build integration

package postgres

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	appauth "postlane/internal/application/auth"
	"postlane/internal/application/mfa"
	"postlane/internal/application/submission"
	domainidentity "postlane/internal/domain/identity"
	"postlane/internal/platform/config"
	"postlane/internal/platform/database"
)

func openSecurityTestPool(t *testing.T) (*pgxpool.Pool, context.Context) {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Fatal("TEST_DATABASE_URL is required for integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	pool, err := database.Open(ctx, config.DatabaseConfig{URL: url, MaxConns: 8, MaxConnLifetime: time.Hour, MaxConnIdleTime: 10 * time.Minute, HealthCheckPeriod: time.Minute}, logger)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := database.NewMigrator(logger).Apply(ctx, pool); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return pool, ctx
}

func newSecurityTestAccount(t *testing.T, ctx context.Context, pool *pgxpool.Pool) (id, passwordHash string) {
	t.Helper()
	suffix := make([]byte, 6)
	_, _ = rand.Read(suffix)
	passwordHash = "hash-" + hex.EncodeToString(suffix) + "-0123456789"
	if err := pool.QueryRow(ctx, `
		INSERT INTO accounts (username, display_name, password_hash)
		VALUES ($1, 'Test', $2) RETURNING id::text
	`, "sec-"+hex.EncodeToString(suffix), passwordHash).Scan(&id); err != nil {
		t.Fatalf("insert account: %v", err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM accounts WHERE id = $1::uuid`, id) })
	return id, passwordHash
}

func newSecurityTestSession(accountID string) appauth.SessionRecord {
	token := make([]byte, 32)
	_, _ = rand.Read(token)
	now := time.Now().UTC()
	return appauth.SessionRecord{
		Account:   domainidentity.Account{ID: accountID},
		TokenHash: token, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour),
	}
}

func secret(seed byte) []byte {
	b := make([]byte, 40)
	for i := range b {
		b[i] = seed
	}
	return b
}

// waitForLockWaiter blocks until some backend is waiting on a heavyweight
// lock, which is deterministic evidence that the goroutine under test has
// reached the contended statement.
func waitForLockWaiter(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var waiting bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND datname = current_database())`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("no backend ever waited on the account lock")
}

// A login that verified a password before MFA was enabled, then blocks on the
// account row lock, must not create a password-only session once MFA commits.
func TestCreateSessionRejectsMFAEnabledWhileWaitingForLock(t *testing.T) {
	pool, ctx := openSecurityTestPool(t)
	accountID, hash := newSecurityTestAccount(t, ctx, pool)
	mfaRepo := NewMFARepository(pool)
	if err := mfaRepo.SavePending(ctx, accountID, secret(1), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}

	enableTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = enableTx.Rollback(ctx) }()
	if err := lockAccountTx(ctx, enableTx, accountID); err != nil {
		t.Fatal(err)
	}

	result := make(chan error, 1)
	go func() {
		result <- NewSessionRepository(pool).CreateSession(ctx, newSecurityTestSession(accountID), hash, false)
	}()
	waitForLockWaiter(t, ctx, pool)

	if _, err := enableTx.Exec(ctx, `UPDATE account_mfa SET enabled_at = now() WHERE account_id = $1::uuid`, accountID); err != nil {
		t.Fatal(err)
	}
	if err := enableTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, appauth.ErrInvalidCredentials) {
		t.Fatalf("CreateSession() error = %v, want ErrInvalidCredentials", err)
	}
	var sessions int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM web_sessions WHERE account_id = $1::uuid`, accountID).Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("sessions = %d, err = %v; want none", sessions, err)
	}
}

func TestMFAEnableRequiresTheVerifiedSecret(t *testing.T) {
	pool, ctx := openSecurityTestPool(t)
	accountID, _ := newSecurityTestAccount(t, ctx, pool)
	repo := NewMFARepository(pool)
	now := time.Now().UTC()
	if err := repo.SavePending(ctx, accountID, secret(1), now); err != nil {
		t.Fatal(err)
	}
	// Setup is restarted after the user's code was verified against secret 1.
	if err := repo.SavePending(ctx, accountID, secret(2), now); err != nil {
		t.Fatal(err)
	}
	if err := repo.Enable(ctx, accountID, "", secret(1), 0, [][]byte{make([]byte, 32)}, now); !errors.Is(err, mfa.ErrSetupChanged) {
		t.Fatalf("Enable() error = %v, want ErrSetupChanged", err)
	}
	record, err := repo.Find(ctx, accountID)
	if err != nil || record.Enabled {
		t.Fatalf("record = %+v, err = %v; MFA must remain pending", record, err)
	}
}

func TestMFADisableRevokesSessionsAtomically(t *testing.T) {
	pool, ctx := openSecurityTestPool(t)
	accountID, hash := newSecurityTestAccount(t, ctx, pool)
	repo := NewMFARepository(pool)
	now := time.Now().UTC()
	if err := repo.SavePending(ctx, accountID, secret(1), now); err != nil {
		t.Fatal(err)
	}
	if err := repo.Enable(ctx, accountID, "", secret(1), 0, [][]byte{make([]byte, 32)}, now); err != nil {
		t.Fatal(err)
	}
	if err := NewSessionRepository(pool).CreateSession(ctx, newSecurityTestSession(accountID), hash, true); err != nil {
		t.Fatal(err)
	}
	if err := repo.Disable(ctx, accountID, now); err != nil {
		t.Fatal(err)
	}
	var active, mfaRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM web_sessions WHERE account_id = $1::uuid AND revoked_at IS NULL`, accountID).Scan(&active); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM account_mfa WHERE account_id = $1::uuid`, accountID).Scan(&mfaRows); err != nil {
		t.Fatal(err)
	}
	if active != 0 || mfaRows != 0 {
		t.Fatalf("active sessions = %d, mfa rows = %d; want 0, 0", active, mfaRows)
	}
}

func TestSubmissionRejectsStaleProtocolCredential(t *testing.T) {
	pool, ctx := openSecurityTestPool(t)
	accountID, hash := newSecurityTestAccount(t, ctx, pool)
	var addressID string
	if err := pool.QueryRow(ctx, `INSERT INTO addresses (local_part) VALUES ($1) RETURNING id::text`, "sender-"+accountID[:8]).Scan(&addressID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM addresses WHERE id = $1::uuid`, addressID) })
	if _, err := pool.Exec(ctx, `INSERT INTO account_addresses (account_id, address_id, can_send, can_receive) VALUES ($1::uuid, $2::uuid, TRUE, TRUE)`, accountID, addressID); err != nil {
		t.Fatal(err)
	}
	validate := func(version int64) error {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		return validateOutboundStateTx(ctx, tx, submission.StoredMessage{
			SubmitterAccountID: accountID, SubmitterCredentialVersion: &version, SenderAddressID: addressID,
		})
	}

	if err := validate(0); err != nil {
		t.Fatalf("current credential rejected: %v", err)
	}
	// A hash upgrade is maintenance, not a credential change.
	if _, err := pool.Exec(ctx, `UPDATE accounts SET password_hash = $2 WHERE id = $1::uuid`, accountID, hash+"-upgraded"); err != nil {
		t.Fatal(err)
	}
	if err := validate(0); err != nil {
		t.Fatalf("session killed by a hash upgrade: %v", err)
	}
	if err := NewIdentityRepository(pool).UpdatePasswordHashAndRevokeSessions(ctx, mustUsername(t, ctx, pool, accountID), hash+"-reset-0123456789"); err != nil {
		t.Fatal(err)
	}
	if err := validate(0); !errors.Is(err, submission.ErrCredentialRevoked) {
		t.Fatalf("after password reset: error = %v, want ErrCredentialRevoked", err)
	}
	if err := validate(1); err != nil {
		t.Fatalf("session that re-authenticated after reset rejected: %v", err)
	}
	repo := NewMFARepository(pool)
	now := time.Now().UTC()
	if err := repo.SavePending(ctx, accountID, secret(1), now); err != nil {
		t.Fatal(err)
	}
	if err := repo.Enable(ctx, accountID, "", secret(1), 0, [][]byte{make([]byte, 32)}, now); err != nil {
		t.Fatal(err)
	}
	if err := validate(2); !errors.Is(err, submission.ErrCredentialRevoked) {
		t.Fatalf("after MFA enablement: error = %v, want ErrCredentialRevoked", err)
	}
}

func mustUsername(t *testing.T, ctx context.Context, pool *pgxpool.Pool, accountID string) string {
	t.Helper()
	var username string
	if err := pool.QueryRow(ctx, `SELECT username FROM accounts WHERE id = $1::uuid`, accountID).Scan(&username); err != nil {
		t.Fatal(err)
	}
	return username
}

func TestAcceptTOTPStepIsSingleUse(t *testing.T) {
	pool, ctx := openSecurityTestPool(t)
	accountID, _ := newSecurityTestAccount(t, ctx, pool)
	repo := NewMFARepository(pool)
	now := time.Now().UTC()
	if err := repo.SavePending(ctx, accountID, secret(1), now); err != nil {
		t.Fatal(err)
	}
	if err := repo.Enable(ctx, accountID, "", secret(1), 0, [][]byte{make([]byte, 32)}, now); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		step int64
		want bool
	}{{100, true}, {100, false}, {99, false}, {101, true}} {
		got, err := repo.AcceptTOTPStep(ctx, accountID, tc.step)
		if err != nil || got != tc.want {
			t.Fatalf("AcceptTOTPStep(%d) = %v, %v; want %v", tc.step, got, err, tc.want)
		}
	}
}

// BCC visibility follows who submitted the message, not which folder a copy
// currently sits in.
func TestBCCVisibilityFollowsSubmitterOwnership(t *testing.T) {
	pool, ctx := openSecurityTestPool(t)
	senderID, _ := newSecurityTestAccount(t, ctx, pool)
	otherID, _ := newSecurityTestAccount(t, ctx, pool)
	var messageID string
	if err := pool.QueryRow(ctx, `
		INSERT INTO messages (trace_id, direction, raw_message, size_bytes, storage_bytes, submitted_by_account_id)
		VALUES ($1, 'outbound', '\x41', 1, 1, $2::uuid) RETURNING id::text
	`, "bcc-"+senderID, senderID).Scan(&messageID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM messages WHERE id = $1::uuid`, messageID) })
	for _, r := range [][2]string{{"to", "to@example.net"}, {"bcc", "hidden@example.net"}} {
		if _, err := pool.Exec(ctx, `INSERT INTO message_recipients (message_id, recipient_type, address) VALUES ($1::uuid, $2, $3)`, messageID, r[0], r[1]); err != nil {
			t.Fatal(err)
		}
	}
	mailboxIDs := map[string]string{}
	for account, folder := range map[string]string{senderID: "archive", otherID: "inbox"} {
		var id string
		if err := pool.QueryRow(ctx, `INSERT INTO mailbox_messages (account_id, message_id, folder) VALUES ($1::uuid, $2::uuid, $3) RETURNING id::text`, account, messageID, folder).Scan(&id); err != nil {
			t.Fatal(err)
		}
		mailboxIDs[account] = id
	}

	repo := NewMailboxRepository(pool)
	countBCC := func(account string) int {
		detail, err := repo.GetMessage(ctx, account, mailboxIDs[account])
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, r := range detail.Recipients {
			if r.Type == "bcc" {
				n++
			}
		}
		return n
	}
	if got := countBCC(senderID); got != 1 {
		t.Fatalf("submitter sees %d BCC recipients from the archive folder, want 1", got)
	}
	if got := countBCC(otherID); got != 0 {
		t.Fatalf("another account sees %d BCC recipients, want 0", got)
	}
}

func TestReplaceRecoveryCodesRetiresTheOldSet(t *testing.T) {
	pool, ctx := openSecurityTestPool(t)
	accountID, _ := newSecurityTestAccount(t, ctx, pool)
	repo := NewMFARepository(pool)
	now := time.Now().UTC()
	oldCode, newCode := bytes32(1), bytes32(2)

	if err := repo.ReplaceRecoveryCodes(ctx, accountID, [][]byte{newCode}, now); !errors.Is(err, mfa.ErrNotEnabled) {
		t.Fatalf("replace without MFA = %v, want ErrNotEnabled", err)
	}
	if err := repo.SavePending(ctx, accountID, secret(1), now); err != nil {
		t.Fatal(err)
	}
	if err := repo.Enable(ctx, accountID, "", secret(1), 0, [][]byte{oldCode}, now); err != nil {
		t.Fatal(err)
	}
	if err := repo.ReplaceRecoveryCodes(ctx, accountID, [][]byte{newCode}, now); err != nil {
		t.Fatal(err)
	}
	if used, err := repo.ConsumeRecoveryCode(ctx, accountID, oldCode, now); err != nil || used {
		t.Fatalf("old code after replace: used=%v err=%v", used, err)
	}
	if used, err := repo.ConsumeRecoveryCode(ctx, accountID, newCode, now); err != nil || !used {
		t.Fatalf("new code after replace: used=%v err=%v", used, err)
	}
}

func bytes32(seed byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = seed
	}
	return out
}

func TestUsingASessionRecordsWhen(t *testing.T) {
	pool, ctx := openSecurityTestPool(t)
	accountID, passwordHash := newSecurityTestAccount(t, ctx, pool)
	repo := NewSessionRepository(pool)
	session := newSecurityTestSession(accountID)
	if err := repo.CreateSession(ctx, session, passwordHash, false); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		after time.Duration
		seen  time.Duration
	}{{time.Minute, 0}, {10 * time.Minute, 10 * time.Minute}, {12 * time.Minute, 10 * time.Minute}} {
		if _, err := repo.FindSessionByTokenHash(ctx, session.TokenHash, session.CreatedAt.Add(step.after)); err != nil {
			t.Fatal(err)
		}
		var seen time.Time
		if err := pool.QueryRow(ctx, `SELECT last_seen_at FROM web_sessions WHERE token_hash = $1`, session.TokenHash).Scan(&seen); err != nil {
			t.Fatal(err)
		}
		if got := seen.Sub(session.CreatedAt).Round(time.Second); got != step.seen {
			t.Errorf("used after %s: last seen after %s, want %s", step.after, got, step.seen)
		}
	}
}
