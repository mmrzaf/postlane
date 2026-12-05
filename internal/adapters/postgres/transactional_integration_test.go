//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"sync"
	"testing"
	"time"

	mailpostgres "postlane/internal/adapters/postgres"
	appauth "postlane/internal/application/auth"
	appdelivery "postlane/internal/application/delivery"
	appidentity "postlane/internal/application/identity"
	"postlane/internal/application/routing"
	appstorage "postlane/internal/application/storage"
	"postlane/internal/application/submission"
	domaindelivery "postlane/internal/domain/delivery"
	domainidentity "postlane/internal/domain/identity"
	"postlane/internal/platform/config"
	"postlane/internal/platform/database"
	mailmime "postlane/internal/platform/mime"
	"postlane/internal/platform/password"
)

// TestApplicationAccountTransactionalPath walks a business backend's OTP mail
// from SMTP AUTH with an application credential to the delivery queue.
func TestApplicationAccountTransactionalPath(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Fatal("TEST_DATABASE_URL is required for integration tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	pool, err := database.Open(ctx, config.DatabaseConfig{URL: url, MaxConns: 5, MaxConnLifetime: time.Hour, MaxConnIdleTime: time.Minute, HealthCheckPeriod: time.Minute}, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := database.NewMigrator(logger).Apply(ctx, pool); err != nil {
		t.Fatal(err)
	}
	truncateAll(t, ctx, pool)
	if _, err := pool.Exec(ctx, `TRUNCATE app_credentials, delivery_jobs CASCADE`); err != nil {
		t.Fatal(err)
	}

	params := password.DefaultPasswordParams()
	params.Iterations = 1
	hasher, err := password.NewPasswordHasher(params)
	if err != nil {
		t.Fatal(err)
	}
	identityRepo := mailpostgres.NewIdentityRepository(pool)
	identityService, err := appidentity.NewService(identityRepo, hasher, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	authService, err := appauth.NewService(identityRepo, mailpostgres.NewSessionRepository(pool), hasher, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	authService.WithAppCredentials(mailpostgres.NewAppCredentialRepository(pool))

	admin, _, err := identityService.BootstrapAdmin(ctx, appidentity.CreateAccountInput{
		Username: "admin", DisplayName: "Admin", Address: "admin@example.com", Password: "correct horse battery staple", Role: domainidentity.RoleAdmin,
	})
	if err != nil {
		t.Fatal(err)
	}
	app, _, err := identityService.CreateApplicationAccount(ctx, appidentity.CreateApplicationInput{
		Username: "billing", DisplayName: "Billing backend", Address: "noreply@example.com", MessageTTL: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("CreateApplicationAccount(): %v", err)
	}
	if app.Kind != domainidentity.KindApplication || app.MessageTTL != 10*time.Minute {
		t.Fatalf("app account = %+v", app)
	}
	if _, err := authService.Login(ctx, "billing", "anything-at-all-here", "", "ua", "127.0.0.1"); !errors.Is(err, appauth.ErrInvalidCredentials) {
		t.Fatalf("application account can sign in to webmail: %v", err)
	}
	credential, err := authService.CreateAppCredential(ctx, "billing", "invoice service")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := authService.AuthenticateProtocol(ctx, "billing", credential.Token)
	if err != nil {
		t.Fatalf("AuthenticateProtocol(): %v", err)
	}

	parser, _ := mailmime.NewParser(25 << 20)
	builder, _ := mailmime.NewBuilder("example.com")
	submissionRepo := mailpostgres.NewSubmissionRepository(pool, "example.com", appstorage.Limits{})
	router, err := routing.NewService(mailpostgres.NewInboundRepository(pool, appstorage.Limits{}), routing.Options{Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	submitter, err := submission.NewService(submissionRepo, submissionRepo, router, builder, parser, nil, submission.Options{Domain: "example.com", MaxBytes: 25 << 20, MaxRecipients: 100})
	if err != nil {
		t.Fatal(err)
	}
	raw := func(from, to string) []byte {
		return []byte("From: " + from + "\r\nTo: " + to + "\r\nSubject: Your code\r\nDate: Mon, 14 Aug 2026 12:00:00 +0000\r\n\r\n123456\r\n")
	}

	// An ordinary user's mail is queued first, then the OTP.
	if _, err := submitter.SubmitRaw(ctx, submission.RawInput{AccountID: admin.ID, EnvelopeSender: "admin@example.com", Recipients: []string{"customer@example.net"}, RawMessage: raw("admin@example.com", "customer@example.net")}); err != nil {
		t.Fatalf("admin SubmitRaw(): %v", err)
	}
	receipt, err := submitter.SubmitRaw(ctx, submission.RawInput{AccountID: app.ID, Application: true, MessageTTL: 10 * time.Minute, AppCredentialID: identity.AppCredentialID, EnvelopeSender: "noreply@example.com", Recipients: []string{"customer@example.net", "admin@example.com"}, RawMessage: raw("noreply@example.com", "customer@example.net, admin@example.com")})
	if err != nil {
		t.Fatalf("application SubmitRaw(): %v", err)
	}
	deliveries := mailpostgres.NewDeliveryRepository(pool, appstorage.Limits{})
	status, err := deliveries.MessageStatus(ctx, app.ID, receipt.TraceID)
	if err != nil {
		t.Fatalf("MessageStatus(): %v", err)
	}
	states := map[string]string{}
	for _, recipient := range status.Recipients {
		states[recipient.Address] = string(recipient.State)
	}
	if states["customer@example.net"] != "queued" || states["admin@example.com"] != "delivered_locally" || len(states) != 2 {
		t.Fatalf("recipient states = %v", states)
	}
	// Webmail double-submit: the same compose form sent twice is one message.
	compose := submission.ComposeInput{AccountID: admin.ID, From: "admin@example.com", To: []string{"double@example.net"}, Subject: "once", TextBody: "hello", SubmissionKey: "0123456789abcdef0123456789abcdef"}
	first, err := submitter.SubmitCompose(ctx, compose)
	if err != nil {
		t.Fatalf("first compose: %v", err)
	}
	second, err := submitter.SubmitCompose(ctx, compose)
	if err != nil || !second.Duplicate || second.TraceID != first.TraceID {
		t.Fatalf("second compose = %+v, %v; want duplicate of %s", second, err, first.TraceID)
	}
	var composeJobs int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM delivery_jobs WHERE recipient = 'double@example.net'`).Scan(&composeJobs); err != nil || composeJobs != 1 {
		t.Fatalf("compose jobs = %d, %v; want 1", composeJobs, err)
	}
	compose.TextBody = "edited after sending"
	if _, err := submitter.SubmitCompose(ctx, compose); !errors.Is(err, submission.ErrMessageIDReused) {
		t.Fatalf("edited resend of a used form = %v, want ErrMessageIDReused", err)
	}

	accounts, err := mailpostgres.NewIdentityRepository(pool).ListAccounts(ctx)
	if err != nil {
		t.Fatalf("ListAccounts(): %v", err)
	}
	var listedApp bool
	for _, account := range accounts {
		if account.ID == app.ID {
			listedApp = account.Kind == domainidentity.KindApplication && account.MessageTTL == 10*time.Minute
		}
	}
	if !listedApp {
		t.Fatalf("application account missing or wrong kind/ttl in ListAccounts: %+v", accounts)
	}
	summary, err := mailpostgres.NewOperationsRepository(pool).Summary(ctx, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatalf("Summary(): %v", err)
	}
	if summary.OldestDueTransactionalSeconds < 50 || summary.OldestDueStandardSeconds < 50 {
		t.Fatalf("oldest due transactional=%v standard=%v; want ~60s for both queued jobs", summary.OldestDueTransactionalSeconds, summary.OldestDueStandardSeconds)
	}
	if _, err := deliveries.MessageStatus(ctx, admin.ID, receipt.TraceID); !errors.Is(err, appdelivery.ErrMessageNotFound) {
		t.Fatalf("another account read the message status: %v", err)
	}

	var priority int
	var hasExpiry bool
	var ttl time.Duration
	if err := pool.QueryRow(ctx, `
		SELECT j.priority, j.expires_at IS NOT NULL, COALESCE(j.expires_at - j.created_at, interval '0')
		FROM delivery_jobs j JOIN messages m ON m.id = j.message_id WHERE m.submitted_by_account_id = $1::uuid
	`, app.ID).Scan(&priority, &hasExpiry, &ttl); err != nil {
		t.Fatal(err)
	}
	if priority != 0 || !hasExpiry || ttl < 9*time.Minute || ttl > 11*time.Minute {
		t.Fatalf("application job priority=%d expiry=%v ttl=%v", priority, hasExpiry, ttl)
	}
	if err := pool.QueryRow(ctx, `SELECT j.priority, j.expires_at IS NOT NULL FROM delivery_jobs j JOIN messages m ON m.id = j.message_id WHERE m.submitted_by_account_id = $1::uuid`, admin.ID).Scan(&priority, &hasExpiry); err != nil {
		t.Fatal(err)
	}
	if priority != 1 || hasExpiry {
		t.Fatalf("ordinary job priority=%d expiry=%v", priority, hasExpiry)
	}

	deliveryRepo := mailpostgres.NewDeliveryRepository(pool, appstorage.Limits{})
	claimed, err := deliveryRepo.ClaimDue(ctx, "w1", time.Now().UTC().Add(time.Second), 1, time.Minute)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("ClaimDue() = %v, %v", claimed, err)
	}
	var claimedSubmitter string
	if err := pool.QueryRow(ctx, `SELECT submitted_by_account_id::text FROM messages WHERE id = $1::uuid`, claimed[0].MessageID).Scan(&claimedSubmitter); err != nil {
		t.Fatal(err)
	}
	if claimedSubmitter != app.ID || claimed[0].ExpiresAt.IsZero() {
		t.Fatalf("transactional job was not claimed first (claimed submitter %s)", claimedSubmitter)
	}

	// The ordinary job stays queued; once the OTP's TTL passes nothing remains to expire for it,
	// but a second OTP left pending does expire, with no bounce.
	if _, err := submitter.SubmitRaw(ctx, submission.RawInput{AccountID: app.ID, Application: true, MessageTTL: 10 * time.Minute, AppCredentialID: identity.AppCredentialID, EnvelopeSender: "noreply@example.com", Recipients: []string{"late@example.net"}, RawMessage: raw("noreply@example.com", "late@example.net")}); err != nil {
		t.Fatal(err)
	}
	expired, err := deliveryRepo.ExpireDue(ctx, time.Now().UTC().Add(11*time.Minute))
	if err != nil || expired != 1 {
		t.Fatalf("ExpireDue() = %d, %v; want 1 (the admin job has no expiry, the other OTP is processing)", expired, err)
	}
	var system int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM messages WHERE direction = 'system'`).Scan(&system); err != nil || system != 0 {
		t.Fatalf("expiry generated %d bounce message(s), err=%v", system, err)
	}

	// A backend retrying after a timeout resends the same Message-ID. Eight
	// concurrent retries must produce exactly one queued message.
	withID := []byte("From: noreply@example.com\r\nTo: retry@example.net\r\nSubject: Your code\r\nMessage-ID: <otp-7731@example.com>\r\nDate: Mon, 14 Aug 2026 12:00:00 +0000\r\n\r\n123456\r\n")
	var wg sync.WaitGroup
	results := make([]submission.SubmitResult, 8)
	errs := make([]error, 8)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = submitter.SubmitRaw(ctx, submission.RawInput{AccountID: app.ID, Application: true, MessageTTL: 10 * time.Minute, AppCredentialID: identity.AppCredentialID, EnvelopeSender: "noreply@example.com", Recipients: []string{"retry@example.net"}, RawMessage: withID})
		}()
	}
	wg.Wait()
	duplicates := 0
	for i := range results {
		if errs[i] != nil {
			t.Fatalf("retry %d: %v", i, errs[i])
		}
		if results[i].TraceID != results[0].TraceID {
			t.Fatalf("retries returned different receipts: %q vs %q", results[i].TraceID, results[0].TraceID)
		}
		if results[i].Duplicate {
			duplicates++
		}
	}
	var queued int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM delivery_jobs WHERE recipient = 'retry@example.net'`).Scan(&queued); err != nil || queued != 1 || duplicates != 7 {
		t.Fatalf("queued=%d duplicates=%d err=%v; want 1 queued and 7 duplicate receipts", queued, duplicates, err)
	}

	// The same Message-ID on a different message must fail loudly: answering
	// "queued" would drop a new one-time code.
	var jobsBefore int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM delivery_jobs`).Scan(&jobsBefore); err != nil {
		t.Fatal(err)
	}
	for name, input := range map[string]submission.RawInput{
		"different recipient": {AccountID: app.ID, Application: true, MessageTTL: 10 * time.Minute, AppCredentialID: identity.AppCredentialID, EnvelopeSender: "noreply@example.com", Recipients: []string{"other@example.net"}, RawMessage: withID},
		"different body":      {AccountID: app.ID, Application: true, MessageTTL: 10 * time.Minute, AppCredentialID: identity.AppCredentialID, EnvelopeSender: "noreply@example.com", Recipients: []string{"retry@example.net"}, RawMessage: append(append([]byte(nil), withID...), []byte("changed\r\n")...)},
	} {
		got, err := submitter.SubmitRaw(ctx, input)
		if !errors.Is(err, submission.ErrMessageIDReused) || got.Duplicate {
			t.Fatalf("%s: result=%+v err=%v; want ErrMessageIDReused", name, got, err)
		}
	}
	var jobsAfter int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM delivery_jobs`).Scan(&jobsAfter); err != nil || jobsAfter != jobsBefore {
		t.Fatalf("jobs before=%d after=%d err=%v; a refused submission must queue nothing", jobsBefore, jobsAfter, err)
	}
	byMessageID, err := deliveries.MessageStatusByMessageID(ctx, app.ID, "<otp-7731@example.com>")
	if err != nil || byMessageID.TraceID != results[0].TraceID {
		t.Fatalf("lookup by Message-ID = %+v, %v; want trace %s", byMessageID, err, results[0].TraceID)
	}
	if _, err := deliveries.MessageStatusByMessageID(ctx, admin.ID, "<otp-7731@example.com>"); !errors.Is(err, appdelivery.ErrMessageNotFound) {
		t.Fatalf("another account found the message by Message-ID: %v", err)
	}
	// Retention removes terminal jobs; the status must then say "unknown", not
	// claim local delivery.
	if _, err := pool.Exec(ctx, `DELETE FROM delivery_jobs WHERE recipient = 'retry@example.net'`); err != nil {
		t.Fatal(err)
	}
	purged, err := deliveries.MessageStatusByMessageID(ctx, app.ID, "<otp-7731@example.com>")
	if err != nil || len(purged.Recipients) != 1 || purged.Recipients[0].State != appdelivery.StateUnknown {
		t.Fatalf("purged status = %+v, %v; want one unknown recipient", purged, err)
	}

	// An application account has no mailbox anyone reads: no Sent copy, no
	// quota use, and a permanent failure produces no bounce for it.
	var appMailboxRows, appUsageRows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mailbox_messages WHERE account_id = $1::uuid`, app.ID).Scan(&appMailboxRows); err != nil || appMailboxRows != 0 {
		t.Fatalf("application account has %d mailbox rows, %v; want none", appMailboxRows, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mailbox_usage WHERE account_id = $1::uuid AND logical_bytes > 0`, app.ID).Scan(&appUsageRows); err != nil || appUsageRows != 0 {
		t.Fatalf("application account was charged mailbox quota: %d, %v", appUsageRows, err)
	}
	// claimed[0] is the OTP job a worker took earlier in this test.
	var failedJob bool
	for _, job := range claimed {
		if job.MessageID != receipt.MessageID {
			continue
		}
		loaded, err := deliveries.LoadMessage(ctx, job.MessageID)
		if err != nil || !loaded.SuppressBounce {
			t.Fatalf("LoadMessage() = %+v, %v; want SuppressBounce for an application submitter", loaded, err)
		}
		if err := deliveries.FinishFailed(ctx, job, domaindelivery.Result{Outcome: domaindelivery.OutcomePermanent, SMTPCode: 550, Response: "no such user"}, time.Now().UTC()); err != nil {
			t.Fatalf("FinishFailed(): %v", err)
		}
		failedJob = true
	}
	var bounces int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM messages WHERE direction = 'system'`).Scan(&bounces); err != nil || !failedJob || bounces != 0 {
		t.Fatalf("failed=%v bounces=%d, %v; want a failed job and no bounce for an application account", failedJob, bounces, err)
	}
	if failed, err := deliveries.MessageStatus(ctx, app.ID, receipt.TraceID); err != nil || failed.Recipients[0].State != appdelivery.StateFailed && failed.Recipients[1].State != appdelivery.StateFailed {
		t.Fatalf("status after failure = %+v, %v", failed, err)
	}

	// Revocation ends the session's authority at its next message.
	if err := authService.RevokeAppCredential(ctx, "billing", credential.KeyID); err != nil {
		t.Fatal(err)
	}
	_, err = submitter.SubmitRaw(ctx, submission.RawInput{AccountID: app.ID, Application: true, MessageTTL: 10 * time.Minute, AppCredentialID: identity.AppCredentialID, EnvelopeSender: "noreply@example.com", Recipients: []string{"customer@example.net"}, RawMessage: raw("noreply@example.com", "customer@example.net")})
	if !errors.Is(err, submission.ErrCredentialRevoked) {
		t.Fatalf("SubmitRaw() after revocation error = %v, want ErrCredentialRevoked", err)
	}
	if _, err := authService.AuthenticateProtocol(ctx, "billing", credential.Token); !errors.Is(err, appauth.ErrInvalidCredentials) {
		t.Fatalf("revoked credential still authenticates: %v", err)
	}
}
