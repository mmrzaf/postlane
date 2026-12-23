package mfa

import (
	"context"
	"encoding/base32"
	"errors"
	"testing"
	"time"

	"postlane/internal/application/abuse"
)

type mfaProtectorFake struct{}

func (mfaProtectorFake) Seal(v []byte) ([]byte, error) { return append([]byte("sealed:"), v...), nil }
func (mfaProtectorFake) Open(v []byte) ([]byte, error) {
	if len(v) < 7 {
		return nil, errors.New("bad seal")
	}
	return append([]byte(nil), v[7:]...), nil
}

type mfaRepoFake struct {
	record   Record
	recovery [][]byte
	lastStep int64
}

func (r *mfaRepoFake) Find(context.Context, string) (Record, error) {
	if len(r.record.EncryptedSecret) == 0 {
		return Record{}, ErrNotEnabled
	}
	return r.record, nil
}
func (r *mfaRepoFake) SavePending(_ context.Context, _ string, secret []byte, now time.Time) error {
	r.record = Record{EncryptedSecret: append([]byte(nil), secret...), CreatedAt: now}
	return nil
}
func (r *mfaRepoFake) Enable(_ context.Context, _, _ string, _ []byte, step int64, hashes [][]byte, now time.Time) error {
	r.lastStep = step
	r.record.Enabled = true
	r.record.EnabledAt = &now
	r.record.RecoveryLeft = len(hashes)
	r.recovery = hashes
	return nil
}
func (r *mfaRepoFake) Disable(context.Context, string, time.Time) error {
	r.record = Record{}
	r.recovery = nil
	return nil
}
func (r *mfaRepoFake) ReplaceRecoveryCodes(_ context.Context, _ string, hashes [][]byte, _ time.Time) error {
	if !r.record.Enabled {
		return ErrNotEnabled
	}
	r.recovery = hashes
	r.record.RecoveryLeft = len(hashes)
	return nil
}
func (r *mfaRepoFake) AcceptTOTPStep(_ context.Context, _ string, step int64) (bool, error) {
	if step <= r.lastStep {
		return false, nil
	}
	r.lastStep = step
	return true, nil
}
func (r *mfaRepoFake) ConsumeRecoveryCode(_ context.Context, _ string, hash []byte, _ time.Time) (bool, error) {
	for i, v := range r.recovery {
		if string(v) == string(hash) {
			r.recovery = append(r.recovery[:i], r.recovery[i+1:]...)
			r.record.RecoveryLeft = len(r.recovery)
			return true, nil
		}
	}
	return false, nil
}

func newGuesses(t *testing.T) *abuse.CredentialGate {
	t.Helper()
	gate, err := abuse.NewCredentialGate(abuse.CredentialOptions{
		SourceAttemptRate: 100, SourceAttemptWindow: time.Minute, AttemptRate: 100, AttemptWindow: time.Minute,
		FailureLimit: 5, FailureWindow: time.Hour, BlockDuration: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	return gate
}

func TestWrongCodesBlockTheAccountOnlyWhereTheyWereTried(t *testing.T) {
	ctx := context.Background()
	repo := &mfaRepoFake{}
	s, err := NewService(repo, mfaProtectorFake{}, newGuesses(t), "Postlane")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	secret := []byte("0123456789abcdefghij")
	repo.record = Record{EncryptedSecret: append([]byte("sealed:"), secret...), Enabled: true}
	hash := recoveryHash("AAAA-BBBB-CCCC-DDDD")
	repo.recovery = [][]byte{hash[:]}
	right := totpCode(secret, uint64(now.Unix()/30))

	for i := 1; i < 5; i++ {
		if ok, err := s.Verify(ctx, "a1", "sign-in 1", "000000"); ok || err != nil {
			t.Fatalf("wrong code %d: ok=%v err=%v", i, ok, err)
		}
	}
	if _, err := s.Verify(ctx, "a1", "sign-in 1", "000000"); !errors.Is(err, ErrTooManyCodes) {
		t.Fatalf("the last allowed wrong code: err=%v", err)
	}
	for _, code := range []string{right, "AAAA-BBBB-CCCC-DDDD"} {
		if _, err := s.Verify(ctx, "a1", "sign-in 1", code); !errors.Is(err, ErrTooManyCodes) {
			t.Fatalf("a right code during the block: err=%v", err)
		}
	}
	// The owner is not locked out of a signed-in session, nor of a sign-in with
	// a new password, and neither is another account.
	if ok, err := s.Verify(ctx, "a1", "settings", right); !ok || err != nil {
		t.Fatalf("settings: ok=%v err=%v", ok, err)
	}
	if ok, err := s.Verify(ctx, "a1", "sign-in 2", "AAAA-BBBB-CCCC-DDDD"); !ok || err != nil {
		t.Fatalf("after a password change: ok=%v err=%v", ok, err)
	}
	if ok, err := s.Verify(ctx, "a2", "sign-in 1", "000000"); ok || err != nil {
		t.Fatalf("another account: ok=%v err=%v", ok, err)
	}
}

func TestSetupVerifyAndRecovery(t *testing.T) {
	repo := &mfaRepoFake{}
	s, err := NewService(repo, mfaProtectorFake{}, newGuesses(t), "Postlane")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	setup, err := s.BeginSetup(context.Background(), "a1", "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil {
		t.Fatal(err)
	}
	code := totpCode(secret, uint64(now.Unix()/30))
	recovery, err := s.ConfirmSetup(context.Background(), "a1", "session-1", code)
	if err != nil {
		t.Fatal(err)
	}
	if len(recovery) != 10 {
		t.Fatalf("recovery=%d", len(recovery))
	}
	if ok, err := s.Verify(context.Background(), "a1", "sign-in", code); err != nil || ok {
		t.Fatalf("the code that confirmed setup was accepted again at login: ok=%v err=%v", ok, err)
	}
	next := totpCode(secret, uint64(now.Unix()/30)+1)
	ok, err := s.Verify(context.Background(), "a1", "sign-in", next)
	if err != nil || !ok {
		t.Fatalf("verify=%v err=%v", ok, err)
	}
	if ok, err := s.Verify(context.Background(), "a1", "sign-in", next); err != nil || ok {
		t.Fatalf("replayed TOTP code accepted: ok=%v err=%v", ok, err)
	}
	ok, err = s.Verify(context.Background(), "a1", "sign-in", recovery[0])
	if err != nil || !ok {
		t.Fatalf("recovery verify=%v err=%v", ok, err)
	}
	ok, _ = s.Verify(context.Background(), "a1", "sign-in", recovery[0])
	if ok {
		t.Fatal("recovery code was reusable")
	}

	fresh, err := s.RegenerateRecoveryCodes(context.Background(), "a1")
	if err != nil || len(fresh) != 10 {
		t.Fatalf("regenerate = %d codes, %v", len(fresh), err)
	}
	if ok, _ := s.Verify(context.Background(), "a1", "sign-in", recovery[1]); ok {
		t.Fatal("a code from the replaced set still works")
	}
	if ok, err := s.Verify(context.Background(), "a1", "sign-in", fresh[0]); err != nil || !ok {
		t.Fatalf("new recovery code rejected: ok=%v err=%v", ok, err)
	}
}

func TestRegenerateRecoveryCodesRequiresEnabledMFA(t *testing.T) {
	s, err := NewService(&mfaRepoFake{}, mfaProtectorFake{}, newGuesses(t), "Postlane")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegenerateRecoveryCodes(context.Background(), "a1"); !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("err = %v, want ErrNotEnabled", err)
	}
}

func TestTOTPWindow(t *testing.T) {
	secret := []byte("12345678901234567890")
	at := time.Unix(59, 0).UTC()
	code := totpCode(secret, uint64(at.Unix()/30))
	if _, ok := matchTOTP(secret, code, at.Add(30*time.Second)); !ok {
		t.Fatal("expected adjacent-window code to verify")
	}
	if _, ok := matchTOTP(secret, code, at.Add(90*time.Second)); ok {
		t.Fatal("code verified outside allowed window")
	}
}
