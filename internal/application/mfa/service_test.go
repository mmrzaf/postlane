package mfa

import (
	"context"
	"encoding/base32"
	"errors"
	"testing"
	"time"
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
func (r *mfaRepoFake) Enable(_ context.Context, _, _ string, hashes [][]byte, now time.Time) error {
	r.record.Enabled = true
	r.record.EnabledAt = &now
	r.record.RecoveryLeft = len(hashes)
	r.recovery = hashes
	return nil
}
func (r *mfaRepoFake) Disable(context.Context, string) error {
	r.record = Record{}
	r.recovery = nil
	return nil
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

func TestSetupVerifyAndRecovery(t *testing.T) {
	repo := &mfaRepoFake{}
	s, err := NewService(repo, mfaProtectorFake{}, "Postlane")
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
	ok, err := s.Verify(context.Background(), "a1", code)
	if err != nil || !ok {
		t.Fatalf("verify=%v err=%v", ok, err)
	}
	ok, err = s.Verify(context.Background(), "a1", recovery[0])
	if err != nil || !ok {
		t.Fatalf("recovery verify=%v err=%v", ok, err)
	}
	ok, _ = s.Verify(context.Background(), "a1", recovery[0])
	if ok {
		t.Fatal("recovery code was reusable")
	}
}

func TestTOTPWindow(t *testing.T) {
	secret := []byte("12345678901234567890")
	at := time.Unix(59, 0).UTC()
	code := totpCode(secret, uint64(at.Unix()/30))
	if !verifyTOTP(secret, code, at.Add(30*time.Second)) {
		t.Fatal("expected adjacent-window code to verify")
	}
	if verifyTOTP(secret, code, at.Add(90*time.Second)) {
		t.Fatal("code verified outside allowed window")
	}
}
