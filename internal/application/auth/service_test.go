package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	domainidentity "postlane/internal/domain/identity"
)

type fakePasswordVerifier struct{}

func (fakePasswordVerifier) Hash(password string) (string, error) { return "hash:" + password, nil }
func (fakePasswordVerifier) Compare(password, encoded string) (bool, error) {
	return encoded == "hash:"+password, nil
}
func (fakePasswordVerifier) NeedsRehash(string) bool { return false }

type authRepo struct {
	credentials map[string]domainidentity.Credentials
	sessions    map[string]SessionRecord
}

func (r *authRepo) FindCredentialsByUsername(_ context.Context, username string) (domainidentity.Credentials, error) {
	value, ok := r.credentials[username]
	if !ok {
		return domainidentity.Credentials{}, domainidentity.ErrAccountNotFound
	}
	return value, nil
}
func (r *authRepo) UpdatePasswordHash(_ context.Context, username, hash string) error {
	value, ok := r.credentials[username]
	if !ok {
		return domainidentity.ErrAccountNotFound
	}
	value.PasswordHash = hash
	r.credentials[username] = value
	return nil
}
func (r *authRepo) CreateSession(_ context.Context, session SessionRecord) error {
	r.sessions[string(session.TokenHash)] = session
	return nil
}
func (r *authRepo) FindSessionByTokenHash(_ context.Context, hash []byte, now time.Time) (SessionRecord, error) {
	value, ok := r.sessions[string(hash)]
	if !ok || !value.ExpiresAt.After(now) {
		return SessionRecord{}, ErrSessionNotFound
	}
	return value, nil
}
func (r *authRepo) RevokeSessionByTokenHash(_ context.Context, hash []byte) error {
	if _, ok := r.sessions[string(hash)]; !ok {
		return ErrSessionNotFound
	}
	delete(r.sessions, string(hash))
	return nil
}
func (r *authRepo) RevokeSessionsByAccountID(_ context.Context, accountID string) error {
	for key, session := range r.sessions {
		if session.Account.ID == accountID {
			delete(r.sessions, key)
		}
	}
	return nil
}
func (r *authRepo) DeleteExpiredSessions(_ context.Context, _ time.Time) error { return nil }

func TestLoginSessionLifecycle(t *testing.T) {
	t.Parallel()
	account := domainidentity.Account{ID: "acc-1", Username: "alice", DisplayName: "Alice", Role: domainidentity.RoleUser, Status: domainidentity.StatusActive}
	repo := &authRepo{credentials: map[string]domainidentity.Credentials{"alice": {Account: account, PasswordHash: "hash:correct-password"}}, sessions: map[string]SessionRecord{}}
	service, err := NewService(repo, repo, fakePasswordVerifier{}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC) }

	result, err := service.Login(context.Background(), "Alice", "correct-password", "test", "127.0.0.1")
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if result.Account.ID != account.ID || result.SessionToken == "" {
		t.Fatalf("unexpected login result: %#v", result)
	}

	session, err := service.Session(context.Background(), result.SessionToken)
	if err != nil {
		t.Fatalf("Session() error = %v", err)
	}
	if session.Account.Username != "alice" {
		t.Fatalf("session account = %q", session.Account.Username)
	}

	if err := service.Logout(context.Background(), result.SessionToken); err != nil {
		t.Fatalf("Logout() error = %v", err)
	}
	if _, err := service.Session(context.Background(), result.SessionToken); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("Session() after logout = %v", err)
	}
}

func TestAuthenticateRejectsUnknownDisabledAndWrongPassword(t *testing.T) {
	t.Parallel()
	repo := &authRepo{credentials: map[string]domainidentity.Credentials{
		"disabled": {Account: domainidentity.Account{ID: "2", Username: "disabled", Status: domainidentity.StatusDisabled}, PasswordHash: "hash:correct-password"},
		"alice":    {Account: domainidentity.Account{ID: "1", Username: "alice", Status: domainidentity.StatusActive}, PasswordHash: "hash:correct-password"},
	}, sessions: map[string]SessionRecord{}}
	service, err := NewService(repo, repo, fakePasswordVerifier{}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ user, pass string }{{"missing", "x"}, {"disabled", "correct-password"}, {"alice", "wrong"}} {
		if _, _, err := service.Authenticate(context.Background(), tc.user, tc.pass); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("Authenticate(%q) err=%v", tc.user, err)
		}
	}
}
