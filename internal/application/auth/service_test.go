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
	credentials  map[string]domainidentity.Credentials
	sessions     map[string]SessionRecord
	beforeCreate func()
	beforeCAS    func()
	mfaRequired  bool
}

func (r *authRepo) FindCredentialsByUsername(_ context.Context, username string) (domainidentity.Credentials, error) {
	value, ok := r.credentials[username]
	if !ok {
		return domainidentity.Credentials{}, domainidentity.ErrAccountNotFound
	}
	return value, nil
}
func (r *authRepo) UpdatePasswordHashIfCurrent(_ context.Context, username, currentHash, hash string) error {
	if r.beforeCAS != nil {
		fn := r.beforeCAS
		r.beforeCAS = nil
		fn()
	}
	value, ok := r.credentials[username]
	if !ok {
		return domainidentity.ErrAccountNotFound
	}
	if value.PasswordHash == currentHash {
		value.PasswordHash = hash
		r.credentials[username] = value
	}
	return nil
}
func (r *authRepo) CreateSession(_ context.Context, session SessionRecord, authenticatedPasswordHash string, secondFactorVerified bool) error {
	if r.beforeCreate != nil {
		fn := r.beforeCreate
		r.beforeCreate = nil
		fn()
	}
	credentials, ok := r.credentials[session.Account.Username]
	if !ok || credentials.PasswordHash != authenticatedPasswordHash || credentials.Account.Status != domainidentity.StatusActive || (r.mfaRequired && !secondFactorVerified) {
		return ErrInvalidCredentials
	}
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
func (r *authRepo) ListSessionsByAccountID(_ context.Context, accountID string, now time.Time) ([]SessionRecord, error) {
	var out []SessionRecord
	for _, session := range r.sessions {
		if session.Account.ID == accountID && session.ExpiresAt.After(now) {
			out = append(out, session)
		}
	}
	return out, nil
}
func (r *authRepo) RevokeSessionByIDAndAccountID(_ context.Context, accountID, sessionID string) error {
	for key, session := range r.sessions {
		if session.Account.ID == accountID && session.ID == sessionID {
			delete(r.sessions, key)
			return nil
		}
	}
	return ErrSessionNotFound
}
func (r *authRepo) DeleteExpiredSessions(_ context.Context, _ time.Time) error { return nil }

func TestLoginSessionLifecycle(t *testing.T) {
	t.Parallel()
	account := domainidentity.Account{ID: "acc-1", Username: "alice", DisplayName: "Alice", Role: domainidentity.RoleUser, Status: domainidentity.StatusActive}
	repo := &authRepo{credentials: map[string]domainidentity.Credentials{"alice": {Account: account, PasswordHash: "hash:correct-password"}}, sessions: map[string]SessionRecord{}}
	service, err := NewService(repo, repo, fakePasswordVerifier{}, nil, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC) }

	result, err := service.Login(context.Background(), "Alice", "correct-password", "", "test", "127.0.0.1")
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
	service, err := NewService(repo, repo, fakePasswordVerifier{}, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ user, pass string }{{"missing", "x"}, {"disabled", "correct-password"}, {"alice", "wrong"}} {
		if _, _, err := service.Authenticate(context.Background(), tc.user, tc.pass); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("Authenticate(%q) err=%v", tc.user, err)
		}
	}
}

type rehashPasswordVerifier struct{ fakePasswordVerifier }

func (rehashPasswordVerifier) NeedsRehash(string) bool { return true }

func TestLoginRejectsPasswordChangedAfterVerification(t *testing.T) {
	t.Parallel()
	account := domainidentity.Account{ID: "acc-1", Username: "alice", Status: domainidentity.StatusActive}
	repo := &authRepo{
		credentials: map[string]domainidentity.Credentials{"alice": {Account: account, PasswordHash: "hash:old-password"}},
		sessions:    map[string]SessionRecord{},
	}
	repo.beforeCreate = func() {
		value := repo.credentials["alice"]
		value.PasswordHash = "hash:new-password"
		repo.credentials["alice"] = value
	}
	service, err := NewService(repo, repo, fakePasswordVerifier{}, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.Login(context.Background(), "alice", "old-password", "", "test", "127.0.0.1")
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("Login() error = %v, want ErrInvalidCredentials", err)
	}
	if len(repo.sessions) != 0 {
		t.Fatalf("created %d stale sessions after password change", len(repo.sessions))
	}
}

func TestOpportunisticRehashCannotOverwriteConcurrentPasswordReset(t *testing.T) {
	t.Parallel()
	account := domainidentity.Account{ID: "acc-1", Username: "alice", Status: domainidentity.StatusActive}
	repo := &authRepo{
		credentials: map[string]domainidentity.Credentials{"alice": {Account: account, PasswordHash: "hash:old-password"}},
		sessions:    map[string]SessionRecord{},
	}
	repo.beforeCAS = func() {
		value := repo.credentials["alice"]
		value.PasswordHash = "hash:new-password"
		repo.credentials["alice"] = value
	}
	service, err := NewService(repo, repo, rehashPasswordVerifier{}, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Login(context.Background(), "alice", "old-password", "", "test", "127.0.0.1"); err != nil {
		t.Fatalf("Login() error = %v", err)
	}
	if got := repo.credentials["alice"].PasswordHash; got != "hash:new-password" {
		t.Fatalf("password hash = %q, concurrent reset was overwritten", got)
	}
}

type fakeSecondFactor struct {
	repo   *authRepo
	code   string
	scopes *[]string
}

func (f fakeSecondFactor) Enabled(context.Context, string) (bool, error) {
	return f.repo.mfaRequired, nil
}
func (f fakeSecondFactor) Verify(_ context.Context, _, scope, code string) (bool, error) {
	if f.scopes != nil {
		*f.scopes = append(*f.scopes, scope)
	}
	return f.repo.mfaRequired && code == f.code, nil
}

func TestLoginRequiresSecondFactorWhenEnabled(t *testing.T) {
	account := domainidentity.Account{ID: "acc-1", Username: "alice", Status: domainidentity.StatusActive}
	repo := &authRepo{credentials: map[string]domainidentity.Credentials{"alice": {Account: account, PasswordHash: "hash:password"}}, sessions: map[string]SessionRecord{}, mfaRequired: true}
	factor := fakeSecondFactor{repo: repo, code: "123456"}
	service, err := NewService(repo, repo, fakePasswordVerifier{}, factor, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Login(context.Background(), "alice", "password", "", "test", "127.0.0.1"); !errors.Is(err, ErrSecondFactorRequired) {
		t.Fatalf("missing factor error=%v", err)
	}
	if _, err := service.Login(context.Background(), "alice", "password", "000000", "test", "127.0.0.1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong factor error=%v", err)
	}
	if _, err := service.Login(context.Background(), "alice", "password", "123456", "test", "127.0.0.1"); err != nil {
		t.Fatalf("valid factor login: %v", err)
	}
	if _, err := service.AuthenticateProtocol(context.Background(), "alice", "password"); !errors.Is(err, ErrSecondFactorRequired) {
		t.Fatalf("protocol auth error=%v", err)
	}
}

func TestLoginCannotSlipInWhileMFAIsEnabledConcurrently(t *testing.T) {
	account := domainidentity.Account{ID: "acc-1", Username: "alice", Status: domainidentity.StatusActive}
	repo := &authRepo{credentials: map[string]domainidentity.Credentials{"alice": {Account: account, PasswordHash: "hash:password"}}, sessions: map[string]SessionRecord{}}
	factor := fakeSecondFactor{repo: repo, code: "123456"}
	repo.beforeCreate = func() { repo.mfaRequired = true }
	service, err := NewService(repo, repo, fakePasswordVerifier{}, factor, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Login(context.Background(), "alice", "password", "", "test", "127.0.0.1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("concurrent MFA enable error=%v", err)
	}
	if len(repo.sessions) != 0 {
		t.Fatalf("created %d password-only sessions", len(repo.sessions))
	}
}

func TestCodeGuessesAreCountedPerPassword(t *testing.T) {
	account := domainidentity.Account{ID: "acc-1", Username: "alice", Status: domainidentity.StatusActive}
	repo := &authRepo{credentials: map[string]domainidentity.Credentials{"alice": {Account: account, PasswordHash: "hash:password", CredentialVersion: 3}}, sessions: map[string]SessionRecord{}, mfaRequired: true}
	var scopes []string
	service, err := NewService(repo, repo, fakePasswordVerifier{}, fakeSecondFactor{repo: repo, code: "123456", scopes: &scopes}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	login := func() {
		if _, err := service.Login(context.Background(), "alice", "password", "000000", "test", "127.0.0.1"); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("wrong code: %v", err)
		}
	}
	login()
	changed := repo.credentials["alice"]
	changed.CredentialVersion++
	repo.credentials["alice"] = changed
	login()
	if len(scopes) != 2 || scopes[0] == scopes[1] {
		t.Fatalf("scopes = %q; a password change must start a new count", scopes)
	}
}

func TestAccountNameNeverRepeatsWhatIsNotAnAccount(t *testing.T) {
	account := domainidentity.Account{ID: "acc-1", Username: "alice", Status: domainidentity.StatusActive}
	repo := &authRepo{credentials: map[string]domainidentity.Credentials{"alice": {Account: account}}, sessions: map[string]SessionRecord{}}
	service, err := NewService(repo, repo, fakePasswordVerifier{}, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for typed, want := range map[string]string{" Alice ": "alice", "my-secret-password": "(unknown)", "not a username": "(unknown)"} {
		if got := service.AccountName(context.Background(), typed); got != want {
			t.Errorf("AccountName(%q) = %q, want %q", typed, got, want)
		}
	}
}
