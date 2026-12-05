package auth

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	domainidentity "postlane/internal/domain/identity"
)

type appCredRepo struct {
	accounts *authRepo
	mu       sync.Mutex
	records  map[string]AppCredentialRecord // by key id
	revoked  map[string]bool
	used     map[string]bool
}

func newAppCredRepo() *appCredRepo {
	return &appCredRepo{records: map[string]AppCredentialRecord{}, revoked: map[string]bool{}, used: map[string]bool{}}
}

func (r *appCredRepo) Create(_ context.Context, accountID, keyID, label string, secretHash []byte, now time.Time) (AppCredential, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	id := "cred-" + keyID
	r.records[keyID] = AppCredentialRecord{ID: id, AccountID: accountID, SecretHash: secretHash}
	return AppCredential{ID: id, KeyID: keyID, Label: label, CreatedAt: now}, nil
}
func (r *appCredRepo) FindActive(_ context.Context, keyID string) (AppCredentialRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	record, ok := r.records[keyID]
	if !ok || r.revoked[keyID] {
		return AppCredentialRecord{}, ErrAppCredentialNotFound
	}
	// Mirror the storage join: only active application accounts qualify.
	for username, c := range r.accounts.credentials {
		if c.Account.ID == record.AccountID {
			if c.Account.Kind != domainidentity.KindApplication || c.Account.Status != domainidentity.StatusActive {
				return AppCredentialRecord{}, ErrAppCredentialNotFound
			}
			record.Username = username
		}
	}
	return record, nil
}
func (r *appCredRepo) MarkUsed(_ context.Context, id string, _ time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.used[id] = true
	return nil
}
func (r *appCredRepo) Revoke(_ context.Context, _, keyID string, _ time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.records[keyID]; !ok || r.revoked[keyID] {
		return ErrAppCredentialNotFound
	}
	r.revoked[keyID] = true
	return nil
}
func (r *appCredRepo) List(context.Context, string) ([]AppCredential, error) { return nil, nil }

func newAppAuthService(t *testing.T) (*Service, *appCredRepo, *authRepo) {
	t.Helper()
	repo := &authRepo{credentials: map[string]domainidentity.Credentials{
		"billing": {Account: domainidentity.Account{ID: "app-1", Username: "billing", Kind: domainidentity.KindApplication, Status: domainidentity.StatusActive}, PasswordHash: "hash:never-disclosed"},
		"other":   {Account: domainidentity.Account{ID: "app-2", Username: "other", Kind: domainidentity.KindApplication, Status: domainidentity.StatusActive}, PasswordHash: "hash:never-disclosed"},
		"alice":   {Account: domainidentity.Account{ID: "u-1", Username: "alice", Kind: domainidentity.KindUser, Status: domainidentity.StatusActive}, PasswordHash: "hash:alice-password"},
	}, sessions: map[string]SessionRecord{}}
	creds := newAppCredRepo()
	creds.accounts = repo
	service, err := NewService(repo, repo, fakePasswordVerifier{}, nil, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	service.WithAppCredentials(creds)
	return service, creds, repo
}

func TestApplicationCredentialAuthenticatesOverProtocol(t *testing.T) {
	service, creds, _ := newAppAuthService(t)
	ctx := context.Background()
	created, err := service.CreateAppCredential(ctx, "billing", "invoice service")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Token, "plk_"+created.KeyID+"_") {
		t.Fatalf("unexpected token shape %q", created.Token)
	}
	if strings.Contains(string(creds.records[created.KeyID].SecretHash), strings.SplitN(created.Token, "_", 3)[2]) {
		t.Fatal("secret stored in the clear")
	}
	identity, err := service.AuthenticateProtocol(ctx, "billing", created.Token)
	if err != nil {
		t.Fatalf("valid credential rejected: %v", err)
	}
	if identity.Account.Username != "billing" || identity.AppCredentialID != created.ID {
		t.Fatalf("identity = %+v", identity)
	}
	if !creds.used[created.ID] {
		t.Fatal("last-use not recorded")
	}
}

func TestApplicationCredentialIsBoundToItsAccountAndRevocable(t *testing.T) {
	service, _, _ := newAppAuthService(t)
	ctx := context.Background()
	first, _ := service.CreateAppCredential(ctx, "billing", "old")
	second, _ := service.CreateAppCredential(ctx, "billing", "new")

	if _, err := service.AuthenticateProtocol(ctx, "other", first.Token); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("credential worked for a different account: %v", err)
	}
	// Rotation: revoking the old credential leaves the new one working.
	if err := service.RevokeAppCredential(ctx, "billing", first.KeyID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.AuthenticateProtocol(ctx, "billing", first.Token); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("revoked credential still works: %v", err)
	}
	if _, err := service.AuthenticateProtocol(ctx, "billing", second.Token); err != nil {
		t.Fatalf("rotation broke the new credential: %v", err)
	}
	// Tampering with the secret fails.
	if _, err := service.AuthenticateProtocol(ctx, "billing", second.Token+"x"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("tampered secret accepted: %v", err)
	}
}

func TestApplicationAccountsCannotUsePasswordsOrWebLogin(t *testing.T) {
	service, _, repo := newAppAuthService(t)
	ctx := context.Background()
	// Even if the stored (random, undisclosed) password were somehow known.
	if _, err := service.Login(ctx, "billing", "never-disclosed", "", "ua", "127.0.0.1"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("application account logged in to webmail: %v", err)
	}
	if _, err := service.AuthenticateProtocol(ctx, "billing", "never-disclosed"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("application account authenticated with a password: %v", err)
	}
	if len(repo.sessions) != 0 {
		t.Fatal("a session was created")
	}
}

func TestApplicationCredentialsDoNotAuthenticateHumansAndVice(t *testing.T) {
	service, _, _ := newAppAuthService(t)
	ctx := context.Background()
	created, _ := service.CreateAppCredential(ctx, "billing", "svc")
	if _, err := service.AuthenticateProtocol(ctx, "alice", created.Token); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("application credential authenticated a human account: %v", err)
	}
	if _, err := service.CreateAppCredential(ctx, "alice", "x"); !errors.Is(err, ErrNotApplicationAccount) {
		t.Fatalf("credential issued for a human account: %v", err)
	}
	if _, err := service.AuthenticateProtocol(ctx, "alice", "alice-password"); err != nil {
		t.Fatalf("human protocol login broke: %v", err)
	}
}

func TestDisabledApplicationAccountRejectsItsCredential(t *testing.T) {
	service, _, repo := newAppAuthService(t)
	ctx := context.Background()
	created, _ := service.CreateAppCredential(ctx, "billing", "svc")
	c := repo.credentials["billing"]
	c.Account.Status = domainidentity.StatusDisabled
	repo.credentials["billing"] = c
	if _, err := service.AuthenticateProtocol(ctx, "billing", created.Token); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("disabled account authenticated: %v", err)
	}
}
