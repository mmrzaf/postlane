package identity

import (
	"context"
	"errors"
	"testing"
	"time"

	domainidentity "postlane/internal/domain/identity"
)

type fakeHasher struct{}

func (fakeHasher) Hash(password string) (string, error) {
	return "hash:" + password, nil
}

type fakeRepo struct {
	count       int64
	createInput struct {
		username, displayName, passwordHash, localPart string
		role                                           domainidentity.Role
	}
	assignments int64
}

func (r *fakeRepo) BootstrapAccountWithAddress(
	_ context.Context,
	username, displayName, passwordHash, localPart string,
) (domainidentity.Account, domainidentity.Address, error) {
	if r.count != 0 {
		return domainidentity.Account{}, domainidentity.Address{}, domainidentity.ErrBootstrapAlreadyComplete
	}
	r.createInput.username = username
	r.createInput.displayName = displayName
	r.createInput.passwordHash = passwordHash
	r.createInput.role = domainidentity.RoleAdmin
	r.createInput.localPart = localPart
	return domainidentity.Account{Username: username, Role: domainidentity.RoleAdmin}, domainidentity.Address{LocalPart: localPart}, nil
}

func (r *fakeRepo) CreateAccountWithAddress(
	_ context.Context,
	username, displayName, passwordHash string,
	role domainidentity.Role,
	_ domainidentity.Kind,
	_ time.Duration,
	localPart string,
) (domainidentity.Account, domainidentity.Address, error) {
	r.createInput.username = username
	r.createInput.displayName = displayName
	r.createInput.passwordHash = passwordHash
	r.createInput.role = role
	r.createInput.localPart = localPart
	return domainidentity.Account{Username: username, Role: role}, domainidentity.Address{LocalPart: localPart}, nil
}

func (r *fakeRepo) ListAccounts(context.Context) ([]domainidentity.Account, error) { return nil, nil }
func (r *fakeRepo) UpdatePreferences(context.Context, string, Preferences) error   { return nil }
func (r *fakeRepo) FindAccountByUsername(context.Context, string) (domainidentity.Account, error) {
	return domainidentity.Account{}, domainidentity.ErrAccountNotFound
}
func (r *fakeRepo) FindCredentialsByUsername(context.Context, string) (domainidentity.Credentials, error) {
	return domainidentity.Credentials{}, domainidentity.ErrAccountNotFound
}
func (r *fakeRepo) SetAccountStatus(context.Context, string, domainidentity.Status) error { return nil }
func (r *fakeRepo) UpdatePasswordHash(context.Context, string, string) error              { return nil }
func (r *fakeRepo) UpdatePasswordHashAndRevokeSessions(context.Context, string, string) error {
	return nil
}
func (r *fakeRepo) CreateAddress(context.Context, string) (domainidentity.Address, error) {
	return domainidentity.Address{}, nil
}
func (r *fakeRepo) SetAddressEnabled(context.Context, string, bool) error { return nil }
func (r *fakeRepo) DeleteAddress(_ context.Context, _ string, force bool) error {
	if r.assignments > 0 && !force {
		return domainidentity.ErrAddressInUse
	}
	return nil
}
func (r *fakeRepo) ListAddressBindings(context.Context) ([]domainidentity.AddressBinding, error) {
	return nil, nil
}
func (r *fakeRepo) AssignAddress(context.Context, string, string, bool, bool, bool) error {
	return nil
}
func (r *fakeRepo) UnassignAddress(context.Context, string, string) error { return nil }

func TestCreateAccountNormalizesInput(t *testing.T) {
	t.Parallel()

	repo := &fakeRepo{}
	service, err := NewService(repo, fakeHasher{}, "example.com")
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}

	account, address, err := service.CreateAccount(context.Background(), CreateAccountInput{
		Username:    "Alice",
		DisplayName: " Alice Example ",
		Address:     "Alice@EXAMPLE.com",
		Password:    "a sufficiently long password",
		Role:        domainidentity.RoleUser,
	})
	if err != nil {
		t.Fatalf("CreateAccount() error = %v", err)
	}

	if account.Username != "alice" {
		t.Fatalf("account username = %q", account.Username)
	}
	if address.LocalPart != "alice" {
		t.Fatalf("address local part = %q", address.LocalPart)
	}
	if repo.createInput.passwordHash == "a sufficiently long password" {
		t.Fatal("plaintext password reached repository")
	}
}

func TestBootstrapOnlyOnce(t *testing.T) {
	t.Parallel()

	repo := &fakeRepo{count: 1}
	service, err := NewService(repo, fakeHasher{}, "example.com")
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}

	_, _, err = service.BootstrapAdmin(context.Background(), CreateAccountInput{
		Username:    "admin",
		DisplayName: "Administrator",
		Address:     "admin@example.com",
		Password:    "correct horse battery staple",
		Role:        domainidentity.RoleAdmin,
	})
	if !errors.Is(err, domainidentity.ErrBootstrapAlreadyComplete) {
		t.Fatalf("error = %v, want domainidentity.ErrBootstrapAlreadyComplete", err)
	}
}

func TestDeleteAddressRequiresForceWhenAssigned(t *testing.T) {
	t.Parallel()

	repo := &fakeRepo{assignments: 1}
	service, err := NewService(repo, fakeHasher{}, "example.com")
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}

	err = service.DeleteAddress(context.Background(), "support", false)
	if !errors.Is(err, domainidentity.ErrAddressInUse) {
		t.Fatalf("error = %v, want ErrAddressInUse", err)
	}
}
