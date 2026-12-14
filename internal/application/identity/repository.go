package identity

import (
	"context"
	"time"

	domainidentity "postlane/internal/domain/identity"
)

type Repository interface {
	BootstrapAccountWithAddress(
		ctx context.Context,
		username string,
		displayName string,
		passwordHash string,
		localPart string,
	) (domainidentity.Account, domainidentity.Address, error)

	CreateAccountWithAddress(
		ctx context.Context,
		username string,
		displayName string,
		passwordHash string,
		role domainidentity.Role,
		kind domainidentity.Kind,
		messageTTL time.Duration,
		localPart string,
	) (domainidentity.Account, domainidentity.Address, error)

	ListAccounts(ctx context.Context) ([]domainidentity.Account, error)
	UpdatePreferences(ctx context.Context, accountID string, preferences Preferences) error
	FindAccountByUsername(ctx context.Context, username string) (domainidentity.Account, error)
	SetAccountStatus(ctx context.Context, username string, status domainidentity.Status) error
	UpdatePasswordHash(ctx context.Context, username, passwordHash string) error
	UpdatePasswordHashAndRevokeSessions(ctx context.Context, username, passwordHash string) error

	CreateAddress(ctx context.Context, localPart string) (domainidentity.Address, error)
	SetAddressEnabled(ctx context.Context, localPart string, enabled bool) error
	DeleteAddress(ctx context.Context, localPart string, force bool) error
	ListAddressBindings(ctx context.Context) ([]domainidentity.AddressBinding, error)
	AssignAddress(
		ctx context.Context,
		localPart string,
		username string,
		canReceive bool,
		canSend bool,
		isDefaultSender bool,
	) error
	UnassignAddress(ctx context.Context, localPart, username string) error
}
