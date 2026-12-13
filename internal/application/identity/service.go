package identity

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"postlane/internal/domain/addressing"
	domainidentity "postlane/internal/domain/identity"
)

var ErrPasswordCapacity = errors.New("password hashing capacity exhausted")

type PasswordHasher interface {
	Hash(password string) (string, error)
}

type CreateAccountInput struct {
	Username    string
	DisplayName string
	Address     string
	Password    string
	Role        domainidentity.Role
}

type AssignmentInput struct {
	Address         string
	Username        string
	CanReceive      bool
	CanSend         bool
	IsDefaultSender bool
}

type Service struct {
	repo   Repository
	hasher PasswordHasher
	domain string
}

func NewService(repo Repository, hasher PasswordHasher, domain string) (*Service, error) {
	normalizedDomain, err := addressing.NormalizeDomain(domain)
	if err != nil {
		return nil, fmt.Errorf("identity service domain: %w", err)
	}
	if repo == nil {
		return nil, fmt.Errorf("identity repository is required")
	}
	if hasher == nil {
		return nil, fmt.Errorf("password hasher is required")
	}
	return &Service{repo: repo, hasher: hasher, domain: normalizedDomain}, nil
}

func (s *Service) BootstrapAdmin(ctx context.Context, input CreateAccountInput) (domainidentity.Account, domainidentity.Address, error) {
	input.Role = domainidentity.RoleAdmin
	validated, err := s.validateCreateAccount(input)
	if err != nil {
		return domainidentity.Account{}, domainidentity.Address{}, err
	}
	return s.repo.BootstrapAccountWithAddress(ctx, validated.username, validated.displayName, validated.passwordHash, validated.localPart)
}

func (s *Service) CreateAccount(ctx context.Context, input CreateAccountInput) (domainidentity.Account, domainidentity.Address, error) {
	validated, err := s.validateCreateAccount(input)
	if err != nil {
		return domainidentity.Account{}, domainidentity.Address{}, err
	}
	return s.repo.CreateAccountWithAddress(ctx, validated.username, validated.displayName, validated.passwordHash, input.Role, domainidentity.KindUser, 0, validated.localPart)
}

type CreateApplicationInput struct {
	Username    string
	DisplayName string
	// Address is the first sender address, for example noreply@example.com.
	Address string
	// MessageTTL is how long queued mail stays worth delivering; zero keeps the
	// ordinary retry lifetime.
	MessageTTL time.Duration
}

const (
	minMessageTTL = 30 * time.Second
	maxMessageTTL = 7 * 24 * time.Hour
)

// CreateApplicationAccount creates a non-human sender. It gets an unguessable
// password nobody ever sees, so the only way in is an application credential.
func (s *Service) CreateApplicationAccount(ctx context.Context, input CreateApplicationInput) (domainidentity.Account, domainidentity.Address, error) {
	if input.MessageTTL != 0 && (input.MessageTTL < minMessageTTL || input.MessageTTL > maxMessageTTL) {
		return domainidentity.Account{}, domainidentity.Address{}, fmt.Errorf("message TTL must be between %s and %s", minMessageTTL, maxMessageTTL)
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return domainidentity.Account{}, domainidentity.Address{}, fmt.Errorf("generate unusable password: %w", err)
	}
	validated, err := s.validateCreateAccount(CreateAccountInput{
		Username: input.Username, DisplayName: input.DisplayName, Address: input.Address,
		Password: hex.EncodeToString(secret), Role: domainidentity.RoleUser,
	})
	if err != nil {
		return domainidentity.Account{}, domainidentity.Address{}, err
	}
	return s.repo.CreateAccountWithAddress(ctx, validated.username, validated.displayName, validated.passwordHash, domainidentity.RoleUser, domainidentity.KindApplication, input.MessageTTL, validated.localPart)
}

func (s *Service) ListAccounts(ctx context.Context) ([]domainidentity.Account, error) {
	accounts, err := s.repo.ListAccounts(ctx)
	if err != nil {
		return nil, fmt.Errorf("list accounts: %w", err)
	}
	return accounts, nil
}

func (s *Service) FindAccount(ctx context.Context, username string) (domainidentity.Account, error) {
	normalized, err := addressing.NormalizeUsername(username)
	if err != nil {
		return domainidentity.Account{}, err
	}
	account, err := s.repo.FindAccountByUsername(ctx, normalized)
	if err != nil {
		return domainidentity.Account{}, err
	}
	return account, nil
}

func (s *Service) SetAccountStatus(ctx context.Context, username string, status domainidentity.Status) error {
	normalized, err := addressing.NormalizeUsername(username)
	if err != nil {
		return err
	}
	if status != domainidentity.StatusActive && status != domainidentity.StatusDisabled {
		return fmt.Errorf("invalid account status %q", status)
	}
	return s.repo.SetAccountStatus(ctx, normalized, status)
}

func (s *Service) SetPassword(ctx context.Context, username, password string) error {
	normalized, err := addressing.NormalizeUsername(username)
	if err != nil {
		return err
	}
	if err := validatePassword(password); err != nil {
		return err
	}
	hash, err := s.hasher.Hash(password)
	if err != nil {
		if passwordCapacityExceeded(err) {
			return ErrPasswordCapacity
		}
		return fmt.Errorf("hash password: %w", err)
	}
	return s.repo.UpdatePasswordHashAndRevokeSessions(ctx, normalized, hash)
}

func (s *Service) CreateAddress(ctx context.Context, address string) (domainidentity.Address, error) {
	localPart, _, err := addressing.ParseOwnedAddress(address, s.domain)
	if err != nil {
		return domainidentity.Address{}, err
	}
	return s.repo.CreateAddress(ctx, localPart)
}

func (s *Service) SetAddressEnabled(ctx context.Context, address string, enabled bool) error {
	localPart, _, err := addressing.ParseOwnedAddress(address, s.domain)
	if err != nil {
		return err
	}
	return s.repo.SetAddressEnabled(ctx, localPart, enabled)
}

func (s *Service) DeleteAddress(ctx context.Context, address string, force bool) error {
	localPart, _, err := addressing.ParseOwnedAddress(address, s.domain)
	if err != nil {
		return err
	}
	return s.repo.DeleteAddress(ctx, localPart, force)
}

func (s *Service) AssignAddress(ctx context.Context, input AssignmentInput) error {
	if !input.CanReceive && !input.CanSend {
		return domainidentity.ErrInvalidAssignment
	}
	if input.IsDefaultSender && !input.CanSend {
		return domainidentity.ErrInvalidAssignment
	}
	localPart, _, err := addressing.ParseOwnedAddress(input.Address, s.domain)
	if err != nil {
		return err
	}
	username, err := addressing.NormalizeUsername(input.Username)
	if err != nil {
		return err
	}
	return s.repo.AssignAddress(ctx, localPart, username, input.CanReceive, input.CanSend, input.IsDefaultSender)
}

func (s *Service) UnassignAddress(ctx context.Context, address, username string) error {
	localPart, _, err := addressing.ParseOwnedAddress(address, s.domain)
	if err != nil {
		return err
	}
	normalizedUsername, err := addressing.NormalizeUsername(username)
	if err != nil {
		return err
	}
	return s.repo.UnassignAddress(ctx, localPart, normalizedUsername)
}

func (s *Service) ListAddressBindings(ctx context.Context) ([]domainidentity.AddressBinding, error) {
	bindings, err := s.repo.ListAddressBindings(ctx)
	if err != nil {
		return nil, fmt.Errorf("list address bindings: %w", err)
	}
	return bindings, nil
}

// Preferences are the settings account holders change for themselves.
type Preferences struct {
	DisplayName string
	TimeZone    string
	Signature   string
}

func (s *Service) UpdatePreferences(ctx context.Context, accountID string, input Preferences) error {
	displayName, err := domainidentity.NormalizeDisplayName(input.DisplayName)
	if err != nil {
		return err
	}
	timeZone, err := domainidentity.NormalizeTimeZone(input.TimeZone)
	if err != nil {
		return err
	}
	signature, err := domainidentity.NormalizeSignature(input.Signature)
	if err != nil {
		return err
	}
	return s.repo.UpdatePreferences(ctx, accountID, Preferences{DisplayName: displayName, TimeZone: timeZone, Signature: signature})
}

func (s *Service) FullAddress(localPart string) string { return localPart + "@" + s.domain }

type validatedCreateAccount struct {
	username, displayName, passwordHash, localPart string
}

func (s *Service) validateCreateAccount(input CreateAccountInput) (validatedCreateAccount, error) {
	username, err := addressing.NormalizeUsername(input.Username)
	if err != nil {
		return validatedCreateAccount{}, err
	}
	displayName, err := domainidentity.NormalizeDisplayName(input.DisplayName)
	if err != nil {
		return validatedCreateAccount{}, err
	}
	if !input.Role.Valid() {
		return validatedCreateAccount{}, domainidentity.ErrInvalidRole
	}
	if err := validatePassword(input.Password); err != nil {
		return validatedCreateAccount{}, err
	}
	localPart, _, err := addressing.ParseOwnedAddress(input.Address, s.domain)
	if err != nil {
		return validatedCreateAccount{}, err
	}
	passwordHash, err := s.hasher.Hash(input.Password)
	if err != nil {
		if passwordCapacityExceeded(err) {
			return validatedCreateAccount{}, ErrPasswordCapacity
		}
		return validatedCreateAccount{}, fmt.Errorf("hash password: %w", err)
	}
	return validatedCreateAccount{username: username, displayName: displayName, passwordHash: passwordHash, localPart: localPart}, nil
}

type passwordCapacityError interface {
	PasswordCapacityExceeded() bool
}

func passwordCapacityExceeded(err error) bool {
	var capacity passwordCapacityError
	return errors.As(err, &capacity) && capacity.PasswordCapacityExceeded()
}

func validatePassword(password string) error {
	if len(password) < 12 || len(password) > 1024 {
		return domainidentity.ErrInvalidPassword
	}
	return nil
}
