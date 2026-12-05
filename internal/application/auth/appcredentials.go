package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"postlane/internal/domain/addressing"
	domainidentity "postlane/internal/domain/identity"
)

// An application credential is the SMTP password of an application account:
//
//	plk_<key id: 16 hex>_<secret: 32 base64url characters>
//
// The key id finds the credential; the 192-bit secret is stored only as a
// SHA-256 digest. A slow password hash would add nothing for a random secret
// and would cost every backend connection real CPU.
const appCredentialPrefix = "plk_"

var (
	ErrAppCredentialNotFound = errors.New("application credential not found")
	ErrNotApplicationAccount = errors.New("account is not an application account")
)

type AppCredential struct {
	ID         string
	KeyID      string
	Label      string
	CreatedAt  time.Time
	LastUsedAt *time.Time
	RevokedAt  *time.Time
}

// AppCredentialRecord is what verification needs from storage.
type AppCredentialRecord struct {
	ID         string
	AccountID  string
	Username   string
	SecretHash []byte
	MessageTTL time.Duration
}

type AppCredentialRepository interface {
	Create(ctx context.Context, accountID, keyID, label string, secretHash []byte, now time.Time) (AppCredential, error)
	// FindActive returns ErrAppCredentialNotFound for unknown or revoked
	// credentials and for credentials of disabled or non-application accounts.
	FindActive(ctx context.Context, keyID string) (AppCredentialRecord, error)
	MarkUsed(ctx context.Context, id string, now time.Time) error
	// Revoke returns ErrAppCredentialNotFound when no active credential matches.
	Revoke(ctx context.Context, accountID, keyID string, now time.Time) error
	List(ctx context.Context, accountID string) ([]AppCredential, error)
}

// NewAppCredential is returned once at creation; Token cannot be recovered later.
type NewAppCredential struct {
	AppCredential
	Token string
}

// WithAppCredentials enables application-account authentication.
func (s *Service) WithAppCredentials(repo AppCredentialRepository) *Service {
	s.appCreds = repo
	return s
}

func (s *Service) requireAppCreds() error {
	if s.appCreds == nil {
		return errors.New("application credentials are not configured")
	}
	return nil
}

func (s *Service) CreateAppCredential(ctx context.Context, username, label string) (NewAppCredential, error) {
	if err := s.requireAppCreds(); err != nil {
		return NewAppCredential{}, err
	}
	account, err := s.applicationAccount(ctx, username)
	if err != nil {
		return NewAppCredential{}, err
	}
	label = strings.TrimSpace(label)
	if label == "" || len([]rune(label)) > 100 {
		return NewAppCredential{}, errors.New("credential label must be 1-100 characters")
	}
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return NewAppCredential{}, fmt.Errorf("generate application credential: %w", err)
	}
	keyID := hex.EncodeToString(random[:8])
	secret := base64.RawURLEncoding.EncodeToString(random[8:])
	digest := sha256.Sum256([]byte(secret))
	created, err := s.appCreds.Create(ctx, account.ID, keyID, label, digest[:], s.now())
	if err != nil {
		return NewAppCredential{}, fmt.Errorf("store application credential: %w", err)
	}
	return NewAppCredential{AppCredential: created, Token: appCredentialPrefix + keyID + "_" + secret}, nil
}

func (s *Service) RevokeAppCredential(ctx context.Context, username, keyID string) error {
	if err := s.requireAppCreds(); err != nil {
		return err
	}
	account, err := s.applicationAccount(ctx, username)
	if err != nil {
		return err
	}
	return s.appCreds.Revoke(ctx, account.ID, strings.ToLower(strings.TrimSpace(keyID)), s.now())
}

func (s *Service) ListAppCredentials(ctx context.Context, username string) ([]AppCredential, error) {
	if err := s.requireAppCreds(); err != nil {
		return nil, err
	}
	account, err := s.applicationAccount(ctx, username)
	if err != nil {
		return nil, err
	}
	return s.appCreds.List(ctx, account.ID)
}

func (s *Service) applicationAccount(ctx context.Context, username string) (domainidentity.Account, error) {
	normalized, err := addressing.NormalizeUsername(username)
	if err != nil {
		return domainidentity.Account{}, err
	}
	credentials, err := s.credentials.FindCredentialsByUsername(ctx, normalized)
	if err != nil {
		return domainidentity.Account{}, err
	}
	if credentials.Account.Kind != domainidentity.KindApplication {
		return domainidentity.Account{}, ErrNotApplicationAccount
	}
	return credentials.Account, nil
}

// verifyAppToken checks a token and returns the credential's active
// application account. ok=false, with no error, covers every kind of invalid
// token so callers cannot distinguish the reasons.
func (s *Service) verifyAppToken(ctx context.Context, token string) (AppCredentialRecord, bool, error) {
	if s.appCreds == nil || !strings.HasPrefix(token, appCredentialPrefix) {
		return AppCredentialRecord{}, false, nil
	}
	keyID, secret, found := strings.Cut(strings.TrimPrefix(token, appCredentialPrefix), "_")
	if !found || len(keyID) != 16 || secret == "" || len(secret) > 64 {
		return AppCredentialRecord{}, false, nil
	}
	record, err := s.appCreds.FindActive(ctx, keyID)
	if errors.Is(err, ErrAppCredentialNotFound) {
		return AppCredentialRecord{}, false, nil
	}
	if err != nil {
		return AppCredentialRecord{}, false, err
	}
	digest := sha256.Sum256([]byte(secret))
	if subtle.ConstantTimeCompare(digest[:], record.SecretHash) != 1 {
		return AppCredentialRecord{}, false, nil
	}
	_ = s.appCreds.MarkUsed(ctx, record.ID, s.now()) // visibility only; never fails an authentication
	return record, true, nil
}

func (r AppCredentialRecord) account() domainidentity.Account {
	return domainidentity.Account{ID: r.AccountID, Username: r.Username, Kind: domainidentity.KindApplication, Status: domainidentity.StatusActive, MessageTTL: r.MessageTTL}
}

// authenticateAppCredential serves SMTP AUTH: the token must belong to the
// named account. Anything else falls through to the ordinary failure path.
func (s *Service) authenticateAppCredential(ctx context.Context, username, token string) (ProtocolIdentity, bool, error) {
	normalized, err := addressing.NormalizeUsername(username)
	if err != nil {
		return ProtocolIdentity{}, false, nil
	}
	record, ok, err := s.verifyAppToken(ctx, token)
	if err != nil || !ok || record.Username != normalized {
		return ProtocolIdentity{}, false, err
	}
	return ProtocolIdentity{Account: record.account(), AppCredentialID: record.ID}, true, nil
}

// AuthenticateAppBearer serves the HTTP status API, where the token alone
// identifies the application account.
func (s *Service) AuthenticateAppBearer(ctx context.Context, token string) (domainidentity.Account, error) {
	record, ok, err := s.verifyAppToken(ctx, token)
	if err != nil {
		return domainidentity.Account{}, err
	}
	if !ok {
		return domainidentity.Account{}, ErrInvalidCredentials
	}
	return record.account(), nil
}
