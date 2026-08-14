package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"postlane/internal/domain/addressing"
	domainidentity "postlane/internal/domain/identity"
)

var (
	ErrInvalidCredentials = errors.New("invalid credentials")
	ErrInvalidSession     = errors.New("invalid session")
)

type PasswordVerifier interface {
	Hash(password string) (string, error)
	Compare(password, encoded string) (bool, error)
	NeedsRehash(encoded string) bool
}

type CredentialRepository interface {
	FindCredentialsByUsername(ctx context.Context, username string) (domainidentity.Credentials, error)
	UpdatePasswordHash(ctx context.Context, username, passwordHash string) error
}

type SessionRepository interface {
	CreateSession(ctx context.Context, session SessionRecord) error
	FindSessionByTokenHash(ctx context.Context, tokenHash []byte, now time.Time) (SessionRecord, error)
	RevokeSessionByTokenHash(ctx context.Context, tokenHash []byte) error
	DeleteExpiredSessions(ctx context.Context, now time.Time) error
	RevokeSessionsByAccountID(ctx context.Context, accountID string) error
}

type SessionRecord struct {
	ID        string
	Account   domainidentity.Account
	TokenHash []byte
	UserAgent string
	RemoteIP  string
	CreatedAt time.Time
	ExpiresAt time.Time
}

type LoginResult struct {
	Account             domainidentity.Account
	SessionToken        string
	ExpiresAt           time.Time
	PasswordNeedsRehash bool
}

type Service struct {
	credentials CredentialRepository
	sessions    SessionRepository
	passwords   PasswordVerifier
	dummyHash   string
	sessionTTL  time.Duration
	now         func() time.Time
}

func NewService(credentials CredentialRepository, sessions SessionRepository, passwords PasswordVerifier, sessionTTL time.Duration) (*Service, error) {
	if credentials == nil {
		return nil, errors.New("credential repository is required")
	}
	if sessions == nil {
		return nil, errors.New("session repository is required")
	}
	if passwords == nil {
		return nil, errors.New("password verifier is required")
	}
	if sessionTTL < 15*time.Minute || sessionTTL > 90*24*time.Hour {
		return nil, errors.New("session ttl must be between 15 minutes and 90 days")
	}
	dummyHash, err := passwords.Hash("postlane-authentication-dummy-password")
	if err != nil {
		return nil, fmt.Errorf("create authentication dummy hash: %w", err)
	}
	return &Service{
		credentials: credentials,
		sessions:    sessions,
		passwords:   passwords,
		dummyHash:   dummyHash,
		sessionTTL:  sessionTTL,
		now:         func() time.Time { return time.Now().UTC() },
	}, nil
}

func (s *Service) Authenticate(ctx context.Context, username, password string) (domainidentity.Account, bool, error) {
	if len(password) > 1024 {
		_, _ = s.passwords.Compare("postlane-overlong-input", s.dummyHash)
		return domainidentity.Account{}, false, ErrInvalidCredentials
	}
	normalized, err := addressing.NormalizeUsername(username)
	if err != nil {
		_, _ = s.passwords.Compare(password, s.dummyHash)
		return domainidentity.Account{}, false, ErrInvalidCredentials
	}

	credentials, err := s.credentials.FindCredentialsByUsername(ctx, normalized)
	if errors.Is(err, domainidentity.ErrAccountNotFound) {
		_, _ = s.passwords.Compare(password, s.dummyHash)
		return domainidentity.Account{}, false, ErrInvalidCredentials
	}
	if err != nil {
		return domainidentity.Account{}, false, err
	}

	ok, err := s.passwords.Compare(password, credentials.PasswordHash)
	if err != nil {
		return domainidentity.Account{}, false, fmt.Errorf("verify stored password hash: %w", err)
	}
	if !ok || credentials.Account.Status != domainidentity.StatusActive {
		return domainidentity.Account{}, false, ErrInvalidCredentials
	}
	return credentials.Account, s.passwords.NeedsRehash(credentials.PasswordHash), nil
}

func (s *Service) Login(ctx context.Context, username, password, userAgent, remoteIP string) (LoginResult, error) {
	account, needsRehash, err := s.Authenticate(ctx, username, password)
	if err != nil {
		return LoginResult{}, err
	}

	if needsRehash {
		if hash, hashErr := s.passwords.Hash(password); hashErr == nil {
			_ = s.credentials.UpdatePasswordHash(ctx, account.Username, hash)
		}
	}

	token, hash, err := newSessionToken()
	if err != nil {
		return LoginResult{}, fmt.Errorf("generate session token: %w", err)
	}
	now := s.now()
	expiresAt := now.Add(s.sessionTTL)
	if err := s.sessions.CreateSession(ctx, SessionRecord{
		Account:   account,
		TokenHash: hash,
		UserAgent: truncate(userAgent, 512),
		RemoteIP:  truncate(remoteIP, 64),
		CreatedAt: now,
		ExpiresAt: expiresAt,
	}); err != nil {
		return LoginResult{}, fmt.Errorf("create session: %w", err)
	}
	_ = s.sessions.DeleteExpiredSessions(ctx, now)
	return LoginResult{Account: account, SessionToken: token, ExpiresAt: expiresAt, PasswordNeedsRehash: needsRehash}, nil
}

func (s *Service) Session(ctx context.Context, token string) (SessionRecord, error) {
	hash, err := tokenHash(token)
	if err != nil {
		return SessionRecord{}, ErrInvalidSession
	}
	session, err := s.sessions.FindSessionByTokenHash(ctx, hash, s.now())
	if err != nil {
		if errors.Is(err, ErrSessionNotFound) {
			return SessionRecord{}, ErrInvalidSession
		}
		return SessionRecord{}, err
	}
	if session.Account.Status != domainidentity.StatusActive {
		return SessionRecord{}, ErrInvalidSession
	}
	return session, nil
}

func (s *Service) Logout(ctx context.Context, token string) error {
	hash, err := tokenHash(token)
	if err != nil {
		return nil
	}
	if err := s.sessions.RevokeSessionByTokenHash(ctx, hash); err != nil && !errors.Is(err, ErrSessionNotFound) {
		return err
	}
	return nil
}

func (s *Service) RevokeAccountSessions(ctx context.Context, accountID string) error {
	if accountID == "" {
		return nil
	}
	if err := s.sessions.RevokeSessionsByAccountID(ctx, accountID); err != nil {
		return fmt.Errorf("revoke account sessions: %w", err)
	}
	return nil
}

func newSessionToken() (string, []byte, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	return token, sum[:], nil
}

func tokenHash(token string) ([]byte, error) {
	if len(token) < 32 || len(token) > 256 {
		return nil, ErrInvalidSession
	}
	if _, err := base64.RawURLEncoding.DecodeString(token); err != nil {
		return nil, ErrInvalidSession
	}
	sum := sha256.Sum256([]byte(token))
	return sum[:], nil
}

func truncate(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max]
}

var ErrSessionNotFound = errors.New("session not found")

// AuthenticateProtocol verifies credentials for non-HTTP protocol adapters
// such as SMTP submission. It performs the same opportunistic password-hash
// upgrade as web login without creating a web session.
func (s *Service) AuthenticateProtocol(ctx context.Context, username, password string) (domainidentity.Account, error) {
	account, needsRehash, err := s.Authenticate(ctx, username, password)
	if err != nil {
		return domainidentity.Account{}, err
	}
	if needsRehash {
		if hash, hashErr := s.passwords.Hash(password); hashErr == nil {
			_ = s.credentials.UpdatePasswordHash(ctx, account.Username, hash)
		}
	}
	return account, nil
}
