package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	"postlane/internal/domain/addressing"
	"postlane/internal/domain/identifier"
	domainidentity "postlane/internal/domain/identity"
	"postlane/internal/domain/textutil"
)

var (
	ErrInvalidCredentials   = errors.New("invalid credentials")
	ErrInvalidSession       = errors.New("invalid session")
	ErrAuthenticationBusy   = errors.New("authentication capacity exhausted")
	ErrSecondFactorRequired = errors.New("multi-factor authentication is required")
)

type PasswordVerifier interface {
	Hash(password string) (string, error)
	Compare(password, encoded string) (bool, error)
	NeedsRehash(encoded string) bool
}

type SecondFactorVerifier interface {
	Enabled(ctx context.Context, accountID string) (bool, error)
	Verify(ctx context.Context, accountID, scope, code string) (bool, error)
}

type CredentialRepository interface {
	FindCredentialsByUsername(ctx context.Context, username string) (domainidentity.Credentials, error)
	UpdatePasswordHashIfCurrent(ctx context.Context, username, currentHash, passwordHash string) error
}

type SessionRepository interface {
	CreateSession(ctx context.Context, session SessionRecord, authenticatedPasswordHash string, secondFactorVerified bool) error
	FindSessionByTokenHash(ctx context.Context, tokenHash []byte, now time.Time) (SessionRecord, error)
	RevokeSessionByTokenHash(ctx context.Context, tokenHash []byte) error
	DeleteExpiredSessions(ctx context.Context, now time.Time) error
	RevokeSessionsByAccountID(ctx context.Context, accountID string) error
	ListSessionsByAccountID(ctx context.Context, accountID string, now time.Time) ([]SessionRecord, error)
	RevokeSessionByIDAndAccountID(ctx context.Context, accountID, sessionID string) error
}

type SessionRecord struct {
	ID         string
	Account    domainidentity.Account
	TokenHash  []byte
	UserAgent  string
	RemoteIP   string
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
}

// ProtocolIdentity is the result of a successful non-HTTP authentication.
type ProtocolIdentity struct {
	Account domainidentity.Account
	// CredentialVersion is the account credential version that was verified.
	CredentialVersion int64
	// AppCredentialID is set when an application credential authenticated the
	// session; it is then what must stay valid, not the account's version.
	AppCredentialID string
}

type LoginResult struct {
	Account             domainidentity.Account
	SessionToken        string
	ExpiresAt           time.Time
	PasswordNeedsRehash bool
}

type Service struct {
	credentials  CredentialRepository
	sessions     SessionRepository
	passwords    PasswordVerifier
	secondFactor SecondFactorVerifier
	dummyHash    string
	sessionTTL   time.Duration
	now          func() time.Time
	appCreds     AppCredentialRepository
}

func NewService(credentials CredentialRepository, sessions SessionRepository, passwords PasswordVerifier, secondFactor SecondFactorVerifier, sessionTTL time.Duration) (*Service, error) {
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
		credentials:  credentials,
		sessions:     sessions,
		passwords:    passwords,
		secondFactor: secondFactor,
		dummyHash:    dummyHash,
		sessionTTL:   sessionTTL,
		now:          func() time.Time { return time.Now().UTC() },
	}, nil
}

func (s *Service) authenticateCredentials(ctx context.Context, username, password string) (domainidentity.Credentials, bool, error) {
	if len(password) > 1024 {
		if _, err := s.passwords.Compare("postlane-overlong-input", s.dummyHash); passwordCapacityExceeded(err) {
			return domainidentity.Credentials{}, false, ErrAuthenticationBusy
		}
		return domainidentity.Credentials{}, false, ErrInvalidCredentials
	}
	normalized, err := addressing.NormalizeUsername(username)
	if err != nil {
		if _, compareErr := s.passwords.Compare(password, s.dummyHash); passwordCapacityExceeded(compareErr) {
			return domainidentity.Credentials{}, false, ErrAuthenticationBusy
		}
		return domainidentity.Credentials{}, false, ErrInvalidCredentials
	}

	credentials, err := s.credentials.FindCredentialsByUsername(ctx, normalized)
	if errors.Is(err, domainidentity.ErrAccountNotFound) {
		if _, compareErr := s.passwords.Compare(password, s.dummyHash); passwordCapacityExceeded(compareErr) {
			return domainidentity.Credentials{}, false, ErrAuthenticationBusy
		}
		return domainidentity.Credentials{}, false, ErrInvalidCredentials
	}
	if err != nil {
		return domainidentity.Credentials{}, false, err
	}

	ok, err := s.passwords.Compare(password, credentials.PasswordHash)
	if err != nil {
		if passwordCapacityExceeded(err) {
			return domainidentity.Credentials{}, false, ErrAuthenticationBusy
		}
		return domainidentity.Credentials{}, false, fmt.Errorf("verify stored password hash: %w", err)
	}
	// Application accounts have no usable password; they authenticate only
	// through application credentials over SMTP.
	if !ok || credentials.Account.Status != domainidentity.StatusActive || credentials.Account.Kind == domainidentity.KindApplication {
		return domainidentity.Credentials{}, false, ErrInvalidCredentials
	}
	return credentials, s.passwords.NeedsRehash(credentials.PasswordHash), nil
}

// AccountName returns the username as stored when such an account exists, for
// logging a refused sign-in. Anything else typed there stays out of the logs,
// because it is often a password.
func (s *Service) AccountName(ctx context.Context, username string) string {
	normalized, err := addressing.NormalizeUsername(username)
	if err != nil {
		return "(unknown)"
	}
	credentials, err := s.credentials.FindCredentialsByUsername(ctx, normalized)
	if err != nil {
		return "(unknown)"
	}
	return credentials.Account.Username
}

func (s *Service) Authenticate(ctx context.Context, username, password string) (domainidentity.Account, bool, error) {
	credentials, needsRehash, err := s.authenticateCredentials(ctx, username, password)
	if err != nil {
		return domainidentity.Account{}, false, err
	}
	return credentials.Account, needsRehash, nil
}

func (s *Service) Login(ctx context.Context, username, password, secondFactorCode, userAgent, remoteIP string) (LoginResult, error) {
	credentials, needsRehash, err := s.authenticateCredentials(ctx, username, password)
	if err != nil {
		return LoginResult{}, err
	}
	account := credentials.Account
	secondFactorVerified := false
	if s.secondFactor != nil {
		enabled, factorErr := s.secondFactor.Enabled(ctx, account.ID)
		if factorErr != nil {
			return LoginResult{}, fmt.Errorf("check multi-factor status: %w", factorErr)
		}
		if enabled {
			if secondFactorCode == "" {
				return LoginResult{}, ErrSecondFactorRequired
			}
			// Wrong codes count against this password: once it is changed,
			// whoever was guessing no longer gets this far.
			scope := "sign-in " + strconv.FormatInt(credentials.CredentialVersion, 10)
			ok, factorErr := s.secondFactor.Verify(ctx, account.ID, scope, secondFactorCode)
			if factorErr != nil {
				return LoginResult{}, fmt.Errorf("verify multi-factor code: %w", factorErr)
			}
			if !ok {
				return LoginResult{}, ErrInvalidCredentials
			}
			secondFactorVerified = true
		}
	}

	token, hash, err := newSessionToken()
	if err != nil {
		return LoginResult{}, fmt.Errorf("generate session token: %w", err)
	}
	now := s.now()
	expiresAt := now.Add(s.sessionTTL)
	if err := s.sessions.CreateSession(ctx, SessionRecord{
		Account:    account,
		TokenHash:  hash,
		UserAgent:  textutil.StorableText(userAgent, 512),
		RemoteIP:   textutil.StorableText(remoteIP, 64),
		CreatedAt:  now,
		LastSeenAt: now,
		ExpiresAt:  expiresAt,
	}, credentials.PasswordHash, secondFactorVerified); err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			return LoginResult{}, ErrInvalidCredentials
		}
		return LoginResult{}, fmt.Errorf("create session: %w", err)
	}

	// Rehash only after the session transaction has verified that the same
	// password hash is still current. The compare-and-swap update prevents an
	// opportunistic rehash from overwriting a concurrent intentional reset.
	if needsRehash {
		if newHash, hashErr := s.passwords.Hash(password); hashErr == nil {
			_ = s.credentials.UpdatePasswordHashIfCurrent(ctx, account.Username, credentials.PasswordHash, newHash)
		}
	}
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

func (s *Service) ListAccountSessions(ctx context.Context, accountID string) ([]SessionRecord, error) {
	if accountID == "" {
		return nil, ErrInvalidSession
	}
	sessions, err := s.sessions.ListSessionsByAccountID(ctx, accountID, s.now())
	if err != nil {
		return nil, fmt.Errorf("list account sessions: %w", err)
	}
	return sessions, nil
}

func (s *Service) RevokeAccountSession(ctx context.Context, accountID, sessionID string) error {
	if accountID == "" || !identifier.ValidUUID(sessionID) {
		return ErrInvalidSession
	}
	if err := s.sessions.RevokeSessionByIDAndAccountID(ctx, accountID, sessionID); err != nil {
		if errors.Is(err, ErrSessionNotFound) {
			return ErrInvalidSession
		}
		return fmt.Errorf("revoke account session: %w", err)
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

type passwordCapacityError interface {
	PasswordCapacityExceeded() bool
}

func passwordCapacityExceeded(err error) bool {
	if err == nil {
		return false
	}
	var capacity passwordCapacityError
	return errors.As(err, &capacity) && capacity.PasswordCapacityExceeded()
}

var ErrSessionNotFound = errors.New("session not found")

// AuthenticateProtocol verifies credentials for non-HTTP protocol adapters
// such as SMTP submission. It performs the same opportunistic password-hash
// upgrade as web login without creating a web session.
//
// The returned ProtocolIdentity carries the verified credential version.
// Long-lived protocol sessions must present it with every privileged operation
// so a password reset or MFA enablement ends their authority immediately.
func (s *Service) AuthenticateProtocol(ctx context.Context, username, password string) (ProtocolIdentity, error) {
	if identity, ok, err := s.authenticateAppCredential(ctx, username, password); err != nil {
		return ProtocolIdentity{}, err
	} else if ok {
		return identity, nil
	}
	credentials, needsRehash, err := s.authenticateCredentials(ctx, username, password)
	if err != nil {
		return ProtocolIdentity{}, err
	}
	if s.secondFactor != nil {
		enabled, factorErr := s.secondFactor.Enabled(ctx, credentials.Account.ID)
		if factorErr != nil {
			return ProtocolIdentity{}, fmt.Errorf("check protocol multi-factor status: %w", factorErr)
		}
		if enabled {
			return ProtocolIdentity{}, ErrSecondFactorRequired
		}
	}
	if needsRehash {
		if newHash, hashErr := s.passwords.Hash(password); hashErr == nil {
			_ = s.credentials.UpdatePasswordHashIfCurrent(ctx, credentials.Account.Username, credentials.PasswordHash, newHash)
		}
	}
	return ProtocolIdentity{Account: credentials.Account, CredentialVersion: credentials.CredentialVersion}, nil
}
