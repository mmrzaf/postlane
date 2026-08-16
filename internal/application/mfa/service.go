package mfa

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // TOTP interoperability requires HMAC-SHA-1 by default (RFC 6238).
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

var (
	ErrNotConfigured  = errors.New("multi-factor authentication is not configured")
	ErrNotEnabled     = errors.New("multi-factor authentication is not enabled")
	ErrInvalidCode    = errors.New("invalid authenticator or recovery code")
	ErrAlreadyEnabled = errors.New("multi-factor authentication is already enabled")
)

type Protector interface {
	Seal([]byte) ([]byte, error)
	Open([]byte) ([]byte, error)
}

type Repository interface {
	Find(ctx context.Context, accountID string) (Record, error)
	SavePending(ctx context.Context, accountID string, encryptedSecret []byte, now time.Time) error
	Enable(ctx context.Context, accountID, keepSessionID string, recoveryHashes [][]byte, now time.Time) error
	Disable(ctx context.Context, accountID string) error
	ConsumeRecoveryCode(ctx context.Context, accountID string, hash []byte, now time.Time) (bool, error)
}

type Record struct {
	EncryptedSecret []byte
	Enabled         bool
	RecoveryLeft    int
	CreatedAt       time.Time
	EnabledAt       *time.Time
}

type Status struct {
	Enabled      bool
	Pending      bool
	RecoveryLeft int
}

type Setup struct {
	Secret     string
	URI        string
	Issuer     string
	Account    string
	Configured bool
}

type Service struct {
	repo      Repository
	protector Protector
	issuer    string
	now       func() time.Time
}

func NewService(repo Repository, protector Protector, issuer string) (*Service, error) {
	if repo == nil || protector == nil {
		return nil, ErrNotConfigured
	}
	issuer = strings.TrimSpace(issuer)
	if issuer == "" || len(issuer) > 100 {
		return nil, errors.New("MFA issuer is required")
	}
	return &Service{repo: repo, protector: protector, issuer: issuer, now: func() time.Time { return time.Now().UTC() }}, nil
}

func (s *Service) Status(ctx context.Context, accountID string) (Status, error) {
	record, err := s.repo.Find(ctx, accountID)
	if errors.Is(err, ErrNotEnabled) {
		return Status{}, nil
	}
	if err != nil {
		return Status{}, err
	}
	return Status{Enabled: record.Enabled, Pending: !record.Enabled && len(record.EncryptedSecret) > 0, RecoveryLeft: record.RecoveryLeft}, nil
}

func (s *Service) Enabled(ctx context.Context, accountID string) (bool, error) {
	status, err := s.Status(ctx, accountID)
	return status.Enabled, err
}

func (s *Service) BeginSetup(ctx context.Context, accountID, account string) (Setup, error) {
	if strings.TrimSpace(accountID) == "" || strings.TrimSpace(account) == "" {
		return Setup{}, errors.New("account identity is required")
	}
	secret := make([]byte, 20)
	if _, err := rand.Read(secret); err != nil {
		return Setup{}, fmt.Errorf("generate TOTP secret: %w", err)
	}
	encrypted, err := s.protector.Seal(secret)
	if err != nil {
		return Setup{}, fmt.Errorf("encrypt TOTP secret: %w", err)
	}
	if err := s.repo.SavePending(ctx, accountID, encrypted, s.now()); err != nil {
		return Setup{}, fmt.Errorf("save pending TOTP setup: %w", err)
	}
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
	label := s.issuer + ":" + account
	uri := "otpauth://totp/" + url.PathEscape(label) + "?" + url.Values{
		"secret":    {encoded},
		"issuer":    {s.issuer},
		"algorithm": {"SHA1"},
		"digits":    {"6"},
		"period":    {"30"},
	}.Encode()
	return Setup{Secret: encoded, URI: uri, Issuer: s.issuer, Account: account, Configured: true}, nil
}

func (s *Service) ConfirmSetup(ctx context.Context, accountID, keepSessionID, code string) ([]string, error) {
	record, err := s.repo.Find(ctx, accountID)
	if err != nil {
		return nil, err
	}
	secret, err := s.protector.Open(record.EncryptedSecret)
	if err != nil {
		return nil, fmt.Errorf("decrypt TOTP secret: %w", err)
	}
	if !verifyTOTP(secret, code, s.now()) {
		return nil, ErrInvalidCode
	}
	codes := make([]string, 10)
	hashes := make([][]byte, 10)
	for i := range codes {
		code, err := newRecoveryCode()
		if err != nil {
			return nil, fmt.Errorf("generate recovery code: %w", err)
		}
		codes[i] = code
		hash := recoveryHash(code)
		hashes[i] = hash[:]
	}
	if err := s.repo.Enable(ctx, accountID, keepSessionID, hashes, s.now()); err != nil {
		return nil, fmt.Errorf("enable MFA: %w", err)
	}
	return codes, nil
}

func (s *Service) Verify(ctx context.Context, accountID, code string) (bool, error) {
	record, err := s.repo.Find(ctx, accountID)
	if errors.Is(err, ErrNotEnabled) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !record.Enabled {
		return false, nil
	}
	secret, decryptErr := s.protector.Open(record.EncryptedSecret)
	if decryptErr == nil && verifyTOTP(secret, code, s.now()) {
		return true, nil
	}
	// Recovery codes are independent of the encrypted TOTP secret, so a user
	// can still recover if that secret row is damaged. The master key itself
	// remains a production secret that must be backed up with configuration.
	hash := recoveryHash(code)
	used, err := s.repo.ConsumeRecoveryCode(ctx, accountID, hash[:], s.now())
	if err != nil {
		return false, err
	}
	if used {
		return true, nil
	}
	if decryptErr != nil {
		return false, fmt.Errorf("decrypt TOTP secret: %w", decryptErr)
	}
	return false, nil
}

func (s *Service) Disable(ctx context.Context, accountID string) error {
	if err := s.repo.Disable(ctx, accountID); err != nil {
		return fmt.Errorf("disable MFA: %w", err)
	}
	return nil
}

func verifyTOTP(secret []byte, value string, now time.Time) bool {
	value = strings.TrimSpace(value)
	if len(value) != 6 {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	counter := now.Unix() / 30
	for offset := int64(-1); offset <= 1; offset++ {
		candidate := counter + offset
		if candidate < 0 {
			continue
		}
		if hmac.Equal([]byte(totpCode(secret, uint64(candidate))), []byte(value)) {
			return true
		}
	}
	return false
}

func totpCode(secret []byte, counter uint64) string {
	var input [8]byte
	binary.BigEndian.PutUint64(input[:], counter)
	mac := hmac.New(sha1.New, secret)
	_, _ = mac.Write(input[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (uint32(sum[offset])&0x7f)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", value%1_000_000)
}

func newRecoveryCode() (string, error) {
	raw := make([]byte, 10)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)
	return strings.Join([]string{encoded[0:4], encoded[4:8], encoded[8:12], encoded[12:16]}, "-"), nil
}

func recoveryHash(code string) [32]byte {
	normalized := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
	return sha256.Sum256([]byte(normalized))
}
