package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	argon2Version = 19
)

var (
	ErrInvalidPasswordHash       = errors.New("invalid password hash")
	ErrPasswordTooLong           = errors.New("password exceeds maximum length")
	ErrPasswordBusy        error = passwordCapacityError{}
)

type passwordCapacityError struct{}

func (passwordCapacityError) Error() string                  { return "password hashing capacity exhausted" }
func (passwordCapacityError) PasswordCapacityExceeded() bool { return true }

type PasswordParams struct {
	MemoryKiB     uint32
	Iterations    uint32
	Parallelism   uint8
	SaltLength    uint32
	KeyLength     uint32
	MaxConcurrent int
}

func DefaultPasswordParams() PasswordParams {
	return PasswordParams{
		MemoryKiB:     64 * 1024,
		Iterations:    3,
		Parallelism:   4,
		SaltLength:    16,
		KeyLength:     32,
		MaxConcurrent: 4,
	}
}

type PasswordHasher struct {
	params PasswordParams
	random io.Reader
	sem    chan struct{}
}

func NewPasswordHasher(params PasswordParams) (*PasswordHasher, error) {
	if err := validateParams(params); err != nil {
		return nil, err
	}
	return &PasswordHasher{
		params: params,
		random: rand.Reader,
		sem:    make(chan struct{}, params.MaxConcurrent),
	}, nil
}

func (h *PasswordHasher) Hash(password string) (string, error) {
	if len(password) > 1024 {
		return "", ErrPasswordTooLong
	}
	release, err := h.acquire()
	if err != nil {
		return "", err
	}
	defer release()

	salt := make([]byte, h.params.SaltLength)
	if _, err := io.ReadFull(h.random, salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}

	key := argon2.IDKey(
		[]byte(password),
		salt,
		h.params.Iterations,
		h.params.MemoryKiB,
		h.params.Parallelism,
		h.params.KeyLength,
	)

	return encodePHC(h.params, salt, key), nil
}

func (h *PasswordHasher) Compare(password, encoded string) (bool, error) {
	if len(password) > 1024 {
		return false, ErrPasswordTooLong
	}

	params, salt, expected, err := decodePHC(encoded)
	if err != nil {
		return false, err
	}
	release, err := h.acquire()
	if err != nil {
		return false, err
	}
	defer release()

	actual := argon2.IDKey(
		[]byte(password),
		salt,
		params.Iterations,
		params.MemoryKiB,
		params.Parallelism,
		uint32(len(expected)),
	)

	return subtle.ConstantTimeCompare(actual, expected) == 1, nil
}

func (h *PasswordHasher) NeedsRehash(encoded string) bool {
	params, salt, key, err := decodePHC(encoded)
	if err != nil {
		return true
	}

	return params.MemoryKiB != h.params.MemoryKiB ||
		params.Iterations != h.params.Iterations ||
		params.Parallelism != h.params.Parallelism ||
		uint32(len(salt)) != h.params.SaltLength ||
		uint32(len(key)) != h.params.KeyLength
}

// acquireTimeout is how long a hash waits for a free slot. One takes a fraction
// of a second, so a few people signing in together are served in turn, while a
// flood is still refused instead of piling up.
const acquireTimeout = 2 * time.Second

func (h *PasswordHasher) acquire() (func(), error) {
	release := func() { <-h.sem }
	select {
	case h.sem <- struct{}{}:
		return release, nil
	default:
	}
	timer := time.NewTimer(acquireTimeout)
	defer timer.Stop()
	select {
	case h.sem <- struct{}{}:
		return release, nil
	case <-timer.C:
		return nil, ErrPasswordBusy
	}
}

func encodePHC(params PasswordParams, salt, key []byte) string {
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2Version,
		params.MemoryKiB,
		params.Iterations,
		params.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	)
}

func decodePHC(encoded string) (PasswordParams, []byte, []byte, error) {
	// Stored hashes are schema-bounded too, but keep this parser safe when used
	// independently so malformed input cannot force unbounded allocations.
	if len(encoded) == 0 || len(encoded) > 1024 {
		return PasswordParams{}, nil, nil, ErrInvalidPasswordHash
	}

	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return PasswordParams{}, nil, nil, ErrInvalidPasswordHash
	}

	if parts[2] != "v=19" {
		return PasswordParams{}, nil, nil, ErrInvalidPasswordHash
	}

	params, err := parseParams(parts[3])
	if err != nil {
		return PasswordParams{}, nil, nil, err
	}

	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil {
		return PasswordParams{}, nil, nil, ErrInvalidPasswordHash
	}
	key, err := base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if err != nil {
		return PasswordParams{}, nil, nil, ErrInvalidPasswordHash
	}

	params.SaltLength = uint32(len(salt))
	params.KeyLength = uint32(len(key))
	if err := validateDecodedParams(params); err != nil {
		return PasswordParams{}, nil, nil, err
	}

	return params, salt, key, nil
}

func parseParams(raw string) (PasswordParams, error) {
	var params PasswordParams
	seen := map[string]bool{}

	for _, item := range strings.Split(raw, ",") {
		kv := strings.SplitN(item, "=", 2)
		if len(kv) != 2 || seen[kv[0]] {
			return PasswordParams{}, ErrInvalidPasswordHash
		}
		seen[kv[0]] = true

		value, err := strconv.ParseUint(kv[1], 10, 32)
		if err != nil {
			return PasswordParams{}, ErrInvalidPasswordHash
		}

		switch kv[0] {
		case "m":
			params.MemoryKiB = uint32(value)
		case "t":
			params.Iterations = uint32(value)
		case "p":
			if value > 255 {
				return PasswordParams{}, ErrInvalidPasswordHash
			}
			params.Parallelism = uint8(value)
		default:
			return PasswordParams{}, ErrInvalidPasswordHash
		}
	}

	if !seen["m"] || !seen["t"] || !seen["p"] {
		return PasswordParams{}, ErrInvalidPasswordHash
	}

	return params, nil
}

func validateParams(params PasswordParams) error {
	if params.MemoryKiB < 64*1024 || params.MemoryKiB > 2*1024*1024 {
		return fmt.Errorf("argon2 memory must be between 65536 KiB and 2097152 KiB")
	}
	if params.Iterations < 1 || params.Iterations > 10 {
		return fmt.Errorf("argon2 iterations must be between 1 and 10")
	}
	if params.Parallelism < 1 || params.Parallelism > 64 {
		return fmt.Errorf("argon2 parallelism must be between 1 and 64")
	}
	if params.SaltLength < 16 || params.SaltLength > 64 {
		return fmt.Errorf("argon2 salt length must be between 16 and 64 bytes")
	}
	if params.KeyLength < 16 || params.KeyLength > 64 {
		return fmt.Errorf("argon2 key length must be between 16 and 64 bytes")
	}
	if params.MaxConcurrent < 1 || params.MaxConcurrent > 128 {
		return fmt.Errorf("argon2 max concurrency must be between 1 and 128")
	}
	return nil
}

func validateDecodedParams(params PasswordParams) error {
	if params.MemoryKiB < 8*uint32(params.Parallelism) || params.MemoryKiB > 2*1024*1024 {
		return ErrInvalidPasswordHash
	}
	if params.Iterations < 1 || params.Iterations > 10 {
		return ErrInvalidPasswordHash
	}
	if params.Parallelism < 1 || params.Parallelism > 64 {
		return ErrInvalidPasswordHash
	}
	if params.SaltLength < 8 || params.SaltLength > 64 {
		return ErrInvalidPasswordHash
	}
	if params.KeyLength < 16 || params.KeyLength > 64 {
		return ErrInvalidPasswordHash
	}
	return nil
}
