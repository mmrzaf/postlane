package auth

import (
	"context"
	"errors"
	"testing"
)

// FuzzAppCredentialToken feeds arbitrary bearer strings to token verification.
// It must never panic and must reject anything that is not a well-formed token
// for a known credential.
func FuzzAppCredentialToken(f *testing.F) {
	for _, seed := range []string{
		"", "plk_", "plk__", "plk_00112233445566ff_", "plk_00112233445566ff_secret",
		"plk_00112233445566ff_" + string(make([]byte, 200)), "Bearer plk_x", "plk_\x00_\xff",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, token string) {
		service := &Service{appCreds: &appCredRepo{records: map[string]AppCredentialRecord{}, revoked: map[string]bool{}}}
		_, err := service.AuthenticateAppBearer(context.Background(), token)
		if !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("token %q accepted or errored unexpectedly: %v", token, err)
		}
	})
}
