package addressing

import "testing"

func TestNormalizeDomain(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "normalizes case", input: "Example.COM", want: "example.com"},
		{name: "trailing dot", input: "example.com.", want: "example.com"},
		{name: "punycode", input: "xn--bcher-kva.example", want: "xn--bcher-kva.example"},
		{name: "empty label", input: "example..com", wantErr: true},
		{name: "bad hyphen", input: "-example.com", wantErr: true},
		{name: "unicode must be punycode", input: "bücher.example", wantErr: true},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := NormalizeDomain(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeDomain() error = %v", err)
			}
			if got != tt.want {
				t.Fatalf("NormalizeDomain() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseOwnedAddress(t *testing.T) {
	t.Parallel()

	local, full, err := ParseOwnedAddress("Support@EXAMPLE.com", "example.com")
	if err != nil {
		t.Fatalf("ParseOwnedAddress() error = %v", err)
	}
	if local != "support" {
		t.Fatalf("local = %q, want support", local)
	}
	if full != "support@example.com" {
		t.Fatalf("full = %q, want support@example.com", full)
	}

	if _, _, err := ParseOwnedAddress("support@other.example", "example.com"); err == nil {
		t.Fatal("expected domain mismatch error")
	}
}

func TestNormalizeUsername(t *testing.T) {
	t.Parallel()

	got, err := NormalizeUsername(" Alice.Admin ")
	if err != nil {
		t.Fatalf("NormalizeUsername() error = %v", err)
	}
	if got != "alice.admin" {
		t.Fatalf("NormalizeUsername() = %q", got)
	}

	for _, bad := range []string{"", ".alice", "alice-", "alice@example.com", "alice smith"} {
		if _, err := NormalizeUsername(bad); err == nil {
			t.Fatalf("NormalizeUsername(%q) expected error", bad)
		}
	}
}

func TestParseAddressAndPlusAddressing(t *testing.T) {
	t.Parallel()

	local, domain, full, err := ParseAddress("Support+GitHub@EXAMPLE.com")
	if err != nil {
		t.Fatalf("ParseAddress() error = %v", err)
	}
	if local != "support+github" || domain != "example.com" || full != "support+github@example.com" {
		t.Fatalf("ParseAddress() = %q %q %q", local, domain, full)
	}

	base, tag, ok := SplitPlusAddress(local)
	if !ok || base != "support" || tag != "github" {
		t.Fatalf("SplitPlusAddress() = %q %q %t", base, tag, ok)
	}
}
