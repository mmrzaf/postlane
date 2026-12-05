package httpweb

import (
	"testing"
	"time"
)

func TestSenderNameAndAddress(t *testing.T) {
	for _, tc := range []struct{ in, name, address string }{
		{"Maria Costa <maria@acme.example.org>", "Maria Costa", "maria@acme.example.org"},
		{`"Costa, Maria" <maria@acme.example.org>`, "Costa, Maria", "maria@acme.example.org"},
		{"maria@acme.example.org", "maria@acme.example.org", ""},
		{"<maria@acme.example.org>", "maria@acme.example.org", ""},
		{"not an address", "not an address", ""},
		{"", "", ""},
	} {
		if got := senderName(tc.in); got != tc.name {
			t.Errorf("senderName(%q) = %q, want %q", tc.in, got, tc.name)
		}
		if got := senderAddress(tc.in); got != tc.address {
			t.Errorf("senderAddress(%q) = %q, want %q", tc.in, got, tc.address)
		}
	}
}

func TestAvatarInitialAndToneAreStable(t *testing.T) {
	if got := avatarInitial("  řeza"); got != "Ř" {
		t.Errorf("avatarInitial = %q", got)
	}
	if got := avatarInitial("<>"); got != "?" {
		t.Errorf("avatarInitial of symbols = %q", got)
	}
	a, b := avatarTone("Maria <maria@acme.example.org>"), avatarTone("MARIA@acme.example.org")
	if a != b || a < 0 || a >= avatarTones {
		t.Errorf("tones differ or out of range: %d %d", a, b)
	}
}

func TestShortTimeAt(t *testing.T) {
	now := time.Date(2026, 12, 5, 18, 0, 0, 0, time.Local)
	for _, tc := range []struct {
		at   time.Time
		want string
	}{
		{time.Date(2026, 12, 5, 7, 5, 0, 0, time.Local), "07:05"},
		{time.Date(2026, 12, 4, 23, 59, 0, 0, time.Local), "4 Dec"},
		{time.Date(2026, 1, 2, 0, 0, 0, 0, time.Local), "2 Jan"},
		{time.Date(2025, 12, 5, 18, 0, 0, 0, time.Local), "5 Dec 2025"},
	} {
		if got := shortTimeAt(now, tc.at); got != tc.want {
			t.Errorf("shortTimeAt(%v) = %q, want %q", tc.at, got, tc.want)
		}
	}
}

func TestClientName(t *testing.T) {
	for ua, want := range map[string]string{
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36":                 "Chrome on Linux",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36 Edg/120.0":                     "Edge on Windows",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15": "Safari on macOS",
		"Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0":                                                "Firefox on Linux",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Version/17.0 Mobile/15E148 Safari/604.1":   "Safari on iOS",
		"curl/8.5.0": "curl",
		"":           "Unknown client",
		"something":  "Unknown client",
	} {
		if got := clientName(ua); got != want {
			t.Errorf("clientName(%q) = %q, want %q", ua, got, want)
		}
	}
}
