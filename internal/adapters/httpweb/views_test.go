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

func TestShortTimeAtUsesTheReadersZone(t *testing.T) {
	tehran, err := time.LoadLocation("Asia/Tehran")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		at   time.Time
		zone *time.Location
		want string
	}{
		{time.Date(2026, 12, 5, 7, 5, 0, 0, time.UTC), time.UTC, "07:05"},
		{time.Date(2026, 12, 4, 23, 59, 0, 0, time.UTC), time.UTC, "4 Dec"},
		{time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC), time.UTC, "2 Jan"},
		{time.Date(2025, 12, 5, 18, 0, 0, 0, time.UTC), time.UTC, "5 Dec 2025"},
		// 22:00 UTC on 4 Dec is 01:30 on 5 Dec in Tehran: today there.
		{time.Date(2026, 12, 4, 22, 0, 0, 0, time.UTC), tehran, "01:30"},
	} {
		if got := shortTimeAt(now, tc.at, tc.zone); got != tc.want {
			t.Errorf("shortTimeAt(%v, %v) = %q, want %q", tc.at, tc.zone, got, tc.want)
		}
	}
}

func TestLinkify(t *testing.T) {
	for in, want := range map[string]string{
		"see https://example.org/a?b=1&c=2.":   `see <a href="https://example.org/a?b=1&amp;c=2" target="_blank" rel="noopener noreferrer nofollow">https://example.org/a?b=1&amp;c=2</a>.`,
		"(https://example.org/wiki/Go_(lang))": `(<a href="https://example.org/wiki/Go_(lang)" target="_blank" rel="noopener noreferrer nofollow">https://example.org/wiki/Go_(lang)</a>)`,
		"<script>http://x.test</script>":       `&lt;script&gt;<a href="http://x.test" target="_blank" rel="noopener noreferrer nofollow">http://x.test</a>&lt;/script&gt;`,
		`javascript:alert(1) and "quoted"`:     `javascript:alert(1) and &#34;quoted&#34;`,
		"https://a.test\"onmouseover=x":        `<a href="https://a.test" target="_blank" rel="noopener noreferrer nofollow">https://a.test</a>&#34;onmouseover=x`,
	} {
		if got := string(linkify(in)); got != want {
			t.Errorf("linkify(%q)\n got %s\nwant %s", in, got, want)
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

func TestBadgeCountStaysShort(t *testing.T) {
	for n, want := range map[int]string{0: "0", 7: "7", 999: "999", 1000: "999+", 24296: "999+"} {
		if got := badgeCount(n); got != want {
			t.Errorf("badgeCount(%d) = %q, want %q", n, got, want)
		}
	}
}
