package addressing

import "testing"

func FuzzNormalizeDomain(f *testing.F) {
	for _, seed := range []string{"example.com", "MAIL.Example.COM.", "", "-bad.example", "xn--bcher-kva.example", "a..b"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		value, err := NormalizeDomain(input)
		if err != nil {
			return
		}
		again, err := NormalizeDomain(value)
		if err != nil {
			t.Fatalf("normalized value rejected: %q: %v", value, err)
		}
		if again != value {
			t.Fatalf("normalization not idempotent: %q -> %q", value, again)
		}
	})
}

func FuzzParseAddress(f *testing.F) {
	for _, seed := range []string{"me@example.com", "support+tag@example.com", "A.B@example.com", "bad@@example.com", "<x@example.com>"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		local, domain, full, err := ParseAddress(input)
		if err != nil {
			return
		}
		if local == "" || domain == "" || full != local+"@"+domain {
			t.Fatalf("invalid parse result: %q %q %q", local, domain, full)
		}
		if _, _, full2, err := ParseAddress(full); err != nil || full2 != full {
			t.Fatalf("round trip: %q %v", full2, err)
		}
	})
}
