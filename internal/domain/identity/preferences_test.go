package identity

import (
	"errors"
	"strings"
	"testing"
)

func TestNormalizeTimeZone(t *testing.T) {
	t.Parallel()
	for _, valid := range []string{"", "UTC", "Asia/Tehran", "America/Argentina/Buenos_Aires", " Europe/Berlin "} {
		if _, err := NormalizeTimeZone(valid); err != nil {
			t.Errorf("NormalizeTimeZone(%q) = %v", valid, err)
		}
	}
	for _, invalid := range []string{"Local", "Mars/Olympus", "../../etc/passwd", strings.Repeat("A", 65)} {
		if _, err := NormalizeTimeZone(invalid); !errors.Is(err, ErrInvalidTimeZone) {
			t.Errorf("NormalizeTimeZone(%q) = %v, want invalid", invalid, err)
		}
	}
}

func TestNormalizeSignature(t *testing.T) {
	t.Parallel()
	got, err := NormalizeSignature("\r\nDana Reyes  \r\nOperations\t\r\n\r\n")
	if err != nil || got != "Dana Reyes\nOperations" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := NormalizeSignature("bell\x07"); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("control character accepted: %v", err)
	}
	if _, err := NormalizeSignature(strings.Repeat("ش", maxSignatureRunes+1)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("overlong signature accepted: %v", err)
	}
}

func TestNormalizeSenderNameRefusesHeaderInjection(t *testing.T) {
	t.Parallel()
	if _, err := NormalizeSenderName("Dana\r\nBcc: victim@example.net"); !errors.Is(err, ErrInvalidSenderName) {
		t.Fatalf("line break accepted: %v", err)
	}
	if got, err := NormalizeSenderName("  رضا احمدی  "); err != nil || got != "رضا احمدی" {
		t.Fatalf("got %q, %v", got, err)
	}
}
