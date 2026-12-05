package textutil

import (
	"testing"
	"unicode/utf8"
)

func TestTruncateUTF8NeverSplitsRunes(t *testing.T) {
	value := "aé世🙂z"
	for max := 0; max <= len(value)+1; max++ {
		got := TruncateUTF8(value, max)
		if !utf8.ValidString(got) || len(got) > max {
			t.Fatalf("max=%d got %q (valid=%v)", max, got, utf8.ValidString(got))
		}
	}
	if got := TruncateUTF8(value, len(value)); got != value {
		t.Fatalf("got %q", got)
	}
}

func TestStorableTextRepairsRemoteInput(t *testing.T) {
	got := StorableText("450 bad\xffbyte\x00 "+"é", 12)
	if !utf8.ValidString(got) || len(got) > 12 {
		t.Fatalf("got %q", got)
	}
	for _, r := range got {
		if r == 0 {
			t.Fatal("NUL survived")
		}
	}
}
