package textutil

import "testing"

func TestVisibleTextShowsTheRealExtension(t *testing.T) {
	for value, want := range map[string]string{
		"invoice\u202efdp.exe":   "invoicefdp.exe",
		"a\u2066b\u2069\r\n.pdf": "ab.pdf",
		"گزارش\u200cها.pdf":      "گزارش\u200cها.pdf", // the joiner is part of the word
		"bad\xff.txt":            "bad\uFFFD.txt",
	} {
		if got := VisibleText(value); got != want {
			t.Errorf("VisibleText(%q) = %q, want %q", value, got, want)
		}
	}
}
