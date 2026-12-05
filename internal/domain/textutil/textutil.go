// Package textutil holds the small text-safety helpers shared by adapters that
// store untrusted, remotely supplied strings in PostgreSQL TEXT columns.
package textutil

import (
	"strings"
	"unicode/utf8"
)

// TruncateUTF8 shortens value to at most max bytes without splitting a rune.
func TruncateUTF8(value string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(value) <= max {
		return value
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}

// StorableText makes untrusted text acceptable to PostgreSQL TEXT: invalid
// UTF-8 and NUL bytes become U+FFFD, then the result is cut to max bytes on a
// rune boundary.
func StorableText(value string, max int) string {
	value = strings.ToValidUTF8(value, "�")
	value = strings.ReplaceAll(value, "\x00", "�")
	return TruncateUTF8(value, max)
}
