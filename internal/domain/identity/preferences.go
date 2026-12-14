package identity

import (
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxSignatureRunes  = 2000
	maxSenderNameRunes = 200
	maxTimeZoneBytes   = 64
)

// NormalizeDisplayName trims a display name and checks its length.
func NormalizeDisplayName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || utf8.RuneCountInString(name) > 200 || hasControl(name, false) {
		return "", ErrInvalidDisplayName
	}
	return name, nil
}

// NormalizeTimeZone accepts an IANA zone name such as "Asia/Tehran", or empty
// for the server default. "Local" is refused: it names the server's zone, not
// a place.
func NormalizeTimeZone(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", nil
	}
	if len(name) > maxTimeZoneBytes || name == "Local" {
		return "", ErrInvalidTimeZone
	}
	if _, err := time.LoadLocation(name); err != nil {
		return "", ErrInvalidTimeZone
	}
	return name, nil
}

// NormalizeSignature turns a signature into LF-separated plain text without
// trailing blank space.
func NormalizeSignature(text string) (string, error) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = strings.TrimRightFunc(line, unicode.IsSpace)
	}
	text = strings.Trim(strings.Join(lines, "\n"), "\n")
	if !utf8.ValidString(text) || utf8.RuneCountInString(text) > maxSignatureRunes || hasControl(text, true) {
		return "", ErrInvalidSignature
	}
	return text, nil
}

// NormalizeSenderName checks the name shown in From for one address; empty
// means the account's display name.
func NormalizeSenderName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if utf8.RuneCountInString(name) > maxSenderNameRunes || hasControl(name, false) {
		return "", ErrInvalidSenderName
	}
	return name, nil
}

func hasControl(text string, allowNewline bool) bool {
	for _, r := range text {
		if r == '\n' && allowNewline {
			continue
		}
		if r == '\t' {
			continue
		}
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}
