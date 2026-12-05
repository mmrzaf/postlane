package httpweb

import (
	"hash/fnv"
	"net/mail"
	"strings"
	"time"
	"unicode"
)

// senderName is what a message list shows for a correspondent: the display name
// when there is one, otherwise the address.
func senderName(correspondent string) string {
	correspondent = strings.TrimSpace(correspondent)
	if parsed, err := mail.ParseAddress(correspondent); err == nil {
		if name := strings.TrimSpace(parsed.Name); name != "" {
			return name
		}
		return parsed.Address
	}
	return correspondent
}

// senderAddress returns the address part, or "" when the correspondent is
// already a bare address or cannot be parsed.
func senderAddress(correspondent string) string {
	parsed, err := mail.ParseAddress(strings.TrimSpace(correspondent))
	if err != nil || strings.TrimSpace(parsed.Name) == "" {
		return ""
	}
	return parsed.Address
}

// avatarInitial is the first letter or digit of the name, upper-cased.
func avatarInitial(name string) string {
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return strings.ToUpper(string(r))
		}
	}
	return "?"
}

const avatarTones = 6

// avatarTone gives each correspondent a stable colour so a long list is easier
// to scan.
func avatarTone(correspondent string) int {
	key := strings.ToLower(senderAddress(correspondent))
	if key == "" {
		key = strings.ToLower(senderName(correspondent))
	}
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(key))
	return int(hash.Sum32() % avatarTones)
}

// shortTimeAt renders a timestamp compactly: the time today, the day and month
// this year, and the full date otherwise.
func shortTimeAt(now, t time.Time) string {
	now, t = now.Local(), t.Local()
	switch {
	case sameDay(now, t):
		return t.Format("15:04")
	case t.Year() == now.Year():
		return t.Format("2 Jan")
	default:
		return t.Format("2 Jan 2006")
	}
}

func sameDay(a, b time.Time) bool {
	ay, am, ad := a.Date()
	by, bm, bd := b.Date()
	return ay == by && am == bm && ad == bd
}

// clientName turns a User-Agent into "Chrome on Linux" for the session list.
// It is a display aid, not a security signal.
func clientName(userAgent string) string {
	ua := userAgent
	if strings.TrimSpace(ua) == "" {
		return "Unknown client"
	}
	browser := ""
	for _, candidate := range []struct{ token, name string }{
		{"Edg/", "Edge"}, {"OPR/", "Opera"}, {"Firefox/", "Firefox"}, {"Chrome/", "Chrome"},
		{"Chromium/", "Chromium"}, {"Safari/", "Safari"}, {"curl/", "curl"},
	} {
		if strings.Contains(ua, candidate.token) {
			browser = candidate.name
			break
		}
	}
	system := ""
	for _, candidate := range []struct{ token, name string }{
		{"Android", "Android"}, {"iPhone", "iOS"}, {"iPad", "iPadOS"}, {"Windows", "Windows"},
		{"Mac OS X", "macOS"}, {"CrOS", "ChromeOS"}, {"Linux", "Linux"},
	} {
		if strings.Contains(ua, candidate.token) {
			system = candidate.name
			break
		}
	}
	switch {
	case browser != "" && system != "":
		return browser + " on " + system
	case browser != "":
		return browser
	case system != "":
		return system
	default:
		return "Unknown client"
	}
}
