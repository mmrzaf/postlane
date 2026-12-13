package httpweb

import (
	"hash/fnv"
	"html/template"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	appdelivery "postlane/internal/application/delivery"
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

// shortTimeAt renders a timestamp compactly in zone: the time today, the day
// and month this year, and the full date otherwise.
func shortTimeAt(now, t time.Time, zone *time.Location) string {
	now, t = now.In(zone), t.In(zone)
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

// webURL finds http and https links in plain text. The match stops at
// whitespace and at characters that cannot appear unescaped in a URL.
var webURL = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"'\x60]+`)

// linkify escapes plain text and turns its web links into anchors that open
// in a new tab without telling the target where they came from. Punctuation
// that usually ends a sentence is left out of the link, as is a closing
// bracket without its opening one.
func linkify(text string) template.HTML {
	var out strings.Builder
	last := 0
	for _, match := range webURL.FindAllStringIndex(text, -1) {
		start, end := match[0], trimLinkEnd(text[match[0]:match[1]])+match[0]
		out.WriteString(template.HTMLEscapeString(text[last:start]))
		link := template.HTMLEscapeString(text[start:end])
		out.WriteString(`<a href="` + link + `" target="_blank" rel="noopener noreferrer nofollow">` + link + `</a>`)
		last = end
	}
	out.WriteString(template.HTMLEscapeString(text[last:]))
	return template.HTML(out.String())
}

func trimLinkEnd(link string) int {
	end := len(link)
	for end > 0 {
		switch link[end-1] {
		case '.', ',', ';', ':', '!', '?':
			end--
			continue
		case ')', ']':
			open := map[byte]byte{')': '(', ']': '['}[link[end-1]]
			if strings.Count(link[:end], string(open)) < strings.Count(link[:end], string(link[end-1])) {
				end--
				continue
			}
		}
		break
	}
	return end
}

// deliveryLabel is how the message page names a recipient's delivery state.
// Accepted is not Delivered: the remote server took the message, which says
// nothing about its inbox.
func deliveryLabel(state appdelivery.RecipientState) string {
	switch state {
	case appdelivery.StateDeliveredLocally:
		return "Delivered"
	case appdelivery.StateRemotelyAccepted:
		return "Accepted"
	case appdelivery.StateQueued:
		return "Queued"
	case appdelivery.StateAttempting:
		return "Sending"
	case appdelivery.StateDeferred:
		return "Retrying"
	case appdelivery.StateFailed:
		return "Not delivered"
	case appdelivery.StateExpired:
		return "Expired"
	default:
		return "No record"
	}
}

// badgeCount keeps an unread badge short; the exact number is in the
// accessible text beside it.
func badgeCount(n int) string {
	if n > 999 {
		return "999+"
	}
	return strconv.Itoa(n)
}
