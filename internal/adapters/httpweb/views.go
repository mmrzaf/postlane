package httpweb

import (
	"hash/fnv"
	"html/template"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	appdelivery "postlane/internal/application/delivery"
	"postlane/internal/application/mailbox"
	"postlane/internal/domain/authentication"
	domainmail "postlane/internal/domain/mail"
)

// senderName is what a message list shows for a correspondent: the display name
// when there is one, otherwise the address.
func senderName(correspondent string) string {
	mailbox, ok := soleMailbox(correspondent)
	switch {
	case !ok:
		return strings.TrimSpace(correspondent)
	case mailbox.Name != "":
		return mailbox.Name
	default:
		return mailbox.Address
	}
}

// senderAddress returns the address part, or "" when the correspondent is
// already a bare address or cannot be parsed.
func senderAddress(correspondent string) string {
	mailbox, ok := soleMailbox(correspondent)
	if !ok || mailbox.Name == "" {
		return ""
	}
	return mailbox.Address
}

func soleMailbox(correspondent string) (domainmail.Mailbox, bool) {
	parsed, err := domainmail.ParseReceivedMailboxes(correspondent)
	if err != nil || len(parsed) != 1 {
		return domainmail.Mailbox{}, false
	}
	return parsed[0], true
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

// longTimeAt is the time in a message's own header: always with the clock, and
// with the date unless it is today's.
func longTimeAt(now, t time.Time, zone *time.Location) string {
	if sameDay(now.In(zone), t.In(zone)) {
		return t.In(zone).Format("15:04")
	}
	return shortTimeAt(now, t, zone) + ", " + t.In(zone).Format("15:04")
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

// verdict is what the sender check comes down to for a reader.
type verdict struct {
	Class  string
	Label  string
	Detail string
}

// senderVerdict explains a DMARC result, the only one that speaks about the
// address people see. A verified sender can still mean harm, and the text says
// so: a green mark must not read as "safe".
func senderVerdict(check mailbox.SenderCheck) verdict {
	domain := check.Domain
	if domain == "" {
		return verdict{"bad", "Unknown sender", "The message does not name one sender, so nothing about it could be checked."}
	}
	switch check.DMARC {
	case authentication.ResultPass:
		return verdict{"good", "Verified sender", "This message really comes from " + domain + ". That does not make its content trustworthy."}
	case authentication.ResultFail:
		return verdict{"bad", "Sender not verified", "This message failed the checks " + domain + " publishes. Someone else may have sent it."}
	case authentication.ResultTempError:
		return verdict{"warn", "Sender not checked", "The records of " + domain + " could not be read when this message arrived."}
	default:
		return verdict{"warn", "Sender not confirmed", domain + " does not publish a policy that would confirm who may send as it."}
	}
}

func checkResult(result authentication.Result) string {
	switch result {
	case authentication.ResultPass:
		return "Passed"
	case authentication.ResultFail:
		return "Failed"
	case authentication.ResultSoftFail:
		return "Probably failed"
	case authentication.ResultNeutral:
		return "No statement"
	case authentication.ResultTempError:
		return "Could not be checked"
	case authentication.ResultPermError:
		return "Broken record"
	default:
		return "Not present"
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
