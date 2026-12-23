package mail

import (
	stdmail "net/mail"
	"net/url"
	"strings"

	"postlane/internal/domain/addressing"
	"postlane/internal/domain/textutil"
)

// Unsubscribe is how a mailing list says to leave it (RFC 2369): a message to
// send, a web page, or both.
type Unsubscribe struct {
	// Address, Subject and Body describe the message; Address is empty when
	// the list accepts none.
	Address string
	Subject string
	Body    string
	URL     string
}

// ParseUnsubscribe reads the List-Unsubscribe field. The value is the sender's
// claim, so only a single plain address and https links are taken from it.
func ParseUnsubscribe(header stdmail.Header) Unsubscribe {
	var result Unsubscribe
	value := header.Get("List-Unsubscribe")
	for {
		_, rest, open := strings.Cut(value, "<")
		target, after, closed := strings.Cut(rest, ">")
		if !open || !closed {
			return result
		}
		value = after
		// Long links are folded, which leaves white space inside them.
		link, err := url.Parse(strings.Join(strings.Fields(target), ""))
		if err != nil {
			continue
		}
		switch strings.ToLower(link.Scheme) {
		case "https":
			if result.URL == "" && link.Host != "" && link.User == nil {
				result.URL = link.String()
			}
		case "mailto":
			if result.Address == "" {
				result.Address, result.Subject, result.Body = parseMailto(link)
			}
		}
	}
}

func parseMailto(link *url.URL) (address, subject, body string) {
	raw, err := url.PathUnescape(link.Opaque)
	if err != nil {
		return "", "", ""
	}
	if address, err = addressing.NormalizeMailbox(raw); err != nil {
		return "", "", ""
	}
	// RFC 6068: "+" is a plus sign in mailto, not a space.
	query, err := url.ParseQuery(strings.ReplaceAll(link.RawQuery, "+", "%2B"))
	if err != nil {
		return address, "", ""
	}
	for name, values := range query {
		switch strings.ToLower(name) {
		case "subject":
			subject = strings.Join(strings.Fields(textutil.StorableText(values[0], 500)), " ")
		case "body":
			body = textutil.StorableText(values[0], 2000)
		}
	}
	return address, subject, body
}
