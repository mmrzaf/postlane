package submission

import (
	"bufio"
	"bytes"
	"fmt"
	"net/mail"
	"net/textproto"
	"strings"
	"time"

	domainmail "postlane/internal/domain/mail"
)

// prepareRawSubmission validates the RFC 5322 header section accepted from an
// authenticated client and fills in the two pieces of sender-generated
// metadata that are routinely omitted by minimal SMTP clients. Transport and
// authentication trace fields are owned by Postlane and are never accepted
// from a submission client.
func (s *Service) prepareRawSubmission(raw []byte, now time.Time) ([]byte, rawHeaderInfo, error) {
	header, err := readRawHeaders(raw)
	if err != nil {
		return nil, rawHeaderInfo{}, fmt.Errorf("%w: %v", ErrInvalidMessage, err)
	}

	for name, values := range header {
		// "From :" is obsolete syntax that many receivers still read as From, so
		// letting it through would carry a second, unchecked sender.
		if !domainmail.ValidFieldName(name) {
			return nil, rawHeaderInfo{}, fmt.Errorf("%w: invalid header field name %q", ErrInvalidMessage, name)
		}
		lower := strings.ToLower(name)
		if forbiddenSubmissionHeader(lower) {
			return nil, rawHeaderInfo{}, fmt.Errorf("%w: %s is controlled by the mail server", ErrInvalidMessage, name)
		}
		if _, singleton := submissionSingletonHeaders[lower]; singleton && len(values) > 1 {
			return nil, rawHeaderInfo{}, fmt.Errorf("%w: duplicate %s header", ErrInvalidMessage, name)
		}
	}

	fromValues := header.Values("From")
	if len(fromValues) != 1 {
		return nil, rawHeaderInfo{}, fmt.Errorf("%w: exactly one From header is required", ErrInvalidMessage)
	}
	from, err := singleFromMailbox(fromValues[0])
	if err != nil {
		return nil, rawHeaderInfo{}, err
	}

	for _, name := range []string{"To", "Cc", "Reply-To"} {
		if value := strings.TrimSpace(header.Get(name)); value != "" {
			// An empty group ("undisclosed-recipients:;") is how clients address
			// a message whose recipients are all blind copies.
			if _, err := domainmail.ParseMailboxes(value); err != nil {
				return nil, rawHeaderInfo{}, fmt.Errorf("%w: invalid %s header", ErrInvalidMessage, name)
			}
		}
	}
	if value := strings.TrimSpace(header.Get("Date")); value != "" {
		if _, err := mail.ParseDate(value); err != nil {
			return nil, rawHeaderInfo{}, fmt.Errorf("%w: invalid Date header", ErrInvalidMessage)
		}
	}
	if value := strings.TrimSpace(header.Get("Message-ID")); value != "" && !validMessageID(value) {
		return nil, rawHeaderInfo{}, fmt.Errorf("%w: invalid Message-ID header", ErrInvalidMessage)
	}
	if value := strings.TrimSpace(header.Get("MIME-Version")); value != "" && !strings.EqualFold(value, "1.0") {
		return nil, rawHeaderInfo{}, fmt.Errorf("%w: unsupported MIME-Version", ErrInvalidMessage)
	}

	var prefix []string
	if len(header.Values("Date")) == 0 {
		prefix = append(prefix, "Date: "+now.UTC().Format(time.RFC1123Z))
	}
	if len(header.Values("Message-ID")) == 0 {
		messageID, err := newInternetMessageID(s.domain)
		if err != nil {
			return nil, rawHeaderInfo{}, fmt.Errorf("generate Message-ID: %w", err)
		}
		prefix = append(prefix, "Message-ID: "+messageID)
	}
	if len(prefix) == 0 {
		return append([]byte(nil), raw...), rawHeaderInfo{From: from}, nil
	}
	added := []byte(strings.Join(prefix, "\r\n") + "\r\n")
	out := make([]byte, 0, len(added)+len(raw))
	out = append(out, added...)
	out = append(out, raw...)
	return out, rawHeaderInfo{From: from}, nil
}

type rawHeaderInfo struct {
	From string
}

var submissionSingletonHeaders = map[string]struct{}{
	"from": {}, "sender": {}, "reply-to": {}, "to": {}, "cc": {}, "subject": {},
	"date": {}, "message-id": {}, "mime-version": {}, "content-type": {},
	"content-transfer-encoding": {},
}

func forbiddenSubmissionHeader(name string) bool {
	switch name {
	case "bcc", "return-path", "sender", "received", "received-spf", "authentication-results", "dkim-signature",
		"arc-seal", "arc-message-signature", "arc-authentication-results", "delivered-to", "x-original-to":
		return true
	}
	return strings.HasPrefix(name, "resent-") || strings.HasPrefix(name, "x-postlane-")
}

func readRawHeaders(raw []byte) (textproto.MIMEHeader, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty message")
	}
	// net/textproto accepts both CRLF and LF input, while SMTP itself normalizes
	// DATA to CRLF. Keeping LF support makes the application service safe for
	// non-SMTP callers and tests without weakening the network protocol parser.
	reader := textproto.NewReader(bufio.NewReader(bytes.NewReader(raw)))
	header, err := reader.ReadMIMEHeader()
	if err != nil {
		return nil, fmt.Errorf("invalid header block: %w", err)
	}
	if len(header) == 0 {
		return nil, fmt.Errorf("missing message headers")
	}
	return header, nil
}

func validMessageID(value string) bool {
	value = strings.TrimSpace(value)
	if len(value) < 5 || len(value) > 998 || value[0] != '<' || value[len(value)-1] != '>' {
		return false
	}
	inside := value[1 : len(value)-1]
	if strings.Count(inside, "@") != 1 {
		return false
	}
	left, right, ok := strings.Cut(inside, "@")
	if !ok || left == "" || right == "" || strings.HasPrefix(right, ".") || strings.HasSuffix(right, ".") {
		return false
	}
	for _, r := range inside {
		if r <= 0x20 || r >= 0x7f || strings.ContainsRune("<>[]()\\,;:\"", r) {
			return false
		}
	}
	return true
}
