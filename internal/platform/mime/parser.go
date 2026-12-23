package mime

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	stdmail "net/mail"
	"strconv"
	"strings"

	domainmail "postlane/internal/domain/mail"
	"postlane/internal/domain/textutil"
)

var (
	ErrMessageTooComplex = errors.New("message MIME structure is too complex")
	ErrPartTooLarge      = errors.New("decoded MIME part exceeds size limit")
)

const (
	defaultMaxParts = 1000
	defaultMaxDepth = 20
	// maxReferences bounds a stored References chain to its newest msg-ids.
	maxReferences = 40
)

type Parser struct {
	maxPartBytes int64
	maxParts     int
	maxDepth     int
}

func NewParser(maxMessageBytes int64) (*Parser, error) {
	if maxMessageBytes <= 0 {
		return nil, fmt.Errorf("max message bytes must be positive")
	}

	return &Parser{
		maxPartBytes: maxMessageBytes,
		maxParts:     defaultMaxParts,
		maxDepth:     defaultMaxDepth,
	}, nil
}

// Parse reads as much of the message as it can. Damage inside one part, such as
// a cut-off attachment, costs only the damaged bytes. An error means part of the
// structure had to be left out; the result then still holds everything that was
// readable, so a broken message is never shown empty or without its sender.
func (p *Parser) Parse(raw []byte) (domainmail.Parsed, error) {
	header, body, headerErr := domainmail.ReadMessage(raw)
	if header == nil {
		return domainmail.Parsed{}, headerErr
	}

	result := domainmail.Parsed{
		InternetMessageID: textutil.ValidText(strings.TrimSpace(header.Get("Message-ID"))),
		InReplyTo:         firstMessageID(header.Get("In-Reply-To")),
		References:        strings.Join(domainmail.MessageIDs(header.Get("References"), maxReferences), " "),
		FromHeader:        displayAddresses(strings.Join(header["From"], ", ")),
		ReplyToHeader:     displayAddresses(header.Get("Reply-To")),
		Subject:           textutil.DecodeHeader(header.Get("Subject")),
	}
	if authors, err := domainmail.Authors(header); err == nil {
		result.Authors = authors
	}
	if date, err := header.Date(); err == nil {
		result.Date = &date
	}

	result.Recipients = appendAddressHeader(result.Recipients, header.Get("To"), domainmail.RecipientTo)
	result.Recipients = appendAddressHeader(result.Recipients, header.Get("Cc"), domainmail.RecipientCC)
	result.Recipients = appendAddressHeader(result.Recipients, header.Get("Bcc"), domainmail.RecipientBCC)

	parts := 0
	walkErr := p.walk(header, bytes.NewReader(body), 0, &parts, &result)
	if mediaType, _ := parseContentType(header.Get("Content-Type")); parts == 1 && strings.HasPrefix(mediaType, "multipart/") {
		// Declared as multipart, but the boundary is missing or never occurs.
		result.TextBody = textutil.DecodeBody(body, "")
	}

	result.TextBody = strings.TrimSpace(result.TextBody)
	result.HTMLBody = strings.TrimSpace(result.HTMLBody)
	if result.TextBody == "" && result.HTMLBody != "" {
		result.DerivedText = TextFromHTML(result.HTMLBody)
	}
	return result, errors.Join(headerErr, walkErr)
}

func (p *Parser) walk(header stdmail.Header, body io.Reader, depth int, parts *int, result *domainmail.Parsed) error {
	if depth > p.maxDepth {
		return ErrMessageTooComplex
	}
	(*parts)++
	if *parts > p.maxParts {
		return ErrMessageTooComplex
	}

	mediaType, params := parseContentType(header.Get("Content-Type"))
	if strings.HasPrefix(mediaType, "multipart/") {
		return p.walkMultipart(params["boundary"], body, depth, parts, result)
	}

	disposition, dispositionParams := parseDisposition(header.Get("Content-Disposition"))
	filename := textutil.DecodeHeader(dispositionParams["filename"])
	if filename == "" {
		filename = textutil.DecodeHeader(params["name"])
	}
	contentID := strings.Trim(strings.TrimSpace(header.Get("Content-ID")), "<>")

	content, err := p.readContent(header.Get("Content-Transfer-Encoding"), body)
	if err != nil {
		return err
	}

	// Only inline text/plain and text/html without a name form the readable
	// body. Every other leaf (a forwarded message/rfc822, a text/calendar
	// invitation, an unnamed PDF) is kept as an attachment, never dropped.
	bodyText := (mediaType == "text/plain" || mediaType == "text/html") &&
		disposition != "attachment" && filename == "" && contentID == ""
	if !bodyText {
		if filename == "" {
			filename = derivedFilename(mediaType, *parts)
		}
		result.Attachments = append(result.Attachments, domainmail.Attachment{
			Filename:    textutil.VisibleText(filename),
			ContentType: textutil.ValidText(mediaType),
			ContentID:   textutil.ValidText(contentID),
			Disposition: textutil.ValidText(disposition),
			Content:     content,
		})
		return nil
	}

	text := textutil.DecodeBody(content, params["charset"])
	if mediaType == "text/plain" {
		result.TextBody = appendBody(result.TextBody, text)
	} else {
		result.HTMLBody = appendBody(result.HTMLBody, text)
	}
	return nil
}

func (p *Parser) walkMultipart(boundary string, body io.Reader, depth int, parts *int, result *domainmail.Parsed) error {
	if boundary == "" {
		return errors.New("multipart content type missing boundary")
	}
	reader := multipart.NewReader(body, boundary)
	for {
		// NextRawPart leaves the transfer encoding to readContent; NextPart
		// would decode quoted-printable itself and fail on the first stray "=".
		part, err := reader.NextRawPart()
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			// The closing boundary may be missing from a truncated message.
			return nil
		}
		if err != nil {
			return fmt.Errorf("read MIME multipart: %w", err)
		}
		if err := p.walk(stdmail.Header(part.Header), part, depth+1, parts, result); err != nil {
			return err
		}
	}
}

// readContent decodes one leaf part. Damage does not lose the readable rest.
func (p *Parser) readContent(encoding string, body io.Reader) ([]byte, error) {
	// Decoding only ever shrinks a part, so the encoded size bounds both.
	data, err := io.ReadAll(io.LimitReader(body, p.maxPartBytes+1))
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("read MIME part: %w", err)
	}
	if int64(len(data)) > p.maxPartBytes {
		return nil, ErrPartTooLarge
	}
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "base64":
		data = decodeBase64(data)
	case "quoted-printable":
		data = decodeQuotedPrintable(data)
	}
	return data, nil
}

// derivedFilename names an attachment the sender left unnamed, so it can be
// listed and downloaded with a sensible extension.
func derivedFilename(mediaType string, part int) string {
	switch mediaType {
	case "message/rfc822", "message/global":
		return "message.eml"
	case "text/calendar":
		return "invite.ics"
	}
	name := "part-" + strconv.Itoa(part)
	if extension, ok := preferredExtensions[mediaType]; ok {
		return name + extension
	}
	// ExtensionsByType is sorted alphabetically, not by preference, so common
	// types are named from the table above first.
	if extensions, err := mime.ExtensionsByType(mediaType); err == nil && len(extensions) > 0 {
		name += extensions[0]
	}
	return name
}

var preferredExtensions = map[string]string{
	"text/plain": ".txt", "text/html": ".html", "text/csv": ".csv",
	"application/pdf": ".pdf", "image/jpeg": ".jpg", "image/png": ".png", "image/gif": ".gif",
}

func firstMessageID(raw string) string {
	return strings.Join(domainmail.MessageIDs(raw, 1), "")
}

func parseContentType(raw string) (string, map[string]string) {
	if strings.TrimSpace(raw) == "" {
		return "text/plain", map[string]string{"charset": "us-ascii"}
	}
	return parseMediaType(raw)
}

func parseDisposition(raw string) (string, map[string]string) {
	if strings.TrimSpace(raw) == "" {
		return "", map[string]string{}
	}
	return parseMediaType(raw)
}

func appendAddressHeader(dst []domainmail.Recipient, raw string, kind domainmail.RecipientType) []domainmail.Recipient {
	mailboxes, err := domainmail.ParseReceivedMailboxes(raw)
	if err != nil {
		return dst
	}
	for _, mailbox := range mailboxes {
		if address := strings.TrimSpace(mailbox.Address); address != "" {
			dst = append(dst, domainmail.Recipient{Type: kind, Address: address})
		}
	}
	return dst
}

// displayAddresses renders an address field as readable text that still parses.
func displayAddresses(raw string) string {
	if mailboxes, err := domainmail.ParseReceivedMailboxes(raw); err == nil {
		return domainmail.FormatMailboxes(mailboxes)
	}
	return textutil.DecodeHeader(raw)
}

func appendBody(existing, value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return existing
	}
	if strings.TrimSpace(existing) == "" {
		return value
	}
	return existing + "\n\n" + value
}
