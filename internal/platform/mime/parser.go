package mime

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	stdmail "net/mail"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/htmlindex"
	"golang.org/x/text/transform"

	domainmail "postlane/internal/domain/mail"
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

func (p *Parser) Parse(raw []byte) (domainmail.Parsed, error) {
	msg, err := stdmail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return domainmail.Parsed{}, fmt.Errorf("read RFC 5322 message: %w", err)
	}

	result := domainmail.Parsed{
		InternetMessageID: sanitizeText(strings.TrimSpace(msg.Header.Get("Message-ID"))),
		InReplyTo:         firstMessageID(msg.Header.Get("In-Reply-To")),
		References:        strings.Join(domainmail.MessageIDs(msg.Header.Get("References"), maxReferences), " "),
		FromHeader:        decodeHeader(msg.Header.Get("From")),
		ReplyToHeader:     decodeHeader(msg.Header.Get("Reply-To")),
		Subject:           decodeHeader(msg.Header.Get("Subject")),
	}

	if date, err := msg.Header.Date(); err == nil {
		result.Date = &date
	}

	result.Recipients = appendAddressHeader(result.Recipients, msg.Header.Get("To"), domainmail.RecipientTo)
	result.Recipients = appendAddressHeader(result.Recipients, msg.Header.Get("Cc"), domainmail.RecipientCC)
	result.Recipients = appendAddressHeader(result.Recipients, msg.Header.Get("Bcc"), domainmail.RecipientBCC)

	parts := 0
	if err := p.walk(stdmail.Header(msg.Header), msg.Body, 0, &parts, &result); err != nil {
		return domainmail.Parsed{}, err
	}

	result.TextBody = strings.TrimSpace(result.TextBody)
	result.HTMLBody = strings.TrimSpace(result.HTMLBody)
	if result.TextBody == "" && result.HTMLBody != "" {
		result.DerivedText = TextFromHTML(result.HTMLBody)
	}
	return result, nil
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
	decodedBody := decodeTransferEncoding(header.Get("Content-Transfer-Encoding"), body)

	if strings.HasPrefix(mediaType, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			return fmt.Errorf("multipart content type missing boundary")
		}
		reader := multipart.NewReader(decodedBody, boundary)
		for {
			part, err := reader.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return fmt.Errorf("read MIME multipart: %w", err)
			}
			if err := p.walk(stdmail.Header(part.Header), part, depth+1, parts, result); err != nil {
				_ = part.Close()
				return err
			}
			if err := part.Close(); err != nil {
				return fmt.Errorf("close MIME part: %w", err)
			}
		}
		return nil
	}

	disposition, dispositionParams := parseDisposition(header.Get("Content-Disposition"))
	filename := decodeHeader(dispositionParams["filename"])
	if filename == "" {
		filename = decodeHeader(params["name"])
	}
	contentID := strings.Trim(strings.TrimSpace(header.Get("Content-ID")), "<>")

	// Only inline text/plain and text/html without a name form the readable
	// body. Every other leaf (a forwarded message/rfc822, a text/calendar
	// invitation, an unnamed PDF) is kept as an attachment, never dropped.
	bodyText := (mediaType == "text/plain" || mediaType == "text/html") &&
		disposition != "attachment" && filename == "" && contentID == ""
	if !bodyText {
		content, err := readAllLimited(decodedBody, p.maxPartBytes)
		if err != nil {
			return err
		}
		if filename == "" {
			filename = derivedFilename(mediaType, *parts)
		}
		result.Attachments = append(result.Attachments, domainmail.Attachment{
			Filename:    sanitizeText(filename),
			ContentType: sanitizeText(mediaType),
			ContentID:   sanitizeText(contentID),
			Disposition: sanitizeText(disposition),
			Content:     content,
		})
		return nil
	}

	content, err := readAllLimited(decodedBody, p.maxPartBytes)
	if err != nil {
		return err
	}
	text := decodeText(content, params["charset"])
	if mediaType == "text/plain" {
		result.TextBody = appendBody(result.TextBody, text)
	} else {
		result.HTMLBody = appendBody(result.HTMLBody, text)
	}
	return nil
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
	mediaType, params, err := mime.ParseMediaType(raw)
	if err != nil {
		mediaType = strings.TrimSpace(strings.SplitN(raw, ";", 2)[0])
		params = map[string]string{}
	}
	return strings.ToLower(mediaType), params
}

func parseDisposition(raw string) (string, map[string]string) {
	if strings.TrimSpace(raw) == "" {
		return "", map[string]string{}
	}
	disposition, params, err := mime.ParseMediaType(raw)
	if err != nil {
		disposition = strings.TrimSpace(strings.SplitN(raw, ";", 2)[0])
		params = map[string]string{}
	}
	return strings.ToLower(disposition), params
}

func decodeTransferEncoding(raw string, body io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, body)
	case "quoted-printable":
		return quotedprintable.NewReader(body)
	default:
		return body
	}
}

func readAllLimited(r io.Reader, max int64) ([]byte, error) {
	limited := io.LimitReader(r, max+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("read MIME part: %w", err)
	}
	if int64(len(data)) > max {
		return nil, ErrPartTooLarge
	}
	return data, nil
}

func appendAddressHeader(dst []domainmail.Recipient, raw string, kind domainmail.RecipientType) []domainmail.Recipient {
	if strings.TrimSpace(raw) == "" {
		return dst
	}
	addresses, err := stdmail.ParseAddressList(raw)
	if err != nil {
		return dst
	}
	for _, address := range addresses {
		value := sanitizeText(strings.TrimSpace(address.Address))
		if value == "" {
			continue
		}
		dst = append(dst, domainmail.Recipient{Type: kind, Address: value})
	}
	return dst
}

var headerDecoder = &mime.WordDecoder{CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
	enc := lookupCharset(charset)
	if enc == nil {
		return nil, fmt.Errorf("unsupported charset %q", charset)
	}
	return transform.NewReader(input, enc.NewDecoder()), nil
}}

func decodeHeader(raw string) string {
	if raw == "" {
		return ""
	}
	decoded, err := headerDecoder.DecodeHeader(raw)
	if err != nil {
		decoded = raw
	}
	return sanitizeText(strings.TrimSpace(decoded))
}

// lookupCharset resolves a MIME charset label with the WHATWG table browsers
// use, so mail decodes the way the sender's client most likely rendered it
// (for example iso-8859-1 and us-ascii as windows-1252).
func lookupCharset(label string) encoding.Encoding {
	label = strings.ToLower(strings.TrimSpace(label))
	if label == "" {
		return nil
	}
	enc, err := htmlindex.Get(label)
	if err != nil {
		return nil
	}
	return enc
}

// decodeText converts a text part to UTF-8. Undeclared or unknown charsets are
// read as UTF-8 when valid and otherwise as windows-1252, the most common
// legacy encoding of undeclared 8-bit mail, so no byte is lost to U+FFFD.
func decodeText(data []byte, charset string) string {
	if enc := lookupCharset(charset); enc != nil {
		if decoded, err := enc.NewDecoder().Bytes(data); err == nil {
			return sanitizeText(string(decoded))
		}
	}
	if utf8.Valid(data) {
		return sanitizeText(string(data))
	}
	decoded, err := charmap.Windows1252.NewDecoder().Bytes(data)
	if err != nil {
		return sanitizeText(strings.ToValidUTF8(string(data), "\uFFFD"))
	}
	return sanitizeText(string(decoded))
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

func sanitizeText(value string) string {
	value = strings.ReplaceAll(value, "\x00", "�")
	if utf8.ValidString(value) {
		return value
	}
	return strings.ToValidUTF8(value, "�")
}
