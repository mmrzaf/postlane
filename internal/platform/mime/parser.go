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
	"strings"
	"unicode/utf8"

	domainmail "postlane/internal/domain/mail"
)

var (
	ErrMessageTooComplex = errors.New("message MIME structure is too complex")
	ErrPartTooLarge      = errors.New("decoded MIME part exceeds size limit")
)

const (
	defaultMaxParts = 1000
	defaultMaxDepth = 20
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

	isAttachment := disposition == "attachment" || filename != "" || contentID != "" || disposition == "inline" && !strings.HasPrefix(mediaType, "text/")
	if isAttachment {
		content, err := readAllLimited(decodedBody, p.maxPartBytes)
		if err != nil {
			return err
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

	switch mediaType {
	case "text/plain", "text/html":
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
	}

	return nil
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

func decodeHeader(raw string) string {
	if raw == "" {
		return ""
	}
	decoded, err := (&mime.WordDecoder{}).DecodeHeader(raw)
	if err != nil {
		decoded = raw
	}
	return sanitizeText(strings.TrimSpace(decoded))
}

func decodeText(data []byte, charset string) string {
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "iso-8859-1", "latin1", "latin-1":
		runes := make([]rune, len(data))
		for i, b := range data {
			runes[i] = rune(b)
		}
		return sanitizeText(string(runes))
	case "windows-1252", "cp1252":
		return sanitizeText(decodeWindows1252(data))
	default:
		if utf8.Valid(data) {
			return sanitizeText(string(data))
		}
		return sanitizeText(strings.ToValidUTF8(string(data), "�"))
	}
}

func decodeWindows1252(data []byte) string {
	var b strings.Builder
	b.Grow(len(data))
	for _, value := range data {
		if value >= 0x80 && value <= 0x9f {
			b.WriteRune(windows1252[value-0x80])
			continue
		}
		b.WriteRune(rune(value))
	}
	return b.String()
}

var windows1252 = [32]rune{
	'€', '�', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '�', 'Ž', '�',
	'�', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '�', 'ž', 'Ÿ',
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
