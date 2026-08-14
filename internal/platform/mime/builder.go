package mime

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	stdmime "mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/textproto"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	domaindelivery "postlane/internal/domain/delivery"
	domainmail "postlane/internal/domain/mail"
)

type Builder struct {
	domain string
}

func NewBuilder(domain string) (*Builder, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" || strings.ContainsAny(domain, "\r\n") {
		return nil, errors.New("mime builder domain is required")
	}
	return &Builder{domain: domain}, nil
}

func (b *Builder) Build(input domainmail.BuildInput) ([]byte, error) {
	if err := validateHeaderValue(input.From); err != nil {
		return nil, fmt.Errorf("from: %w", err)
	}
	if strings.TrimSpace(input.MessageID) == "" || strings.ContainsAny(input.MessageID, "\r\n") {
		return nil, errors.New("message id is required")
	}
	if strings.TrimSpace(input.DateHeader) == "" || strings.ContainsAny(input.DateHeader, "\r\n") {
		return nil, errors.New("date header is required")
	}
	for _, value := range append(append([]string(nil), input.To...), input.CC...) {
		if err := validateHeaderValue(value); err != nil {
			return nil, fmt.Errorf("recipient header: %w", err)
		}
	}
	if strings.ContainsAny(input.InReplyTo+input.References+input.AutoSubmitted, "\r\n") {
		return nil, errors.New("optional headers contain line breaks")
	}

	var out bytes.Buffer
	if err := writeHeader(&out, "From", input.From); err != nil {
		return nil, err
	}
	if len(input.To) > 0 {
		if err := writeHeader(&out, "To", strings.Join(input.To, ", ")); err != nil {
			return nil, err
		}
	}
	if len(input.CC) > 0 {
		if err := writeHeader(&out, "Cc", strings.Join(input.CC, ", ")); err != nil {
			return nil, err
		}
	}
	if err := writeHeader(&out, "Subject", encodeHeaderText(input.Subject)); err != nil {
		return nil, err
	}
	if err := writeHeader(&out, "Date", input.DateHeader); err != nil {
		return nil, err
	}
	if err := writeHeader(&out, "Message-ID", input.MessageID); err != nil {
		return nil, err
	}
	if strings.TrimSpace(input.InReplyTo) != "" {
		if err := writeHeader(&out, "In-Reply-To", strings.TrimSpace(input.InReplyTo)); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(input.References) != "" {
		if err := writeHeader(&out, "References", strings.TrimSpace(input.References)); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(input.AutoSubmitted) != "" {
		if err := writeHeader(&out, "Auto-Submitted", strings.TrimSpace(input.AutoSubmitted)); err != nil {
			return nil, err
		}
	}
	if err := writeHeader(&out, "MIME-Version", "1.0"); err != nil {
		return nil, err
	}

	if len(input.Attachments) == 0 {
		if err := writeHeader(&out, "Content-Type", `text/plain; charset="utf-8"`); err != nil {
			return nil, err
		}
		if err := writeHeader(&out, "Content-Transfer-Encoding", "quoted-printable"); err != nil {
			return nil, err
		}
		out.WriteString("\r\n")
		if err := writeQuotedPrintable(&out, input.TextBody); err != nil {
			return nil, err
		}
		return ensureFinalCRLF(out.Bytes()), nil
	}

	mw := multipart.NewWriter(&out)
	boundary := mw.Boundary()
	if err := writeHeader(&out, "Content-Type", `multipart/mixed; boundary="`+boundary+`"`); err != nil {
		return nil, err
	}
	out.WriteString("\r\n")

	textHeader := make(textproto.MIMEHeader)
	textHeader.Set("Content-Type", `text/plain; charset="utf-8"`)
	textHeader.Set("Content-Transfer-Encoding", "quoted-printable")
	part, err := mw.CreatePart(textHeader)
	if err != nil {
		return nil, fmt.Errorf("create text mime part: %w", err)
	}
	if err := writeQuotedPrintable(part, input.TextBody); err != nil {
		return nil, err
	}

	for _, attachment := range input.Attachments {
		if len(attachment.Content) == 0 {
			continue
		}
		filename := sanitizeAttachmentFilename(attachment.Filename)
		contentType := strings.TrimSpace(attachment.ContentType)
		if _, _, err := stdmime.ParseMediaType(contentType); err != nil {
			contentType = "application/octet-stream"
		}
		header := make(textproto.MIMEHeader)
		header.Set("Content-Type", contentType)
		header.Set("Content-Transfer-Encoding", "base64")
		header.Set("Content-Disposition", stdmime.FormatMediaType("attachment", map[string]string{"filename": filename}))
		part, err := mw.CreatePart(header)
		if err != nil {
			return nil, fmt.Errorf("create attachment mime part: %w", err)
		}
		if err := writeBase64(part, attachment.Content); err != nil {
			return nil, fmt.Errorf("encode attachment %q: %w", filename, err)
		}
	}
	if err := mw.Close(); err != nil {
		return nil, fmt.Errorf("close multipart message: %w", err)
	}
	return ensureFinalCRLF(out.Bytes()), nil
}

func (b *Builder) BuildFailure(input domaindelivery.BounceInput) (domaindelivery.BuiltBounce, error) {
	subject := "Delivery failed"
	if strings.TrimSpace(input.OriginalSubject) != "" {
		subject += ": " + strings.TrimSpace(input.OriginalSubject)
	}
	body := "Your message could not be delivered.\n\n" +
		"Recipient: " + input.FailedRecipient + "\n"
	if input.SMTPCode != 0 {
		body += fmt.Sprintf("Remote SMTP code: %d\n", input.SMTPCode)
	}
	if strings.TrimSpace(input.RemoteResponse) != "" {
		body += "Remote response: " + strings.TrimSpace(input.RemoteResponse) + "\n"
	}
	if strings.TrimSpace(input.FailureDescription) != "" {
		body += "Failure: " + strings.TrimSpace(input.FailureDescription) + "\n"
	}
	body += "Time: " + input.OccurredAt.UTC().Format(time.RFC3339) + "\n"
	if strings.TrimSpace(input.OriginalMessageID) != "" {
		body += "Original message: " + strings.TrimSpace(input.OriginalMessageID) + "\n"
	}

	from := "mailer-daemon@" + b.domain
	messageID := fmt.Sprintf("<bounce-%d@%s>", input.OccurredAt.UnixNano(), b.domain)
	raw, err := b.Build(domainmail.BuildInput{
		From:          from,
		To:            []string{input.Recipient},
		Subject:       subject,
		TextBody:      body,
		MessageID:     messageID,
		DateHeader:    input.OccurredAt.UTC().Format(time.RFC1123Z),
		AutoSubmitted: "auto-replied",
	})
	if err != nil {
		return domaindelivery.BuiltBounce{}, err
	}
	return domaindelivery.BuiltBounce{FromHeader: from, Subject: subject, TextBody: body, RawMessage: raw}, nil
}

const (
	softHeaderLineLimit = 78
	hardHeaderLineLimit = 998
)

func writeHeader(out *bytes.Buffer, name, value string) error {
	line := name + ": " + value
	for len(line) > softHeaderLineLimit {
		limit := softHeaderLineLimit
		if limit > len(line) {
			limit = len(line)
		}
		cut := strings.LastIndexByte(line[:limit], ' ')
		if cut <= 0 {
			if len(line) <= hardHeaderLineLimit {
				break
			}
			limit = hardHeaderLineLimit
			if limit > len(line) {
				limit = len(line)
			}
			cut = strings.LastIndexByte(line[:limit], ' ')
			if cut <= 0 {
				return fmt.Errorf("%s header contains an unbreakable line longer than %d bytes", name, hardHeaderLineLimit)
			}
		}
		out.WriteString(line[:cut])
		out.WriteString("\r\n")
		line = " " + line[cut+1:]
	}
	if len(line) > hardHeaderLineLimit {
		return fmt.Errorf("%s header exceeds %d bytes", name, hardHeaderLineLimit)
	}
	out.WriteString(line)
	out.WriteString("\r\n")
	return nil
}

func encodeHeaderText(value string) string {
	value = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(value, "\r", " "), "\n", " "))
	if value == "" || isASCII(value) {
		return value
	}
	return stdmime.QEncoding.Encode("UTF-8", value)
}

func isASCII(value string) bool {
	for _, r := range value {
		if r > 127 {
			return false
		}
	}
	return true
}

func validateHeaderValue(value string) error {
	if strings.TrimSpace(value) == "" || strings.ContainsAny(value, "\r\n\x00") || !utf8.ValidString(value) {
		return errors.New("invalid header value")
	}
	return nil
}

func writeQuotedPrintable(out interface{ Write([]byte) (int, error) }, body string) error {
	var buf bytes.Buffer
	writer := quotedprintable.NewWriter(&buf)
	if _, err := writer.Write([]byte(normalizeToLF(body))); err != nil {
		return fmt.Errorf("encode quoted-printable body: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("close quoted-printable body: %w", err)
	}
	encoded := strings.ReplaceAll(buf.String(), "\r\n", "\n")
	encoded = strings.ReplaceAll(encoded, "\n", "\r\n")
	_, err := out.Write([]byte(encoded))
	return err
}

func writeBase64(out interface{ Write([]byte) (int, error) }, content []byte) error {
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(content)))
	base64.StdEncoding.Encode(encoded, content)
	for len(encoded) > 76 {
		if _, err := out.Write(encoded[:76]); err != nil {
			return err
		}
		if _, err := out.Write([]byte("\r\n")); err != nil {
			return err
		}
		encoded = encoded[76:]
	}
	if len(encoded) > 0 {
		if _, err := out.Write(encoded); err != nil {
			return err
		}
	}
	_, err := out.Write([]byte("\r\n"))
	return err
}

func sanitizeAttachmentFilename(name string) string {
	name = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(name, "\r", ""), "\n", ""))
	name = filepath.Base(name)
	if name == "." || name == "" || name == "/" {
		return "attachment"
	}
	if len(name) > 255 {
		name = name[:255]
	}
	return name
}

func normalizeToLF(value string) string {
	value = strings.ReplaceAll(value, "\r\n", "\n")
	return strings.ReplaceAll(value, "\r", "\n")
}

func ensureFinalCRLF(raw []byte) []byte {
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	raw = bytes.ReplaceAll(raw, []byte("\r"), []byte("\n"))
	raw = bytes.ReplaceAll(raw, []byte("\n"), []byte("\r\n"))
	if !bytes.HasSuffix(raw, []byte("\r\n")) {
		raw = append(raw, '\r', '\n')
	}
	return raw
}
