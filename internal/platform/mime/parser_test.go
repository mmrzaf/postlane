package mime

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestParserPlainMessage(t *testing.T) {
	t.Parallel()

	parser, err := NewParser(1024 * 1024)
	if err != nil {
		t.Fatal(err)
	}

	raw := []byte("From: Alice <alice@example.net>\r\n" +
		"Reply-To: Alice Replies <reply@example.net>\r\n" +
		"To: Support <support@example.com>\r\n" +
		"Subject: =?UTF-8?Q?Hello_=E2=9C=93?=\r\n" +
		"Message-ID: <abc@example.net>\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"\r\n" +
		"Hello from Alice.\r\n")

	got, err := parser.Parse(raw)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if got.Subject != "Hello ✓" {
		t.Fatalf("subject = %q", got.Subject)
	}
	if got.InternetMessageID != "<abc@example.net>" {
		t.Fatalf("message id = %q", got.InternetMessageID)
	}
	if got.ReplyToHeader != "Alice Replies <reply@example.net>" {
		t.Fatalf("reply-to = %q", got.ReplyToHeader)
	}
	if got.TextBody != "Hello from Alice." {
		t.Fatalf("text body = %q", got.TextBody)
	}
	if len(got.Recipients) != 1 || got.Recipients[0].Address != "support@example.com" {
		t.Fatalf("recipients = %#v", got.Recipients)
	}
}

func TestParserMultipartWithAttachment(t *testing.T) {
	t.Parallel()

	parser, err := NewParser(1024 * 1024)
	if err != nil {
		t.Fatal(err)
	}

	attachment := base64.StdEncoding.EncodeToString([]byte("hello attachment"))
	raw := []byte(strings.Join([]string{
		"From: alice@example.net",
		"To: support@example.com",
		"Subject: multipart",
		"Content-Type: multipart/mixed; boundary=outer",
		"",
		"--outer",
		"Content-Type: multipart/alternative; boundary=inner",
		"",
		"--inner",
		"Content-Type: text/plain; charset=utf-8",
		"",
		"plain body",
		"--inner",
		"Content-Type: text/html; charset=utf-8",
		"",
		"<p>html body</p>",
		"--inner--",
		"--outer",
		"Content-Type: application/octet-stream; name=note.txt",
		"Content-Disposition: attachment; filename=note.txt",
		"Content-Transfer-Encoding: base64",
		"",
		attachment,
		"--outer--",
		"",
	}, "\r\n"))

	got, err := parser.Parse(raw)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if got.TextBody != "plain body" {
		t.Fatalf("text body = %q", got.TextBody)
	}
	if got.HTMLBody != "<p>html body</p>" {
		t.Fatalf("html body = %q", got.HTMLBody)
	}
	if len(got.Attachments) != 1 {
		t.Fatalf("attachments = %d", len(got.Attachments))
	}
	if string(got.Attachments[0].Content) != "hello attachment" {
		t.Fatalf("attachment content = %q", got.Attachments[0].Content)
	}
	if got.Attachments[0].Filename != "note.txt" {
		t.Fatalf("attachment filename = %q", got.Attachments[0].Filename)
	}
}

func TestParserRejectsOversizedDecodedPart(t *testing.T) {
	t.Parallel()

	parser, err := NewParser(8)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("Content-Type: text/plain\r\n\r\n123456789")
	_, err = parser.Parse(raw)
	if !errors.Is(err, ErrPartTooLarge) {
		t.Fatalf("Parse() error = %v, want ErrPartTooLarge", err)
	}
}

func TestParserRejectsExcessiveMultipartDepth(t *testing.T) {
	parser, err := NewParser(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for i := 24; i >= 0; i-- {
		boundary := fmt.Sprintf("b%d", i)
		if body == "" {
			body = "Content-Type: text/plain\r\n\r\nleaf\r\n"
		}
		body = fmt.Sprintf("Content-Type: multipart/mixed; boundary=%s\r\n\r\n--%s\r\n%s--%s--\r\n", boundary, boundary, body, boundary)
	}
	raw := []byte("From: a@example.com\r\nTo: b@example.com\r\nSubject: deep\r\n" + body)
	_, err = parser.Parse(raw)
	if !errors.Is(err, ErrMessageTooComplex) {
		t.Fatalf("Parse() error = %v, want ErrMessageTooComplex", err)
	}
}
