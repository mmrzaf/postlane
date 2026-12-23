package mime

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	domainmail "postlane/internal/domain/mail"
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

func TestParserDecodesLegacyCharsets(t *testing.T) {
	t.Parallel()
	parser, err := NewParser(1024 * 1024)
	if err != nil {
		t.Fatal(err)
	}
	// "سلام" in windows-1256 and "日本" in ISO-2022-JP.
	persian := string([]byte{0xD3, 0xE1, 0xC7, 0xE3})
	persianWord := "=?windows-1256?B?" + base64.StdEncoding.EncodeToString([]byte(persian)) + "?="
	japaneseWord := "=?ISO-2022-JP?B?" + base64.StdEncoding.EncodeToString([]byte("\x1b$BF|K\\\x1b(B")) + "?="

	cases := []struct {
		name, header, charset, body, wantSubject, wantBody string
	}{
		{"windows-1256", persianWord, "windows-1256", persian, "سلام", "سلام"},
		{"iso-2022-jp", japaneseWord, "ISO-2022-JP", "\x1b$BF|K\\\x1b(B", "日本", "日本"},
		{"koi8-r", "=?koi8-r?Q?=F0=D2=C9=D7=C5=D4?=", "koi8-r", "\xf0\xd2\xc9\xd7\xc5\xd4", "Привет", "Привет"},
		{"latin1 is read as windows-1252", "plain", "iso-8859-1", "caf\xe9 \x80", "plain", "café €"},
		{"undeclared 8-bit falls back to windows-1252", "plain", "", "na\xefve", "plain", "naïve"},
		{"unknown charset keeps valid utf-8", "plain", "x-unknown", "ok ✓", "plain", "ok ✓"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			contentType := "text/plain"
			if tc.charset != "" {
				contentType += "; charset=" + tc.charset
			}
			raw := []byte("From: a@example.net\r\nSubject: " + tc.header + "\r\nContent-Type: " + contentType + "\r\n\r\n" + tc.body + "\r\n")
			got, err := parser.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if got.Subject != tc.wantSubject {
				t.Errorf("subject = %q, want %q", got.Subject, tc.wantSubject)
			}
			if got.TextBody != tc.wantBody {
				t.Errorf("body = %q, want %q", got.TextBody, tc.wantBody)
			}
		})
	}
}

func TestParserKeepsNonBodyPartsAsAttachments(t *testing.T) {
	t.Parallel()
	parser, err := NewParser(1024 * 1024)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(strings.Join([]string{
		"From: a@example.net",
		"Subject: fwd",
		"Content-Type: multipart/mixed; boundary=b",
		"",
		"--b",
		"Content-Type: text/plain; charset=utf-8",
		"",
		"see attached",
		"--b",
		"Content-Type: message/rfc822",
		"",
		"From: c@example.org",
		"Subject: inner",
		"",
		"inner body",
		"--b",
		"Content-Type: text/calendar; method=REQUEST",
		"",
		"BEGIN:VCALENDAR",
		"END:VCALENDAR",
		"--b",
		"Content-Type: text/plain",
		"Content-Disposition: attachment",
		"",
		"notes",
		"--b--",
		"",
	}, "\r\n"))
	got, err := parser.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.TextBody != "see attached" {
		t.Fatalf("text body = %q", got.TextBody)
	}
	if len(got.Attachments) != 3 {
		t.Fatalf("attachments = %#v", got.Attachments)
	}
	wants := []struct{ name, contentType, contains string }{
		{"message.eml", "message/rfc822", "inner body"},
		{"invite.ics", "text/calendar", "BEGIN:VCALENDAR"},
		{"part-5.txt", "text/plain", "notes"},
	}
	for i, want := range wants {
		attachment := got.Attachments[i]
		if attachment.Filename != want.name || attachment.ContentType != want.contentType || !strings.Contains(string(attachment.Content), want.contains) {
			t.Errorf("attachment %d = %q %q %q", i, attachment.Filename, attachment.ContentType, attachment.Content)
		}
	}
}

func TestParserReadsThreadingHeaders(t *testing.T) {
	t.Parallel()
	parser, err := NewParser(1024 * 1024)
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: a@example.net\r\n" +
		"In-Reply-To: <parent@example.net> (comment)\r\n" +
		"References: <root@example.net>\r\n <bad id@example.net> <mid@example.net>\r\n\t<parent@example.net>\r\n" +
		"\r\nbody\r\n")
	got, err := parser.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.InReplyTo != "<parent@example.net>" {
		t.Fatalf("in-reply-to = %q", got.InReplyTo)
	}
	if got.References != "<root@example.net> <mid@example.net> <parent@example.net>" {
		t.Fatalf("references = %q", got.References)
	}
}

func parseTest(t *testing.T, raw string) (domainmail.Parsed, error) {
	t.Helper()
	parser, err := NewParser(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	return parser.Parse([]byte(raw))
}

// A damaged part costs only its damaged bytes; the reader still gets the text
// and the rest of the message.
func TestParserToleratesCommonDamage(t *testing.T) {
	const head = "From: Doe, Jane <jane@example.net>\r\nSubject: hi\r\n"
	const mixed = head + "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n"
	cases := map[string]struct {
		raw, text, filename, content string
	}{
		"truncated base64, no closing boundary": {mixed + "--b\r\nContent-Type: application/pdf; name=a.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8gd29ybGQ\r\n", "hello", "a.pdf", "hello world"},
		"spaces and junk in base64":             {mixed + "--b\r\nContent-Disposition: attachment; filename=a.bin\r\nContent-Transfer-Encoding: base64\r\n\r\naGVs bG8=!\r\nIHdvcmxk\r\n--b--\r\n", "hello", "a.bin", "hello world"},
		"unquoted file name":                    {mixed + "--b\r\nContent-Disposition: attachment; filename=annual report.txt; size=2\r\n\r\nok\r\n--b--\r\n", "hello", "annual report.txt", "ok"},
		"extended name in a legacy charset":     {mixed + "--b\r\nContent-Disposition: attachment; filename*=iso-8859-1''caf%E9.txt\r\n\r\nok\r\n--b--\r\n", "hello", "café.txt", "ok"},
		"stray equals sign in quoted-printable": {head + "Content-Transfer-Encoding: quoted-printable\r\n\r\na=3Db 100=% sure=\r\n, yes\r\n", "a=b 100=% sure, yes", "", ""},
		"boundary parameter missing":            {head + "Content-Type: multipart/mixed\r\n\r\nplain words\r\n", "plain words", "", ""},
		"boundary never occurs":                 {head + "Content-Type: multipart/mixed; boundary=zz\r\n\r\nplain words\r\n", "plain words", "", ""},
	}
	for name, tc := range cases {
		parsed, err := parseTest(t, tc.raw)
		if err != nil && name != "boundary parameter missing" {
			t.Errorf("%s: %v", name, err)
		}
		if parsed.TextBody != tc.text || parsed.Subject != "hi" || parsed.FromHeader != `"Doe, Jane" <jane@example.net>` {
			t.Errorf("%s: text=%q subject=%q from=%q", name, parsed.TextBody, parsed.Subject, parsed.FromHeader)
		}
		if tc.filename == "" {
			continue
		}
		if len(parsed.Attachments) != 1 || parsed.Attachments[0].Filename != tc.filename || string(parsed.Attachments[0].Content) != tc.content {
			t.Errorf("%s: attachments=%+v", name, parsed.Attachments)
		}
	}
}

func TestParserKeepsHeadersWhenTheStructureIsRefused(t *testing.T) {
	parser, err := NewParser(16)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parser.Parse([]byte("From: a@example.net\r\nSubject: kept\r\n\r\nthis body is longer than sixteen bytes\r\n"))
	if !errors.Is(err, ErrPartTooLarge) || parsed.Subject != "kept" || len(parsed.Authors) != 1 {
		t.Fatalf("parsed=%+v err=%v", parsed, err)
	}
}

func TestParserNamesNoAuthorWhenFromIsRepeated(t *testing.T) {
	parsed, err := parseTest(t, "From: a@example.net\r\nFrom: b@example.com\r\n\r\nx\r\n")
	if err != nil || len(parsed.Authors) != 0 || parsed.FromHeader != "a@example.net, b@example.com" {
		t.Fatalf("parsed=%+v err=%v", parsed, err)
	}
}
