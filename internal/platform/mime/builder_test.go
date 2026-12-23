package mime

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	domaindelivery "postlane/internal/domain/delivery"
	domainmail "postlane/internal/domain/mail"
)

func TestBuilderRoundTripWithAttachmentAndNoBCCHeader(t *testing.T) {
	builder, err := NewBuilder("example.com")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := builder.Build(domainmail.BuildInput{
		From: "support@example.com", To: []string{"Bob <bob@example.net>"}, CC: []string{"cc@example.net"}, Subject: "héllo", TextBody: "line one\n.line two",
		Attachments: []domainmail.BuildAttachment{{Filename: "report.txt", ContentType: "text/plain", Content: []byte("attachment body")}},
		MessageID:   "<m1@example.com>", DateHeader: "Fri, 14 Aug 2026 12:00:00 +0000",
	})
	if err != nil {
		t.Fatal(err)
	}
	lower := strings.ToLower(string(raw))
	if strings.Contains(lower, "\r\nbcc:") || strings.HasPrefix(lower, "bcc:") {
		t.Fatal("builder emitted Bcc header")
	}
	if !bytes.HasSuffix(raw, []byte("\r\n")) {
		t.Fatal("message does not end with CRLF")
	}

	parser, err := NewParser(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parser.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Subject != "héllo" {
		t.Fatalf("subject=%q", parsed.Subject)
	}
	if !strings.Contains(parsed.TextBody, ".line two") {
		t.Fatalf("text=%q", parsed.TextBody)
	}
	if len(parsed.Attachments) != 1 || parsed.Attachments[0].Filename != "report.txt" || string(parsed.Attachments[0].Content) != "attachment body" {
		t.Fatalf("attachments=%+v", parsed.Attachments)
	}
}

func structToBounceInput() domaindelivery.BounceInput {
	return domaindelivery.BounceInput{Domain: "example.com", Recipient: "me@example.com", OriginalSender: "me@example.com", OriginalSubject: "hello", OriginalMessageID: "<m@example.com>", FailedRecipient: "missing@example.net", SMTPCode: 550, RemoteResponse: "user unknown"}
}

func TestBuildFailureProducesReadableLocalDSN(t *testing.T) {
	builder, err := NewBuilder("example.com")
	if err != nil {
		t.Fatal(err)
	}
	bounce, err := builder.BuildFailure(structToBounceInput())
	if err != nil {
		t.Fatal(err)
	}
	if bounce.FromHeader != "Mail delivery <mailer-daemon@example.com>" {
		t.Fatalf("from=%q", bounce.FromHeader)
	}
	if !strings.Contains(bounce.TextBody, "missing@example.net") || !strings.Contains(bounce.TextBody, "550") {
		t.Fatalf("body=%q", bounce.TextBody)
	}
	if !strings.Contains(string(bounce.RawMessage), "Auto-Submitted: auto-replied") {
		t.Fatalf("raw=%s", bounce.RawMessage)
	}
}

func TestBuilderFoldsLongHeadersWithinRFCLineLimit(t *testing.T) {
	builder, err := NewBuilder("example.com")
	if err != nil {
		t.Fatal(err)
	}
	to := make([]string, 0, 20)
	for i := 0; i < 20; i++ {
		to = append(to, fmt.Sprintf("Recipient Number %02d <recipient%02d@example.net>", i, i))
	}
	raw, err := builder.Build(domainmail.BuildInput{
		From:       "Sender <sender@example.com>",
		To:         to,
		Subject:    strings.Repeat("Long unicode subject 世界 ", 20),
		TextBody:   "body",
		MessageID:  "<fold-test@example.com>",
		DateHeader: "Fri, 14 Aug 2026 12:00:00 +0000",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\r\n") {
		if len(line) > hardHeaderLineLimit {
			t.Fatalf("generated line is %d bytes: %q", len(line), line)
		}
	}
	parser, err := NewParser(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parser.Parse(raw)
	if err != nil {
		t.Fatalf("folded message does not parse: %v", err)
	}
	if len(parsed.Recipients) != len(to) {
		t.Fatalf("recipients=%d want=%d", len(parsed.Recipients), len(to))
	}
}

func TestBuilderSendsTextAndHTMLAsAlternatives(t *testing.T) {
	builder, err := NewBuilder("example.com")
	if err != nil {
		t.Fatal(err)
	}
	parser, err := NewParser(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	for name, attachments := range map[string][]domainmail.BuildAttachment{
		"alone":            nil,
		"with attachments": {{Filename: "a.txt", ContentType: "text/plain", Content: []byte("file")}, {Filename: "empty.txt", ContentType: "text/plain"}},
	} {
		raw, err := builder.Build(domainmail.BuildInput{
			From: "support@example.com", To: []string{"bob@example.net"}, Subject: "s", TextBody: "سلام text", HTMLBody: "<p>سلام text</p>",
			Attachments: attachments, MessageID: "<m1@example.com>", DateHeader: "Fri, 14 Aug 2026 12:00:00 +0000",
		})
		if err != nil {
			t.Fatal(err)
		}
		if text, html := strings.Index(string(raw), "text/plain"), strings.Index(string(raw), "text/html"); text < 0 || html < text {
			t.Errorf("%s: the preferred form must come last", name)
		}
		parsed, err := parser.Parse(raw)
		if err != nil || parsed.TextBody != "سلام text" || parsed.HTMLBody != "<p>سلام text</p>" || len(parsed.Attachments) != len(attachments) {
			t.Errorf("%s: parsed %+v, %v", name, parsed, err)
		}
	}
}
