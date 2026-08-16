package inboundpolicy

import (
	"testing"
	"time"

	"postlane/internal/domain/authentication"
	domainmail "postlane/internal/domain/mail"
)

func heuristicMessage(from, replyTo, text, html string, attachments []domainmail.Attachment) Input {
	now := time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)
	return Input{Parsed: domainmail.Parsed{
		InternetMessageID: "<m@sender.example>",
		FromHeader:        from,
		ReplyToHeader:     replyTo,
		Date:              &now,
		TextBody:          text,
		HTMLBody:          html,
		Attachments:       attachments,
	}}
}

func TestNativeSpamScoreFlagsLocalDomainImpersonationWithoutAlignedDMARC(t *testing.T) {
	in := heuristicMessage("Billing <billing@example.com>", "", "invoice", "", nil)
	score, reasons := nativeSpamScore(in, "example.com", authentication.DMARC{Result: authentication.ResultFail, FromDomain: "example.com"})
	if score < 6 || len(reasons) == 0 {
		t.Fatalf("score=%d reasons=%v", score, reasons)
	}

	score, _ = nativeSpamScore(in, "example.com", authentication.DMARC{Result: authentication.ResultPass, FromDomain: "example.com"})
	if score != 0 {
		t.Fatalf("aligned local sender score=%d", score)
	}
}

func TestNativeSpamScoreFlagsRiskyLinksAndAttachments(t *testing.T) {
	in := heuristicMessage(
		"Sender <sender@outside.example>",
		"reply@other.example",
		"visit http://192.0.2.44/login and https://xn--exmple-cua.example/",
		"",
		[]domainmail.Attachment{{Filename: "invoice.js", ContentType: "application/javascript"}},
	)
	score, reasons := nativeSpamScore(in, "example.com", authentication.DMARC{})
	if score < 10 {
		t.Fatalf("score=%d reasons=%v", score, reasons)
	}
}

func TestNativeSpamScoreTreatsParseFailureAsSuspiciousButBounded(t *testing.T) {
	score, reasons := nativeSpamScore(Input{ParseFailed: true}, "example.com", authentication.DMARC{})
	if score != 6 || len(reasons) != 1 {
		t.Fatalf("score=%d reasons=%v", score, reasons)
	}
}
