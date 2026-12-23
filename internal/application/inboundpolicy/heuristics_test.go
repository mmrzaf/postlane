package inboundpolicy

import (
	"testing"
	"time"

	"postlane/internal/domain/authentication"
	domainmail "postlane/internal/domain/mail"
)

func heuristicMessage(from, replyTo, text, html string, attachments []domainmail.Attachment) Input {
	now := time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)
	authors, _ := domainmail.ParseReceivedMailboxes(from)
	return Input{Parsed: domainmail.Parsed{
		InternetMessageID: "<m@sender.example>",
		Authors:           authors,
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

// A forged local sender must not get past the check by writing the name in a
// form that is hard to parse, or by naming no sender DMARC could judge.
func TestNativeSpamScoreIsNotEscapedByUnusualFromHeaders(t *testing.T) {
	for name, from := range map[string]string{
		"comma in the name":      `Doe, Jane <jane@example.com>`,
		"two domains":            `a@example.com, b@outside.example`,
		"no readable address":    `Billing Department`,
		"address without quotes": `billing@example.com <billing@example.com>`,
	} {
		in := heuristicMessage(from, "", "invoice", "", nil)
		if score, reasons := nativeSpamScore(in, "example.com", authentication.DMARC{Result: authentication.ResultNone}); score < 6 {
			t.Errorf("%s: score=%d reasons=%v", name, score, reasons)
		}
	}
}
