package httpweb

import (
	"bytes"
	"strings"
	"testing"
	"time"

	appdelivery "postlane/internal/application/delivery"
	"postlane/internal/application/mailbox"
	"postlane/internal/application/submission"
)

func sentMessage() mailbox.MessageDetail {
	return mailbox.MessageDetail{
		MailboxID: testMessageID, Folder: mailbox.FolderSent,
		From:    `"Alice Desk" <support@example.com>`,
		Subject: "Rollout plan", TextBody: "Notes at https://plans.example.net/rollout.",
		InternetMessageID: "<plan@example.com>", References: "<root@example.net>", InReplyTo: "<root@example.net>",
		ReceivedAt: time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC),
		Recipients: []mailbox.Recipient{
			{Type: "envelope", Address: "lee@example.net"},
			{Type: "to", Address: "Lee <lee@example.net>"},
			{Type: "to", Address: "kim@example.org"},
			{Type: "cc", Address: "ops@example.net"},
			{Type: "bcc", Address: "auditor@example.org"},
		},
	}
}

func TestAddresseesShowBccOnlyOnTheSentCopy(t *testing.T) {
	t.Parallel()
	to, cc, bcc := addressees(sentMessage())
	if len(to) != 2 || len(cc) != 1 || len(bcc) != 1 || bcc[0] != "auditor@example.org" {
		t.Fatalf("sent copy: to=%v cc=%v bcc=%v", to, cc, bcc)
	}
	received := sentMessage()
	received.Folder = mailbox.FolderInbox
	if _, _, bcc := addressees(received); len(bcc) != 0 {
		t.Fatalf("a received copy showed Bcc %v", bcc)
	}
}

func TestReplyToOwnSentMessageContinuesToTheSamePeople(t *testing.T) {
	t.Parallel()
	data := composePageData{
		chrome: chrome{Zone: time.UTC},
		From:   "alice@example.com",
		Senders: []submission.SenderIdentity{
			{Address: "alice@example.com", Default: true},
			{Address: "support@example.com"},
		},
		Signature: "Alice",
	}
	populateReply(&data, sentMessage())
	if data.From != "support@example.com" {
		t.Fatalf("From=%q, want the address the message was sent from", data.From)
	}
	if data.To != "Lee <lee@example.net>, kim@example.org" {
		t.Fatalf("To=%q, want the original To recipients", data.To)
	}
	if data.Subject != "Re: Rollout plan" || data.InReplyTo != "<plan@example.com>" || data.References != "<root@example.net> <plan@example.com>" {
		t.Fatalf("threading subject=%q in-reply-to=%q references=%q", data.Subject, data.InReplyTo, data.References)
	}
	if !strings.Contains(data.Body, "-- \nAlice\n") {
		t.Fatalf("body lacks the signature: %q", data.Body)
	}
}

func TestMessagePageShowsAddresseesConversationAndDelivery(t *testing.T) {
	t.Parallel()
	server, _ := newWebTestServer(t)
	message := sentMessage()
	data := messagePageData{
		chrome:  chrome{Zone: time.UTC, CSRF: "x"},
		Message: message,
		Conversation: []mailbox.MessageSummary{
			{MailboxID: "22222222-2222-4222-8222-222222222222", Correspondent: "Lee <lee@example.net>", Subject: "Rollout", ReceivedAt: message.ReceivedAt.Add(-time.Hour)},
			{MailboxID: testMessageID, Correspondent: message.From, Subject: message.Subject, ReceivedAt: message.ReceivedAt, IsRead: true},
		},
		Delivery: []appdelivery.RecipientStatus{
			{Address: "lee@example.net", State: appdelivery.StateRemotelyAccepted},
			{Address: "kim@example.org", State: appdelivery.StateDeferred, LastResponse: "451 4.7.1 Try again later"},
		},
	}
	data.To, data.Cc, data.Bcc = addressees(message)
	var out bytes.Buffer
	if err := server.templates.ExecuteTemplate(&out, "message", data); err != nil {
		t.Fatal(err)
	}
	page := out.String()
	for _, want := range []string{
		"<dt>To</dt>", ">Lee</span>", "<dt>Cc</dt>", "<dt>Bcc</dt>",
		`href="https://plans.example.net/rollout"`,
		`href="/messages/22222222-2222-4222-8222-222222222222"`, `aria-current="page"`,
		"Accepted", "Retrying", "451 4.7.1 Try again later",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("message page lacks %q", want)
		}
	}
	if strings.Contains(page, ">Delivered<") {
		t.Error("a remotely accepted message is labelled Delivered")
	}
}
