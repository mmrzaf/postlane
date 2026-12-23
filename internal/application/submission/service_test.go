package submission

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"postlane/internal/application/mailtrace"
	"postlane/internal/application/routing"
	domainmail "postlane/internal/domain/mail"
)

type testSenders struct{}

func (testSenders) ListSenders(context.Context, string) ([]SenderIdentity, error) {
	return []SenderIdentity{{Address: "support@example.com", LocalPart: "support", Default: true}}, nil
}
func (testSenders) AuthorizeSender(_ context.Context, accountID, address string) (SenderIdentity, error) {
	if accountID != "acct-1" || !strings.EqualFold(address, "support@example.com") {
		return SenderIdentity{}, ErrUnauthorizedSender
	}
	return SenderIdentity{ID: "addr-1", Address: "support@example.com", LocalPart: "support", Name: "Support Team"}, nil
}
func (testSenders) SetSenderName(context.Context, string, string, string) error { return nil }

type testRecipientRouter struct {
	routes map[string]routing.ResolvedRecipient
	err    error
}

func (r testRecipientRouter) ResolveRecipient(_ context.Context, address string) (routing.ResolvedRecipient, error) {
	if r.err != nil {
		return routing.ResolvedRecipient{}, r.err
	}
	resolved, ok := r.routes[strings.ToLower(address)]
	if !ok {
		return routing.ResolvedRecipient{}, routing.ErrRecipientNotFound
	}
	return resolved, nil
}

func externalOnlyRouter() testRecipientRouter {
	return testRecipientRouter{routes: map[string]routing.ResolvedRecipient{}}
}

type testSubmissionRepo struct {
	stored    StoredMessage
	duplicate bool
}

func (r *testSubmissionRepo) StoreOutbound(_ context.Context, message StoredMessage) (SubmitResult, error) {
	r.stored = message
	return SubmitResult{MessageID: "db-message-1", TraceID: message.TraceID, RecipientCount: len(message.EnvelopeRecipients), Duplicate: r.duplicate}, nil
}

type recordingBuilder struct{ input domainmail.BuildInput }

func (b *recordingBuilder) Build(input domainmail.BuildInput) ([]byte, error) {
	b.input = input
	return []byte("From: support@example.com\r\nTo: Bob <bob@example.net>\r\nSubject: hello\r\nMessage-ID: <generated@example.com>\r\n\r\nbody\r\n"), nil
}

type fixedParser struct{ parsed domainmail.Parsed }

func (p fixedParser) Parse([]byte) (domainmail.Parsed, error) { return p.parsed, nil }

type prefixSigner struct{}

func (prefixSigner) Sign(raw []byte) ([]byte, error) {
	return append([]byte("DKIM-Signature: test\r\n"), raw...), nil
}

func TestSubmitComposeKeepsBCCOutOfHeadersButPersistsHiddenRecipient(t *testing.T) {
	repo := &testSubmissionRepo{}
	builder := &recordingBuilder{}
	parser := fixedParser{parsed: domainmail.Parsed{
		InternetMessageID: "<generated@example.com>", FromHeader: "support@example.com", Subject: "hello", TextBody: "body",
		Recipients: []domainmail.Recipient{{Type: domainmail.RecipientTo, Address: "bob@example.net"}},
	}}
	service, err := NewService(testSenders{}, repo, externalOnlyRouter(), builder, parser, prefixSigner{}, Options{Domain: "example.com", MaxBytes: 1 << 20, MaxRecipients: 20})
	if err != nil {
		t.Fatal(err)
	}

	result, err := service.SubmitCompose(context.Background(), ComposeInput{
		AccountID: "acct-1", From: "support@example.com",
		To: []string{"Bob <bob@example.net>"}, CC: []string{"cc@example.org"}, BCC: []string{"secret@example.org"},
		Subject: "hello", TextBody: "body",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.RecipientCount != 3 {
		t.Fatalf("recipient count=%d", result.RecipientCount)
	}
	if got := strings.Join(builder.input.To, ","); strings.Contains(strings.ToLower(got), "secret@example.org") {
		t.Fatalf("bcc leaked into To: %q", got)
	}
	if got := strings.Join(builder.input.CC, ","); strings.Contains(strings.ToLower(got), "secret@example.org") {
		t.Fatalf("bcc leaked into Cc: %q", got)
	}
	if len(repo.stored.HiddenRecipients) != 1 || repo.stored.HiddenRecipients[0] != "secret@example.org" {
		t.Fatalf("hidden recipients=%v", repo.stored.HiddenRecipients)
	}
	if !strings.HasPrefix(string(repo.stored.RawMessage), "DKIM-Signature:") {
		t.Fatal("signed raw message was not stored")
	}
	// The header names the sender; the envelope carries the bare address.
	if builder.input.From != `"Support Team" <support@example.com>` || repo.stored.EnvelopeSender != "support@example.com" {
		t.Fatalf("From header %q, envelope sender %q", builder.input.From, repo.stored.EnvelopeSender)
	}
}

func TestSubmitRawRejectsFromHeaderDifferentFromAuthorizedEnvelopeSender(t *testing.T) {
	repo := &testSubmissionRepo{}
	service, err := NewService(testSenders{}, repo, externalOnlyRouter(), &recordingBuilder{}, fixedParser{parsed: domainmail.Parsed{FromHeader: "attacker@example.net"}}, nil, Options{Domain: "example.com", MaxBytes: 1 << 20, MaxRecipients: 20})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.SubmitRaw(context.Background(), RawInput{
		AccountID: "acct-1", EnvelopeSender: "support@example.com", Recipients: []string{"bob@example.net"},
		RawMessage: []byte("From: attacker@example.net\r\nTo: bob@example.net\r\n\r\nbody\r\n"),
	})
	if !errors.Is(err, ErrUnauthorizedSender) {
		t.Fatalf("error=%v", err)
	}
	if repo.stored.TraceID != "" {
		t.Fatal("message was stored despite sender mismatch")
	}
}

func TestSubmitRawRejectsBccHeader(t *testing.T) {
	repo := &testSubmissionRepo{}
	service, err := NewService(testSenders{}, repo, externalOnlyRouter(), &recordingBuilder{}, fixedParser{parsed: domainmail.Parsed{FromHeader: "support@example.com"}}, nil, Options{Domain: "example.com", MaxBytes: 1 << 20, MaxRecipients: 20})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.SubmitRaw(context.Background(), RawInput{
		AccountID: "acct-1", EnvelopeSender: "support@example.com", Recipients: []string{"bob@example.net"},
		RawMessage: []byte("From: support@example.com\r\nBcc: hidden@example.net\r\n\r\nbody\r\n"),
	})
	if !errors.Is(err, ErrInvalidMessage) {
		t.Fatalf("error=%v", err)
	}
}

func TestSubmitRawAllowsNullReversePathWithAuthorizedSingleFrom(t *testing.T) {
	repo := &testSubmissionRepo{}
	service, err := NewService(testSenders{}, repo, externalOnlyRouter(), &recordingBuilder{}, fixedParser{parsed: domainmail.Parsed{FromHeader: "Support <support@example.com>"}}, nil, Options{Domain: "example.com", MaxBytes: 1 << 20, MaxRecipients: 20})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.SubmitRaw(context.Background(), RawInput{
		AccountID: "acct-1", EnvelopeSender: "", Recipients: []string{"bob@example.net"},
		RawMessage: []byte("From: Support <support@example.com>\r\nTo: bob@example.net\r\n\r\nbody\r\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if repo.stored.EnvelopeSender != "" || repo.stored.SenderAddressID != "addr-1" {
		t.Fatalf("stored=%+v", repo.stored)
	}
}

func TestSubmitRawNullReversePathStillRejectsUnauthorizedFrom(t *testing.T) {
	repo := &testSubmissionRepo{}
	service, err := NewService(testSenders{}, repo, externalOnlyRouter(), &recordingBuilder{}, fixedParser{parsed: domainmail.Parsed{FromHeader: "attacker@example.net"}}, nil, Options{Domain: "example.com", MaxBytes: 1 << 20, MaxRecipients: 20})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.SubmitRaw(context.Background(), RawInput{
		AccountID: "acct-1", EnvelopeSender: "", Recipients: []string{"bob@example.net"},
		RawMessage: []byte("From: attacker@example.net\r\nTo: bob@example.net\r\n\r\nbody\r\n"),
	})
	if !errors.Is(err, ErrUnauthorizedSender) {
		t.Fatalf("error=%v", err)
	}
}

func TestSubmitComposeClassifiesLocalAndExternalRecipients(t *testing.T) {
	repo := &testSubmissionRepo{}
	builder := &recordingBuilder{}
	parser := fixedParser{parsed: domainmail.Parsed{
		InternetMessageID: "<generated@example.com>", FromHeader: "support@example.com", Subject: "hello", TextBody: "body",
		Recipients: []domainmail.Recipient{{Type: domainmail.RecipientTo, Address: "local+tag@example.com"}, {Type: domainmail.RecipientTo, Address: "external@example.net"}},
	}}
	router := testRecipientRouter{routes: map[string]routing.ResolvedRecipient{
		"local+tag@example.com": {
			EnvelopeAddress: "local+tag@example.com", CanonicalAddress: "local@example.com", AddressID: "addr-local", PlusTag: "tag",
			Targets: []routing.AccountRoute{{ID: "acct-local", Username: "local", Active: true}},
		},
	}}
	service, err := NewService(testSenders{}, repo, router, builder, parser, nil, Options{Domain: "example.com", MaxBytes: 1 << 20, MaxRecipients: 20})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.SubmitCompose(context.Background(), ComposeInput{
		AccountID: "acct-1", From: "support@example.com", To: []string{"local+tag@example.com", "external@example.net"}, Subject: "hello", TextBody: "body",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(repo.stored.ExternalRecipients) != 1 || repo.stored.ExternalRecipients[0] != "external@example.net" {
		t.Fatalf("external=%v", repo.stored.ExternalRecipients)
	}
	if len(repo.stored.LocalDeliveries) != 1 {
		t.Fatalf("local=%+v", repo.stored.LocalDeliveries)
	}
	delivery := repo.stored.LocalDeliveries[0]
	if delivery.AccountID != "acct-local" || delivery.DeliveryAddressID != "addr-local" || delivery.EnvelopeRecipient != "local+tag@example.com" {
		t.Fatalf("delivery=%+v", delivery)
	}
}

func TestCheckRecipientRejectsUnknownLocalAddressButAllowsExternal(t *testing.T) {
	service, err := NewService(testSenders{}, &testSubmissionRepo{}, externalOnlyRouter(), &recordingBuilder{}, fixedParser{}, nil, Options{Domain: "example.com", MaxBytes: 1 << 20, MaxRecipients: 20})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := service.CheckRecipient(context.Background(), "User@EXAMPLE.NET"); err != nil || got != "User@example.net" {
		t.Fatalf("external got=%q err=%v", got, err)
	}
	if _, err := service.CheckRecipient(context.Background(), "missing@example.com"); !errors.Is(err, ErrRecipientRejected) {
		t.Fatalf("local error=%v", err)
	}
}

func TestSubmitRawRejectsDuplicateAndServerOwnedHeaders(t *testing.T) {
	tests := []struct {
		name string
		raw  string
	}{
		{"duplicate From", "From: support@example.com\r\nFrom: attacker@example.net\r\nTo: bob@example.net\r\n\r\nbody\r\n"},
		{"Sender", "From: support@example.com\r\nSender: attacker@example.net\r\nTo: bob@example.net\r\n\r\nbody\r\n"},
		{"Received", "From: support@example.com\r\nReceived: from attacker.example\r\nTo: bob@example.net\r\n\r\nbody\r\n"},
		{"Authentication-Results", "From: support@example.com\r\nAuthentication-Results: example.com; dkim=pass\r\nTo: bob@example.net\r\n\r\nbody\r\n"},
		{"Received-SPF", "From: support@example.com\r\nReceived-SPF: pass\r\nTo: bob@example.net\r\n\r\nbody\r\n"},
		{"Delivered-To", "From: support@example.com\r\nDelivered-To: victim@example.com\r\nTo: bob@example.net\r\n\r\nbody\r\n"},
		{"reserved X-Postlane", "From: support@example.com\r\nX-Postlane-Trusted: yes\r\nTo: bob@example.net\r\n\r\nbody\r\n"},
		{"second From behind a space", "From: support@example.com\r\nFrom : attacker@example.net\r\nTo: bob@example.net\r\n\r\nbody\r\n"},
		{"Bcc behind a tab", "From: support@example.com\r\nBcc\t: hidden@example.net\r\nTo: bob@example.net\r\n\r\nbody\r\n"},
		{"DKIM-Signature", "From: support@example.com\r\nDKIM-Signature: v=1; d=evil.example; b=x\r\nTo: bob@example.net\r\n\r\nbody\r\n"},
		{"duplicate Date", "From: support@example.com\r\nDate: Sun, 16 Aug 2026 12:00:00 +0000\r\nDate: Sun, 16 Aug 2026 12:01:00 +0000\r\nTo: bob@example.net\r\n\r\nbody\r\n"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			repo := &testSubmissionRepo{}
			service, err := NewService(testSenders{}, repo, externalOnlyRouter(), &recordingBuilder{}, fixedParser{parsed: domainmail.Parsed{FromHeader: "support@example.com"}}, nil, Options{Domain: "example.com", MaxBytes: 1 << 20, MaxRecipients: 20})
			if err != nil {
				t.Fatal(err)
			}
			_, err = service.SubmitRaw(context.Background(), RawInput{AccountID: "acct-1", EnvelopeSender: "support@example.com", Recipients: []string{"bob@example.net"}, RawMessage: []byte(tc.raw)})
			if !errors.Is(err, ErrInvalidMessage) {
				t.Fatalf("error=%v", err)
			}
			if repo.stored.TraceID != "" {
				t.Fatal("invalid raw message was stored")
			}
		})
	}
}

func TestSharedAccountRateLimitCoversCompose(t *testing.T) {
	repo := &testSubmissionRepo{}
	builder := &recordingBuilder{}
	parser := fixedParser{parsed: domainmail.Parsed{InternetMessageID: "<generated@example.com>", FromHeader: "support@example.com", TextBody: "body", Recipients: []domainmail.Recipient{{Type: domainmail.RecipientTo, Address: "bob@example.net"}}}}
	service, err := NewService(testSenders{}, repo, externalOnlyRouter(), builder, parser, nil, Options{Domain: "example.com", MaxBytes: 1 << 20, MaxRecipients: 20, AccountMessageRate: 1, AccountMessageWindow: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	input := ComposeInput{AccountID: "acct-1", From: "support@example.com", To: []string{"bob@example.net"}, Subject: "hello", TextBody: "body"}
	if _, err := service.SubmitCompose(context.Background(), input); err != nil {
		t.Fatalf("first submit: %v", err)
	}
	if _, err := service.SubmitCompose(context.Background(), input); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("second submit error=%v", err)
	}
}

func TestSharedAccountRecipientRateLimitCoversComposeAndRaw(t *testing.T) {
	repo := &testSubmissionRepo{}
	builder := &recordingBuilder{}
	parser := fixedParser{parsed: domainmail.Parsed{InternetMessageID: "<generated@example.com>", FromHeader: "support@example.com", TextBody: "body", Recipients: []domainmail.Recipient{{Type: domainmail.RecipientTo, Address: "one@example.net"}, {Type: domainmail.RecipientTo, Address: "two@example.net"}}}}
	service, err := NewService(testSenders{}, repo, externalOnlyRouter(), builder, parser, nil, Options{
		Domain: "example.com", MaxBytes: 1 << 20, MaxRecipients: 20,
		AccountMessageRate: 10, AccountMessageWindow: time.Hour,
		AccountRecipientRate: 3, AccountRecipientWindow: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := service.SubmitCompose(context.Background(), ComposeInput{
		AccountID: "acct-1", From: "support@example.com", To: []string{"one@example.net", "two@example.net"}, Subject: "hello", TextBody: "body",
	}); err != nil {
		t.Fatalf("compose submit: %v", err)
	}

	// The same account's SMTP/raw path shares the remaining recipient budget.
	if _, err := service.SubmitRaw(context.Background(), RawInput{
		AccountID: "acct-1", EnvelopeSender: "support@example.com", Recipients: []string{"three@example.net", "four@example.net"},
		RawMessage: []byte("From: support@example.com\r\nTo: three@example.net\r\n\r\nbody\r\n"),
	}); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("raw submit over shared recipient budget err=%v", err)
	}

	// A failed two-recipient charge must be atomic; one recipient remains.
	parser.parsed = domainmail.Parsed{FromHeader: "support@example.com"}
	service.parser = parser
	if _, err := service.SubmitRaw(context.Background(), RawInput{
		AccountID: "acct-1", EnvelopeSender: "support@example.com", Recipients: []string{"three@example.net"},
		RawMessage: []byte("From: support@example.com\r\nTo: three@example.net\r\n\r\nbody\r\n"),
	}); err != nil {
		t.Fatalf("single remaining recipient should be allowed: %v", err)
	}
}

func TestApplicationAccountsHaveTheirOwnLargerBudget(t *testing.T) {
	repo := &testSubmissionRepo{}
	parser := fixedParser{parsed: domainmail.Parsed{InternetMessageID: "<generated@example.com>", FromHeader: "support@example.com", TextBody: "body", Recipients: []domainmail.Recipient{{Type: domainmail.RecipientTo, Address: "bob@example.net"}}}}
	service, err := NewService(testSenders{}, repo, externalOnlyRouter(), &recordingBuilder{}, parser, nil, Options{
		Domain: "example.com", MaxBytes: 1 << 20, MaxRecipients: 20,
		AccountMessageRate: 1, AccountMessageWindow: time.Hour, ApplicationMessageRate: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := func(application bool, id string) error {
		_, err := service.SubmitRaw(context.Background(), RawInput{
			AccountID: id, Application: application, EnvelopeSender: "support@example.com",
			Recipients: []string{"bob@example.net"}, RawMessage: []byte("From: support@example.com\r\nTo: bob@example.net\r\nSubject: x\r\n\r\nbody\r\n"),
		})
		return err
	}
	if err := raw(false, "acct-1"); err != nil {
		t.Fatal(err)
	}
	if err := raw(false, "acct-1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("second human submission = %v, want ErrRateLimited", err)
	}
	for i := 0; i < 3; i++ {
		if err := raw(true, "acct-1"); err != nil {
			t.Fatalf("application submission %d: %v", i+1, err)
		}
	}
	if err := raw(true, "acct-1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("application budget is unbounded: %v", err)
	}
	// The pre-DATA check must not itself consume budget.
	for range 2 {
		if !service.MessageBudgetAvailable(true, "fresh") {
			t.Fatal("availability check consumed the budget")
		}
	}
	if service.MessageBudgetAvailable(true, "acct-1") {
		t.Fatal("exhausted application account reported as having budget")
	}
}

func TestComposeSubmissionKeyMakesTheMessageIDStableAndTheFingerprintContentBound(t *testing.T) {
	newService := func() (*Service, *testSubmissionRepo, *recordingBuilder) {
		repo := &testSubmissionRepo{}
		builder := &recordingBuilder{}
		parser := fixedParser{parsed: domainmail.Parsed{InternetMessageID: "<generated@example.com>", FromHeader: "support@example.com", TextBody: "body", Recipients: []domainmail.Recipient{{Type: domainmail.RecipientTo, Address: "bob@example.net"}}}}
		service, err := NewService(testSenders{}, repo, externalOnlyRouter(), builder, parser, nil, Options{Domain: "example.com", MaxBytes: 1 << 20, MaxRecipients: 20})
		if err != nil {
			t.Fatal(err)
		}
		return service, repo, builder
	}
	input := ComposeInput{AccountID: "acct-1", From: "support@example.com", To: []string{"bob@example.net"}, Subject: "hi", TextBody: "body", SubmissionKey: "0123456789abcdef0123456789abcdef"}

	service, repo, builder := newService()
	if _, err := service.SubmitCompose(context.Background(), input); err != nil {
		t.Fatal(err)
	}
	firstID, firstPrint := builder.input.MessageID, append([]byte(nil), repo.stored.Fingerprint...)
	if _, err := service.SubmitCompose(context.Background(), input); err != nil {
		t.Fatal(err)
	}
	if builder.input.MessageID != firstID || !bytes.Equal(repo.stored.Fingerprint, firstPrint) || len(firstPrint) != 32 {
		t.Fatalf("same form produced different identity: %q vs %q", firstID, builder.input.MessageID)
	}

	changed := input
	changed.TextBody = "different"
	if _, err := service.SubmitCompose(context.Background(), changed); err != nil {
		t.Fatal(err)
	}
	if builder.input.MessageID != firstID || bytes.Equal(repo.stored.Fingerprint, firstPrint) {
		t.Fatal("edited content must keep the Message-ID but change the fingerprint so storage can refuse it")
	}

	other := input
	other.AccountID = "acct-2"
	if id := idempotentMessageID("example.com", other.AccountID, other.SubmissionKey); id == firstID {
		t.Fatal("two accounts with the same key share a Message-ID")
	}

	unkeyed := input
	unkeyed.SubmissionKey = ""
	if _, err := service.SubmitCompose(context.Background(), unkeyed); err != nil {
		t.Fatal(err)
	}
	if builder.input.MessageID == firstID || len(repo.stored.Fingerprint) != 0 {
		t.Fatal("a compose without a key must get a fresh Message-ID and no fingerprint")
	}
}

func TestRetriedSubmissionDoesNotSpendBudget(t *testing.T) {
	repo := &testSubmissionRepo{duplicate: true}
	parser := fixedParser{parsed: domainmail.Parsed{InternetMessageID: "<generated@example.com>", FromHeader: "support@example.com", TextBody: "body", Recipients: []domainmail.Recipient{{Type: domainmail.RecipientTo, Address: "bob@example.net"}}}}
	service, err := NewService(testSenders{}, repo, externalOnlyRouter(), &recordingBuilder{}, parser, nil, Options{
		Domain: "example.com", MaxBytes: 1 << 20, MaxRecipients: 20,
		AccountMessageRate: 2, AccountMessageWindow: time.Hour, AccountRecipientRate: 2, AccountRecipientWindow: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	submit := func() (SubmitResult, error) {
		return service.SubmitRaw(context.Background(), RawInput{
			AccountID: "acct-1", EnvelopeSender: "support@example.com", Recipients: []string{"bob@example.net"},
			RawMessage: []byte("From: support@example.com\r\nTo: bob@example.net\r\nSubject: x\r\n\r\nbody\r\n"),
		})
	}
	for i := 0; i < 10; i++ {
		if result, err := submit(); err != nil || !result.Duplicate {
			t.Fatalf("retry %d = %+v, %v; want a duplicate within budget", i+1, result, err)
		}
	}
	repo.duplicate = false
	for i := 0; i < 2; i++ {
		if _, err := submit(); err != nil {
			t.Fatalf("new message %d after retries: %v", i+1, err)
		}
	}
	if _, err := submit(); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("third new message = %v, want ErrRateLimited", err)
	}
}

type unavailableSenders struct{ testSenders }

var errDatabaseDown = errors.New("database is down")

func (unavailableSenders) AuthorizeSender(context.Context, string, string) (SenderIdentity, error) {
	return SenderIdentity{}, errDatabaseDown
}

// An outage must not read as "you may not send from this address": clients drop
// a message on a permanent refusal.
func TestSenderLookupFailureIsNotARefusal(t *testing.T) {
	service, err := NewService(unavailableSenders{}, &testSubmissionRepo{}, externalOnlyRouter(), &recordingBuilder{}, fixedParser{}, prefixSigner{}, Options{Domain: "example.com", MaxBytes: 1 << 20, MaxRecipients: 10})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	raw := []byte("From: support@example.com\r\n\r\nx\r\n")
	_, checkErr := service.CheckSender(ctx, "acct-1", "support@example.com")
	_, composeErr := service.SubmitCompose(ctx, ComposeInput{AccountID: "acct-1", From: "support@example.com", To: []string{"bob@example.net"}})
	_, rawErr := service.SubmitRaw(ctx, RawInput{AccountID: "acct-1", EnvelopeSender: "support@example.com", Recipients: []string{"bob@example.net"}, RawMessage: raw})
	_, nullErr := service.SubmitRaw(ctx, RawInput{AccountID: "acct-1", Recipients: []string{"bob@example.net"}, RawMessage: raw})
	nameErr := service.SetSenderName(ctx, "acct-1", "support@example.com", "Support")
	for name, err := range map[string]error{"check": checkErr, "compose": composeErr, "raw": rawErr, "null reverse-path": nullErr, "sender name": nameErr} {
		if !errors.Is(err, errDatabaseDown) || errors.Is(err, ErrUnauthorizedSender) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestSubmitRawAcceptsAddressHeadersRealClientsSend(t *testing.T) {
	for name, header := range map[string]string{
		"all recipients blind":   "To: undisclosed-recipients:;\r\n",
		"name in legacy charset": "To: =?windows-1256?B?48zj5g==?= <bob@example.net>\r\n",
	} {
		repo := &testSubmissionRepo{}
		service, err := NewService(testSenders{}, repo, externalOnlyRouter(), &recordingBuilder{}, fixedParser{}, prefixSigner{}, Options{Domain: "example.com", MaxBytes: 1 << 20, MaxRecipients: 10})
		if err != nil {
			t.Fatal(err)
		}
		received := mailtrace.Received{Hostname: "mail.example.com", HeloName: "client", Protocol: "ESMTPSA"}
		result, err := service.SubmitRaw(context.Background(), RawInput{
			AccountID: "acct-1", EnvelopeSender: "support@example.com", Recipients: []string{"bob@example.net"},
			RawMessage: []byte("From: support@example.com\r\n" + header + "\r\nx\r\n"), TransportReceived: &received,
		})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !strings.Contains(string(repo.stored.RawMessage), " id "+result.TraceID+";") {
			t.Errorf("%s: Received does not carry the trace id %s:\n%s", name, result.TraceID, repo.stored.RawMessage)
		}
	}
}
