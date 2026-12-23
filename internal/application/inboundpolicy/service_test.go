package inboundpolicy

import (
	"context"
	"net"
	"testing"
	"time"

	"postlane/internal/domain/authentication"
	domainmail "postlane/internal/domain/mail"
)

type fakeAuth struct{ result authentication.Results }

func (f fakeAuth) Evaluate(context.Context, AuthInput) (authentication.Results, error) {
	return f.result, nil
}

type fakeReputation struct{ zones []string }

func (f fakeReputation) Check(context.Context, ReputationInput) (ReputationResult, error) {
	return ReputationResult{ListedZones: f.zones}, nil
}

func ordinaryParsed() domainmail.Parsed {
	now := time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)
	return domainmail.Parsed{
		InternetMessageID: "<message@sender.example>",
		Authors:           []domainmail.Mailbox{{Name: "Sender", Address: "sender@sender.example"}},
		FromHeader:        "Sender <sender@sender.example>",
		Date:              &now,
		TextBody:          "hello",
	}
}

func testOptions() Options {
	return Options{LocalDomain: "example.com", SpamThreshold: 6, DNSBLScore: 5, SPFFailScore: 2, SPFSoftFailScore: 1, DKIMFailScore: 1, DMARCFailScore: 4}
}

func TestDMARCQuarantineGoesToSpam(t *testing.T) {
	auth := authentication.Results{
		SPF:   authentication.SPF{Result: authentication.ResultFail},
		DKIM:  authentication.DKIM{Result: authentication.ResultFail},
		DMARC: authentication.DMARC{Result: authentication.ResultFail, Policy: "quarantine"},
	}
	svc, err := NewService(fakeAuth{auth}, nil, testOptions())
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.Evaluate(context.Background(), Input{Auth: AuthInput{RemoteIP: net.ParseIP("192.0.2.1"), RawMessage: []byte("x")}, Parsed: ordinaryParsed()})
	if err != nil {
		t.Fatal(err)
	}
	if got.Action != ActionSpam {
		t.Fatalf("action=%s", got.Action)
	}
	if got.Score != 7 {
		t.Fatalf("score=%d want 7", got.Score)
	}
}

func TestDMARCRejectRequiresExplicitEnforcement(t *testing.T) {
	auth := authentication.Results{DMARC: authentication.DMARC{Result: authentication.ResultFail, Policy: "reject"}}
	base := testOptions()
	svc, _ := NewService(fakeAuth{auth}, nil, base)
	got, _ := svc.Evaluate(context.Background(), Input{Auth: AuthInput{RawMessage: []byte("same")}, Parsed: ordinaryParsed()})
	if got.Action != ActionSpam {
		t.Fatalf("unenforced action=%s", got.Action)
	}
	base.EnforceDMARC = true
	svc, _ = NewService(fakeAuth{auth}, nil, base)
	got, _ = svc.Evaluate(context.Background(), Input{Auth: AuthInput{RawMessage: []byte("same")}, Parsed: ordinaryParsed()})
	if got.Action != ActionReject {
		t.Fatalf("enforced action=%s", got.Action)
	}
}

func TestTempErrorDefersWhenConfigured(t *testing.T) {
	opts := testOptions()
	opts.DeferOnAuthTempError = true
	svc, _ := NewService(fakeAuth{authentication.Results{SPF: authentication.SPF{Result: authentication.ResultTempError}}}, nil, opts)
	got, _ := svc.Evaluate(context.Background(), Input{Parsed: ordinaryParsed()})
	if got.Action != ActionDefer {
		t.Fatalf("action=%s", got.Action)
	}
}

func TestDMARCPassDoesNotDeferForUnusedTemporaryDKIMPath(t *testing.T) {
	opts := testOptions()
	opts.DeferOnAuthTempError = true
	authn := authentication.Results{
		DKIM:  authentication.DKIM{Result: authentication.ResultTempError},
		DMARC: authentication.DMARC{Result: authentication.ResultPass, Policy: "reject", AlignedSPF: true},
	}
	svc, _ := NewService(fakeAuth{authn}, nil, opts)
	got, _ := svc.Evaluate(context.Background(), Input{Parsed: ordinaryParsed()})
	if got.Action != ActionAccept {
		t.Fatalf("action=%s", got.Action)
	}
}

func TestDNSBLContributesToScore(t *testing.T) {
	svc, _ := NewService(fakeAuth{authentication.Results{}}, fakeReputation{[]string{"one.test", "two.test"}}, testOptions())
	got, _ := svc.Evaluate(context.Background(), Input{Auth: AuthInput{RemoteIP: net.ParseIP("192.0.2.1")}, Parsed: ordinaryParsed()})
	if got.Score != 10 || got.Action != ActionSpam {
		t.Fatalf("score=%d action=%s", got.Score, got.Action)
	}
}
