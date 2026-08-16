package inbound

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"testing"
	"time"

	"postlane/internal/application/inboundpolicy"
	"postlane/internal/application/routing"
	"postlane/internal/domain/authentication"
	domainmail "postlane/internal/domain/mail"
)

type allowAuthenticator struct{}

func (allowAuthenticator) Evaluate(context.Context, inboundpolicy.AuthInput) (authentication.Results, error) {
	return authentication.Results{
		SPF:   authentication.SPF{Result: authentication.ResultPass},
		DKIM:  authentication.DKIM{Result: authentication.ResultNone},
		DMARC: authentication.DMARC{Result: authentication.ResultNone},
	}, nil
}

func newAllowPolicy(t *testing.T) *inboundpolicy.Service {
	t.Helper()
	policy, err := inboundpolicy.NewService(allowAuthenticator{}, nil, inboundpolicy.Options{
		LocalDomain: "example.com", SpamThreshold: 6, DNSBLScore: 5, SPFFailScore: 2, SPFSoftFailScore: 1, DKIMFailScore: 1, DMARCFailScore: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

type fakeDirectory struct {
	addresses map[string]routing.AddressRoute
	accounts  map[string]routing.AccountRoute
}

func (f *fakeDirectory) LookupAddressRoute(_ context.Context, localPart string) (routing.AddressRoute, error) {
	route, ok := f.addresses[localPart]
	if !ok {
		return routing.AddressRoute{}, routing.ErrDirectoryAddressNotFound
	}
	return route, nil
}

func (f *fakeDirectory) LookupAccountRoute(_ context.Context, username string) (routing.AccountRoute, error) {
	route, ok := f.accounts[username]
	if !ok {
		return routing.AccountRoute{}, routing.ErrDirectoryAccountNotFound
	}
	return route, nil
}

type fakeStore struct {
	stored []StoredMessage
	err    error
}

func (f *fakeStore) StoreInbound(_ context.Context, stored StoredMessage) (AcceptResult, error) {
	if f.err != nil {
		return AcceptResult{}, f.err
	}
	f.stored = append(f.stored, stored)
	return AcceptResult{MessageID: "message-1", TraceID: stored.TraceID}, nil
}

type fakeParser struct {
	parsed domainmail.Parsed
	err    error
}

func (f fakeParser) Parse(_ []byte) (domainmail.Parsed, error) { return f.parsed, f.err }

func newTestService(t *testing.T, directory routing.Directory, store Store, parser Parser, catchAll bool) *Service {
	t.Helper()
	router, err := routing.NewService(directory, routing.Options{Domain: "example.com", CatchAllEnabled: catchAll, CatchAllAccount: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(router, store, parser, newAllowPolicy(t), slog.New(slog.NewTextHandler(io.Discard, nil)), Options{
		MaxMessageBytes: 1024 * 1024, Hostname: "mail.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func TestCheckRecipientExactPlusAndCatchAll(t *testing.T) {
	t.Parallel()

	directory := &fakeDirectory{
		addresses: map[string]routing.AddressRoute{
			"support": {
				AddressID: "addr-support",
				LocalPart: "support",
				Enabled:   true,
				Targets: []routing.AccountRoute{
					{ID: "account-a", Username: "alice", Active: true},
					{ID: "account-b", Username: "bob", Active: false},
				},
			},
		},
		accounts: map[string]routing.AccountRoute{
			"admin": {ID: "account-admin", Username: "admin", Active: true},
		},
	}
	service := newTestService(t, directory, &fakeStore{}, fakeParser{}, true)

	for _, input := range []string{"Support@EXAMPLE.com", "support+github@example.com", "anything@example.com"} {
		got, err := service.CheckRecipient(context.Background(), input)
		if err != nil {
			t.Fatalf("CheckRecipient(%q) error = %v", input, err)
		}
		if got == "" {
			t.Fatalf("CheckRecipient(%q) returned empty address", input)
		}
	}

	if got, _ := service.CheckRecipient(context.Background(), "Support@EXAMPLE.com"); got != "support@example.com" {
		t.Fatalf("exact normalized address = %q", got)
	}
	if got, _ := service.CheckRecipient(context.Background(), "support+GitHub@EXAMPLE.com"); got != "support+github@example.com" {
		t.Fatalf("plus normalized address = %q", got)
	}
}

func TestCheckRecipientFailures(t *testing.T) {
	t.Parallel()

	directory := &fakeDirectory{
		addresses: map[string]routing.AddressRoute{
			"disabled": {AddressID: "1", LocalPart: "disabled", Enabled: false},
			"orphan": {
				AddressID: "2",
				LocalPart: "orphan",
				Enabled:   true,
				Targets:   []routing.AccountRoute{{ID: "account-a", Active: false}},
			},
		},
		accounts: map[string]routing.AccountRoute{},
	}
	service := newTestService(t, directory, &fakeStore{}, fakeParser{}, false)

	tests := []struct {
		address string
		want    error
	}{
		{"nobody@example.com", routing.ErrRecipientNotFound},
		{"user@other.example", routing.ErrRecipientNotLocal},
		{"disabled@example.com", routing.ErrRecipientDisabled},
		{"orphan@example.com", routing.ErrRecipientUnavailable},
	}
	for _, tt := range tests {
		_, err := service.CheckRecipient(context.Background(), tt.address)
		if !errors.Is(err, tt.want) {
			t.Fatalf("CheckRecipient(%q) error = %v, want %v", tt.address, err, tt.want)
		}
	}
}

func TestAcceptReResolvesAndDeduplicatesMailboxDelivery(t *testing.T) {
	t.Parallel()

	directory := &fakeDirectory{
		addresses: map[string]routing.AddressRoute{
			"me": {
				AddressID: "addr-me",
				LocalPart: "me",
				Enabled:   true,
				Targets:   []routing.AccountRoute{{ID: "account-a", Username: "alice", Active: true}},
			},
			"support": {
				AddressID: "addr-support",
				LocalPart: "support",
				Enabled:   true,
				Targets: []routing.AccountRoute{
					{ID: "account-a", Username: "alice", Active: true},
					{ID: "account-b", Username: "bob", Active: true},
				},
			},
		},
		accounts: map[string]routing.AccountRoute{},
	}
	store := &fakeStore{}
	parser := fakeParser{parsed: domainmail.Parsed{Subject: "hello", TextBody: "body"}}
	service := newTestService(t, directory, store, parser, false)

	result, err := service.Accept(context.Background(), AcceptInput{
		Envelope: Envelope{
			Sender:     "sender@example.net",
			Recipients: []string{"me@example.com", "support@example.com", "support@example.com"},
			RemoteIP:   net.ParseIP("203.0.113.10"),
			HeloName:   "mail.example.net",
		},
		RawMessage: []byte("Subject: hello\r\n\r\nbody\r\n"),
		ReceivedAt: time.Unix(1_700_000_000, 0),
	})
	if err != nil {
		t.Fatalf("Accept() error = %v", err)
	}
	if result.TraceID == "" || result.MessageID != "message-1" {
		t.Fatalf("result = %#v", result)
	}
	if len(store.stored) != 1 {
		t.Fatalf("stored messages = %d", len(store.stored))
	}
	stored := store.stored[0]
	if len(stored.Deliveries) != 2 {
		t.Fatalf("deliveries = %#v", stored.Deliveries)
	}
	if stored.Deliveries[0].AccountID != "account-a" || stored.Deliveries[0].EnvelopeRecipient != "me@example.com" {
		t.Fatalf("first delivery = %#v", stored.Deliveries[0])
	}
	if stored.Deliveries[1].AccountID != "account-b" || stored.Deliveries[1].EnvelopeRecipient != "support@example.com" {
		t.Fatalf("second delivery = %#v", stored.Deliveries[1])
	}
}

func TestAcceptStoresRawMessageWhenParserFails(t *testing.T) {
	t.Parallel()

	directory := &fakeDirectory{
		addresses: map[string]routing.AddressRoute{
			"me": {
				AddressID: "addr-me",
				LocalPart: "me",
				Enabled:   true,
				Targets:   []routing.AccountRoute{{ID: "account-a", Username: "alice", Active: true}},
			},
		},
		accounts: map[string]routing.AccountRoute{},
	}
	store := &fakeStore{}
	service := newTestService(t, directory, store, fakeParser{err: errors.New("broken MIME")}, false)

	_, err := service.Accept(context.Background(), AcceptInput{
		Envelope:   Envelope{Recipients: []string{"me@example.com"}},
		RawMessage: []byte("not really a message but it must not disappear"),
	})
	if err != nil {
		t.Fatalf("Accept() error = %v", err)
	}
	if len(store.stored) != 1 {
		t.Fatalf("stored messages = %d", len(store.stored))
	}
	if store.stored[0].ParseError == "" {
		t.Fatal("expected parse error to be persisted")
	}
	if string(store.stored[0].RawMessage) != "not really a message but it must not disappear" {
		t.Fatalf("raw message = %q", store.stored[0].RawMessage)
	}
}
