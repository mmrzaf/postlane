package routing

import (
	"context"
	"errors"
	"testing"
)

type routingDirectoryFake struct {
	addresses map[string]AddressRoute
	accounts  map[string]AccountRoute
	err       error
}

func (f routingDirectoryFake) LookupAddressRoute(_ context.Context, localPart string) (AddressRoute, error) {
	if f.err != nil {
		return AddressRoute{}, f.err
	}
	route, ok := f.addresses[localPart]
	if !ok {
		return AddressRoute{}, ErrDirectoryAddressNotFound
	}
	return route, nil
}

func (f routingDirectoryFake) LookupAccountRoute(_ context.Context, username string) (AccountRoute, error) {
	if f.err != nil {
		return AccountRoute{}, f.err
	}
	route, ok := f.accounts[username]
	if !ok {
		return AccountRoute{}, ErrDirectoryAccountNotFound
	}
	return route, nil
}

func TestResolveRecipientExactPlusCatchAll(t *testing.T) {
	t.Parallel()
	directory := routingDirectoryFake{
		addresses: map[string]AddressRoute{
			"support": {
				AddressID: "addr-support", LocalPart: "support", Enabled: true,
				Targets: []AccountRoute{{ID: "acct-a", Username: "alice", Active: true}},
			},
		},
		accounts: map[string]AccountRoute{
			"admin": {ID: "acct-admin", Username: "admin", Active: true},
		},
	}
	service, err := NewService(directory, Options{Domain: "example.com", CatchAllEnabled: true, CatchAllAccount: "admin"})
	if err != nil {
		t.Fatal(err)
	}

	exact, err := service.ResolveRecipient(context.Background(), "Support@EXAMPLE.com")
	if err != nil {
		t.Fatal(err)
	}
	if exact.EnvelopeAddress != "support@example.com" || exact.CanonicalAddress != "support@example.com" || exact.AddressID != "addr-support" || exact.CatchAll {
		t.Fatalf("exact=%+v", exact)
	}

	plus, err := service.ResolveRecipient(context.Background(), "support+Ticket42@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if plus.EnvelopeAddress != "support+ticket42@example.com" || plus.CanonicalAddress != "support@example.com" || plus.PlusTag != "ticket42" {
		t.Fatalf("plus=%+v", plus)
	}

	catchAll, err := service.ResolveRecipient(context.Background(), "unknown@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !catchAll.CatchAll || catchAll.EnvelopeAddress != "unknown@example.com" || len(catchAll.Targets) != 1 || catchAll.Targets[0].ID != "acct-admin" {
		t.Fatalf("catchAll=%+v", catchAll)
	}
}

func TestResolveRecipientRejectsNonLocalAndDisabled(t *testing.T) {
	t.Parallel()
	service, err := NewService(routingDirectoryFake{addresses: map[string]AddressRoute{
		"disabled": {AddressID: "addr-disabled", LocalPart: "disabled", Enabled: false},
	}}, Options{Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := service.ResolveRecipient(context.Background(), "person@example.net"); !errors.Is(err, ErrRecipientNotLocal) {
		t.Fatalf("nonlocal error=%v", err)
	}
	if _, err := service.ResolveRecipient(context.Background(), "disabled@example.com"); !errors.Is(err, ErrRecipientDisabled) {
		t.Fatalf("disabled error=%v", err)
	}
	if _, err := service.ResolveRecipient(context.Background(), "missing@example.com"); !errors.Is(err, ErrRecipientNotFound) {
		t.Fatalf("missing error=%v", err)
	}
}

func TestBuildMailboxDeliveriesDeduplicatesAccounts(t *testing.T) {
	t.Parallel()
	got := BuildMailboxDeliveries([]ResolvedRecipient{
		{EnvelopeAddress: "first@example.com", AddressID: "addr-1", Targets: []AccountRoute{{ID: "acct-a", Active: true}, {ID: "acct-b", Active: true}}},
		{EnvelopeAddress: "second@example.com", AddressID: "addr-2", Targets: []AccountRoute{{ID: "acct-a", Active: true}}},
	})
	if len(got) != 2 {
		t.Fatalf("deliveries=%+v", got)
	}
	if got[0].AccountID != "acct-a" || got[0].EnvelopeRecipient != "first@example.com" || got[1].AccountID != "acct-b" {
		t.Fatalf("deliveries=%+v", got)
	}
}
