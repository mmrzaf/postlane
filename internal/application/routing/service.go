package routing

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"postlane/internal/domain/addressing"
)

type Options struct {
	Domain          string
	CatchAllEnabled bool
	CatchAllAccount string
}

type Service struct {
	directory       Directory
	domain          string
	catchAllEnabled bool
	catchAllAccount string
}

func NewService(directory Directory, opts Options) (*Service, error) {
	if directory == nil {
		return nil, errors.New("routing directory is required")
	}
	domain, err := addressing.NormalizeDomain(opts.Domain)
	if err != nil {
		return nil, fmt.Errorf("routing domain: %w", err)
	}
	catchAllAccount := ""
	if opts.CatchAllEnabled {
		catchAllAccount, err = addressing.NormalizeUsername(opts.CatchAllAccount)
		if err != nil {
			return nil, fmt.Errorf("catch-all account: %w", err)
		}
	}
	return &Service{directory: directory, domain: domain, catchAllEnabled: opts.CatchAllEnabled, catchAllAccount: catchAllAccount}, nil
}

func (s *Service) Domain() string { return s.domain }

// Preflight validates routing configuration that depends on database state.
func (s *Service) Preflight(ctx context.Context) error {
	if !s.catchAllEnabled {
		return nil
	}
	account, err := s.directory.LookupAccountRoute(ctx, s.catchAllAccount)
	if err != nil {
		if errors.Is(err, ErrDirectoryAccountNotFound) {
			return fmt.Errorf("catch-all account %q does not exist", s.catchAllAccount)
		}
		return fmt.Errorf("lookup catch-all account: %w", err)
	}
	if !account.Active {
		return fmt.Errorf("catch-all account %q is disabled", s.catchAllAccount)
	}
	return nil
}

func (s *Service) CheckRecipient(ctx context.Context, address string) (string, error) {
	resolved, err := s.ResolveRecipient(ctx, address)
	if err != nil {
		return "", err
	}
	return resolved.EnvelopeAddress, nil
}

func (s *Service) ResolveRecipients(ctx context.Context, addresses []string) ([]ResolvedRecipient, error) {
	resolved := make([]ResolvedRecipient, 0, len(addresses))
	seen := make(map[string]struct{}, len(addresses))
	for _, address := range addresses {
		route, err := s.ResolveRecipient(ctx, address)
		if err != nil {
			return nil, err
		}
		key := strings.ToLower(route.EnvelopeAddress)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		resolved = append(resolved, route)
	}
	return resolved, nil
}

func (s *Service) ResolveRecipient(ctx context.Context, address string) (ResolvedRecipient, error) {
	var localPart, domain, fullAddress string
	var err error
	if strings.Contains(address, "@") {
		localPart, domain, fullAddress, err = addressing.ParseAddress(address)
		if err != nil {
			return ResolvedRecipient{}, ErrRecipientNotFound
		}
		if domain != s.domain {
			return ResolvedRecipient{}, ErrRecipientNotLocal
		}
	} else {
		localPart, fullAddress, err = addressing.ParseOwnedAddress(address, s.domain)
		if err != nil {
			return ResolvedRecipient{}, ErrRecipientNotFound
		}
	}

	route, err := s.directory.LookupAddressRoute(ctx, localPart)
	if err == nil {
		return s.resolveAddressRoute(fullAddress, route, "")
	}
	if !errors.Is(err, ErrDirectoryAddressNotFound) {
		return ResolvedRecipient{}, fmt.Errorf("lookup recipient address: %w", err)
	}

	base, tag, plus := addressing.SplitPlusAddress(localPart)
	if plus {
		route, err = s.directory.LookupAddressRoute(ctx, base)
		if err == nil {
			return s.resolveAddressRoute(fullAddress, route, tag)
		}
		if !errors.Is(err, ErrDirectoryAddressNotFound) {
			return ResolvedRecipient{}, fmt.Errorf("lookup plus-address recipient: %w", err)
		}
	}

	if !s.catchAllEnabled {
		return ResolvedRecipient{}, ErrRecipientNotFound
	}
	account, err := s.directory.LookupAccountRoute(ctx, s.catchAllAccount)
	if err != nil {
		if errors.Is(err, ErrDirectoryAccountNotFound) {
			return ResolvedRecipient{}, ErrRecipientUnavailable
		}
		return ResolvedRecipient{}, fmt.Errorf("lookup catch-all account: %w", err)
	}
	if !account.Active {
		return ResolvedRecipient{}, ErrRecipientUnavailable
	}
	return ResolvedRecipient{EnvelopeAddress: fullAddress, CatchAll: true, Targets: []AccountRoute{account}}, nil
}

func (s *Service) resolveAddressRoute(envelopeAddress string, route AddressRoute, plusTag string) (ResolvedRecipient, error) {
	if !route.Enabled {
		return ResolvedRecipient{}, ErrRecipientDisabled
	}
	active := make([]AccountRoute, 0, len(route.Targets))
	seen := make(map[string]struct{}, len(route.Targets))
	for _, target := range route.Targets {
		if !target.Active || target.ID == "" {
			continue
		}
		if _, exists := seen[target.ID]; exists {
			continue
		}
		seen[target.ID] = struct{}{}
		active = append(active, target)
	}
	if len(active) == 0 {
		return ResolvedRecipient{}, ErrRecipientUnavailable
	}
	return ResolvedRecipient{
		EnvelopeAddress: envelopeAddress, CanonicalAddress: route.LocalPart + "@" + s.domain,
		AddressID: route.AddressID, PlusTag: plusTag, Targets: active,
	}, nil
}

func BuildMailboxDeliveries(recipients []ResolvedRecipient) []MailboxDelivery {
	byAccount := make(map[string]MailboxDelivery)
	order := make([]string, 0)
	for _, recipient := range recipients {
		for _, target := range recipient.Targets {
			if _, exists := byAccount[target.ID]; exists {
				continue
			}
			byAccount[target.ID] = MailboxDelivery{
				AccountID: target.ID, DeliveryAddressID: recipient.AddressID, EnvelopeRecipient: recipient.EnvelopeAddress,
			}
			order = append(order, target.ID)
		}
	}
	result := make([]MailboxDelivery, 0, len(order))
	for _, accountID := range order {
		result = append(result, byAccount[accountID])
	}
	return result
}
