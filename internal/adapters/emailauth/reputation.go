package emailauth

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"postlane/internal/application/inboundpolicy"
)

type ReputationChecker struct {
	resolver Resolver
	zones    []string
}

func NewReputationChecker(resolver Resolver, zones []string) (*ReputationChecker, error) {
	if resolver == nil {
		return nil, fmt.Errorf("reputation resolver is required")
	}
	seen := map[string]struct{}{}
	clean := make([]string, 0, len(zones))
	for _, zone := range zones {
		zone = normalizeDomain(zone)
		if zone == "" || strings.ContainsAny(zone, " /@") {
			return nil, fmt.Errorf("invalid DNSBL zone %q", zone)
		}
		if _, ok := seen[zone]; ok {
			continue
		}
		seen[zone] = struct{}{}
		clean = append(clean, zone)
	}
	return &ReputationChecker{resolver: resolver, zones: clean}, nil
}

func (c *ReputationChecker) Check(ctx context.Context, in inboundpolicy.ReputationInput) (inboundpolicy.ReputationResult, error) {
	if len(c.zones) == 0 || in.RemoteIP == nil {
		return inboundpolicy.ReputationResult{}, nil
	}
	queryPrefix := reverseIP(in.RemoteIP)
	if queryPrefix == "" {
		return inboundpolicy.ReputationResult{}, nil
	}
	answers := make([]lookupAnswer, len(c.zones))
	var wg sync.WaitGroup
	for i, zone := range c.zones {
		wg.Go(func() { answers[i] = c.lookup(ctx, queryPrefix+"."+zone) })
	}
	wg.Wait()

	var result inboundpolicy.ReputationResult
	for i, zone := range c.zones {
		switch answers[i] {
		case answerListed:
			result.ListedZones = append(result.ListedZones, zone)
		case answerUnavailable:
			result.TempErrors = append(result.TempErrors, zone)
		}
	}
	return result, nil
}

type lookupAnswer int

const (
	answerNotListed lookupAnswer = iota
	answerListed
	answerUnavailable
)

// lookup reads one zone's answer by RFC 5782: a listing is an address in
// 127.0.0.0/8. Lists use 127.255.255.0/24 to refuse a query (a public resolver,
// too many queries), and an expired list may answer every name with an ordinary
// address. Neither says anything about the sender.
func (c *ReputationChecker) lookup(ctx context.Context, name string) lookupAnswer {
	addresses, err := c.resolver.LookupIPAddr(ctx, name)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return answerNotListed
		}
		return answerUnavailable
	}
	for _, address := range addresses {
		if v4 := address.IP.To4(); v4 != nil && v4[0] == 127 && !(v4[1] == 255 && v4[2] == 255) {
			return answerListed
		}
	}
	return answerUnavailable
}

func reverseIP(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d", v4[3], v4[2], v4[1], v4[0])
	}
	v6 := ip.To16()
	if v6 == nil {
		return ""
	}
	digits := hex.EncodeToString(v6)
	parts := make([]string, 0, len(digits))
	for i := len(digits) - 1; i >= 0; i-- {
		parts = append(parts, digits[i:i+1])
	}
	return strings.Join(parts, ".")
}
