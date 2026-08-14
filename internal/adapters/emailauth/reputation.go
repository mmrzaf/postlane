package emailauth

import (
	"context"
	"fmt"
	"net"
	"strings"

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
	var result inboundpolicy.ReputationResult
	for _, zone := range c.zones {
		_, err := c.resolver.LookupIPAddr(ctx, queryPrefix+"."+zone)
		if err == nil {
			result.ListedZones = append(result.ListedZones, zone)
			continue
		}
		var dnsErr *net.DNSError
		isDNS := asDNSError(err, &dnsErr)
		if isDNS && dnsErr.IsNotFound {
			continue
		}
		if isDNS && (dnsErr.IsTemporary || dnsErr.IsTimeout) {
			result.TempErrors = append(result.TempErrors, zone)
		}
	}
	return result, nil
}

func asDNSError(err error, target **net.DNSError) bool {
	for err != nil {
		if e, ok := err.(*net.DNSError); ok {
			*target = e
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			break
		}
		err = u.Unwrap()
	}
	return false
}

func reverseIP(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d", v4[3], v4[2], v4[1], v4[0])
	}
	v6 := ip.To16()
	if v6 == nil {
		return ""
	}
	hex := fmt.Sprintf("%032x", v6)
	parts := make([]string, 0, 32)
	for i := len(hex) - 1; i >= 0; i-- {
		parts = append(parts, string(hex[i]))
	}
	return strings.Join(parts, ".")
}
