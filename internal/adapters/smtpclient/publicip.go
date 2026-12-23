package smtpclient

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

var blockedDeliveryPrefixes = mustPrefixes(
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.88.99.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"64:ff9b:1::/48",
	"100::/64",
	"2001::/32",
	"2001:db8::/32",
	"fc00::/7",
	"fe80::/10",
	"fec0::/10",
	"ff00::/8",
)

func publicHostIPs(ctx context.Context, resolver interface {
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
}, host string) ([]net.IP, error) {
	addrs, err := resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(addrs))
	ips := make([]net.IP, 0, len(addrs))
	for _, addr := range addrs {
		if !isPublicDeliveryIP(addr.IP) {
			continue
		}
		key := addr.IP.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		ips = append(ips, append(net.IP(nil), addr.IP...))
	}
	if len(ips) == 0 {
		return nil, errors.New("hostname resolves only to non-public or reserved addresses")
	}
	return ips, nil
}

func isPublicDeliveryIP(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = embeddedIPv4(addr.Unmap())
	if !addr.IsGlobalUnicast() {
		return false
	}
	for _, prefix := range blockedDeliveryPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

var (
	nat64Prefix  = netip.MustParsePrefix("64:ff9b::/96")
	sixToFourNet = netip.MustParsePrefix("2002::/16")
)

// embeddedIPv4 returns the IPv4 address a translated IPv6 address leads to, so
// the rules for IPv4 also hold for it. An IPv6-only host reaches every IPv4 mail
// server through NAT64 (RFC 6052), so these addresses cannot just be refused.
func embeddedIPv4(addr netip.Addr) netip.Addr {
	if !addr.Is6() {
		return addr
	}
	raw := addr.As16()
	switch {
	case nat64Prefix.Contains(addr):
		return netip.AddrFrom4([4]byte(raw[12:16]))
	case sixToFourNet.Contains(addr):
		return netip.AddrFrom4([4]byte(raw[2:6]))
	}
	return addr
}

func mustPrefixes(values ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		out = append(out, netip.MustParsePrefix(value))
	}
	return out
}
