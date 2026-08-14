package dnsresolver

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Resolver delegates ordinary lookups to Go's configured resolver and uses a
// raw DNS client only where protocol semantics require preserving the DNS
// response code (notably DMARC's NXDOMAIN-based non-existent-domain test).
type Resolver struct {
	standard *net.Resolver
	servers  []string
	timeout  time.Duration
}

func New(standard *net.Resolver) (*Resolver, error) {
	if standard == nil {
		standard = net.DefaultResolver
	}
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return nil, fmt.Errorf("read resolver configuration: %w", err)
	}
	if len(cfg.Servers) == 0 {
		return nil, fmt.Errorf("resolver configuration contains no nameservers")
	}
	port := cfg.Port
	if port == "" {
		port = "53"
	}
	servers := make([]string, 0, len(cfg.Servers))
	for _, server := range cfg.Servers {
		servers = append(servers, net.JoinHostPort(server, port))
	}
	return &Resolver{standard: standard, servers: servers, timeout: 5 * time.Second}, nil
}

func (r *Resolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return r.standard.LookupTXT(ctx, name)
}

func (r *Resolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return r.standard.LookupMX(ctx, name)
}

func (r *Resolver) LookupIPAddr(ctx context.Context, name string) ([]net.IPAddr, error) {
	return r.standard.LookupIPAddr(ctx, name)
}

func (r *Resolver) LookupAddr(ctx context.Context, address string) ([]string, error) {
	return r.standard.LookupAddr(ctx, address)
}

// DomainExists implements DMARC's RFC 9989 / RFC 8020 existence rule: an
// NXDOMAIN answer means the name does not exist; a successful NODATA answer
// still means the domain exists. Querying A is sufficient because only RCODE
// is relevant here, not whether an A RR is present.
func (r *Resolver) DomainExists(ctx context.Context, domain string) (bool, error) {
	domain = strings.TrimSpace(strings.TrimSuffix(domain, "."))
	if domain == "" {
		return false, fmt.Errorf("domain is empty")
	}

	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	var lastErr error
	for _, server := range r.servers {
		resp, err := r.exchange(ctx, msg, server, "udp")
		if err != nil {
			lastErr = err
			continue
		}
		if resp.Truncated {
			resp, err = r.exchange(ctx, msg, server, "tcp")
			if err != nil {
				lastErr = err
				continue
			}
		}
		switch resp.Rcode {
		case dns.RcodeSuccess:
			return true, nil
		case dns.RcodeNameError:
			return false, nil
		case dns.RcodeServerFailure, dns.RcodeRefused:
			lastErr = &net.DNSError{Err: dns.RcodeToString[resp.Rcode], Name: domain, IsTemporary: true}
			continue
		default:
			return false, &net.DNSError{Err: dns.RcodeToString[resp.Rcode], Name: domain}
		}
	}
	if lastErr == nil {
		lastErr = &net.DNSError{Err: "no DNS response", Name: domain, IsTemporary: true}
	}
	return false, lastErr
}

func (r *Resolver) exchange(ctx context.Context, msg *dns.Msg, server, network string) (*dns.Msg, error) {
	client := &dns.Client{Net: network, Timeout: r.timeout}
	resp, _, err := client.ExchangeContext(ctx, msg.Copy(), server)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &net.DNSError{Err: err.Error(), Name: msg.Question[0].Name, IsTemporary: true}
	}
	if resp == nil {
		return nil, &net.DNSError{Err: "empty DNS response", Name: msg.Question[0].Name, IsTemporary: true}
	}
	return resp, nil
}
