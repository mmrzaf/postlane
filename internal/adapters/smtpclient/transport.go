package smtpclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"postlane/internal/application/transportsecurity"
	domaindelivery "postlane/internal/domain/delivery"
)

type Config struct {
	HeloName       string
	ConnectTimeout time.Duration
	CommandTimeout time.Duration
	DataTimeout    time.Duration
}

type DirectConfig struct {
	Config
	MTASTSTimeout      time.Duration
	MTASTSCacheEntries int
}

type dnsResolver interface {
	LookupMX(context.Context, string) ([]*net.MX, error)
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
	LookupTXT(context.Context, string) ([]string, error)
}

type DirectTransport struct {
	cfg      DirectConfig
	resolver dnsResolver
	mtaSTS   *mtaSTSStore
	// port is the SMTP port of every MX, 25 outside tests.
	port string
}

func NewDirectTransport(cfg DirectConfig, resolver dnsResolver, policyCache transportsecurity.MTASTSCache) (*DirectTransport, error) {
	if err := validateConfig(cfg.Config); err != nil {
		return nil, err
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	if cfg.MTASTSTimeout <= 0 {
		return nil, errors.New("MTA-STS timeout must be positive")
	}
	if cfg.MTASTSCacheEntries <= 0 || cfg.MTASTSCacheEntries > 100000 {
		return nil, errors.New("MTA-STS cache entries must be between 1 and 100000")
	}
	t := &DirectTransport{cfg: cfg, resolver: resolver, port: "25"}
	t.mtaSTS = newMTASTSStore(resolver, policyCache, cfg.MTASTSTimeout, cfg.MTASTSCacheEntries)
	return t, nil
}

// maxAddressesPerAttempt bounds the servers one attempt tries. Without it a
// domain that lists many dead hosts holds a delivery slot for as long as they
// take to time out. RFC 5321 section 5.1 asks for at least two.
const maxAddressesPerAttempt = 10

func (t *DirectTransport) Deliver(ctx context.Context, job domaindelivery.Job, message domaindelivery.Message) domaindelivery.Result {
	_, domain, ok := strings.Cut(job.Recipient, "@")
	if !ok {
		return permanent("", 0, "invalid recipient domain", errors.New("invalid recipient domain"))
	}
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	hosts, resolution := t.mxHosts(ctx, domain)
	if resolution.Outcome != "" {
		return resolution
	}

	policy := mtaSTSPolicy{}
	if t.mtaSTS != nil {
		discovered, ok, err := t.mtaSTS.Policy(ctx, domain)
		if err != nil {
			return temporary(domain, 0, "MTA-STS policy cache unavailable", err)
		}
		if ok {
			policy = discovered
		}
	}

	var last domaindelivery.Result
	addressesLeft := maxAddressesPerAttempt
	for _, host := range hosts {
		if addressesLeft <= 0 {
			break
		}
		enforce := policy.Mode == mtaSTSModeEnforce
		if enforce && !policy.MatchesMX(host) {
			last = temporary(host, 0, "MX host does not match recipient MTA-STS policy", errors.New("MTA-STS MX validation failed"))
			continue
		}
		result := t.deliverHost(ctx, host, message.EnvelopeSender, job.Recipient, message.Raw, enforce, &addressesLeft)
		if conclusive(result) {
			return result
		}
		last = preferTemporary(last, result)
	}
	if last.Outcome == "" {
		return temporary("", 0, "no usable MX hosts", errors.New("no usable MX hosts"))
	}
	return last
}

func (t *DirectTransport) mxHosts(ctx context.Context, domain string) ([]string, domaindelivery.Result) {
	mx, err := t.resolver.LookupMX(ctx, domain)
	if err == nil && len(mx) > 0 {
		sort.SliceStable(mx, func(i, j int) bool { return mx[i].Pref < mx[j].Pref })
		var hosts []string
		for _, record := range mx {
			host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(record.Host), "."))
			if host == "" {
				return nil, permanent(domain, 0, "domain publishes a Null MX and does not accept mail", errors.New("null MX"))
			}
			hosts = append(hosts, host)
		}
		return hosts, domaindelivery.Result{}
	}
	if isTemporaryDNSError(err) {
		// Never bypass a transient MX lookup failure by delivering to the
		// domain's A/AAAA record. An MX may exist but be temporarily
		// unavailable to our resolver.
		return nil, temporary(domain, 0, "temporary MX lookup failure", err)
	}
	if err != nil && !isNotFoundDNSError(err) {
		return nil, permanent(domain, 0, "recipient MX lookup failed", err)
	}

	// RFC SMTP fallback applies only when the MX lookup conclusively yields no
	// MX RRset. Then the domain itself is treated as an implicit MX if it has
	// address records. Public-address filtering happens again immediately
	// before dialing, so this lookup is only an existence check.
	ips, ipErr := t.resolver.LookupIPAddr(ctx, domain)
	if ipErr == nil && len(ips) > 0 {
		return []string{domain}, domaindelivery.Result{}
	}
	if isTemporaryDNSError(ipErr) {
		return nil, temporary(domain, 0, "temporary address lookup failure", ipErr)
	}
	return nil, permanent(domain, 0, "recipient domain has no deliverable MX or address records", firstError(err, ipErr))
}

func (t *DirectTransport) deliverHost(ctx context.Context, host, sender, recipient string, raw []byte, enforceMTASTS bool, addressesLeft *int) domaindelivery.Result {
	ips, err := publicHostIPs(ctx, t.resolver, host)
	if err != nil {
		if isTemporaryDNSError(err) {
			return temporary(host, 0, "temporary MX address lookup failure", err)
		}
		return temporary(host, 0, "MX has no safe public delivery address", err)
	}

	var last domaindelivery.Result
	for _, ip := range ips {
		if *addressesLeft <= 0 {
			break
		}
		*addressesLeft--
		result := t.deliverAddress(ctx, host, ip, sender, recipient, raw, enforceMTASTS)
		if conclusive(result) {
			return result
		}
		last = preferTemporary(last, result)
	}
	if last.Outcome == "" {
		return temporary(host, 0, "MX has no usable public delivery address", errors.New("no usable MX address"))
	}
	return last
}

func (t *DirectTransport) deliverAddress(ctx context.Context, host string, ip net.IP, sender, recipient string, raw []byte, enforceMTASTS bool) domaindelivery.Result {
	result, tlsFailed := t.deliverSession(ctx, host, ip, sender, recipient, raw, enforceMTASTS, true)
	if tlsFailed && !enforceMTASTS && ctx.Err() == nil {
		// Opportunistic TLS (RFC 7435): a peer whose STARTTLS is broken still
		// gets the message in plaintext on a fresh connection, as an MTA with
		// no TLS at all would, instead of deferring until the message expires.
		result, _ = t.deliverSession(ctx, host, ip, sender, recipient, raw, false, false)
	}
	return result
}

// deliverSession runs one SMTP session. tlsFailed reports that STARTTLS was
// offered but could not be completed, which leaves the connection unusable.
func (t *DirectTransport) deliverSession(ctx context.Context, host string, ip net.IP, sender, recipient string, raw []byte, enforceMTASTS, useTLS bool) (result domaindelivery.Result, tlsFailed bool) {
	cfg := t.clientConfig(enforceMTASTS)
	client, banner, err := dial(ctx, net.JoinHostPort(ip.String(), t.port), host, cfg)
	if err != nil {
		// Under an enforcing MTA-STS policy the peer is not authenticated until
		// STARTTLS succeeds. Do not let an unauthenticated pre-TLS 5xx banner
		// turn an active interception into a permanent bounce.
		if banner.code >= 500 && !enforceMTASTS {
			return permanent(host, banner.code, banner.text(), fmt.Errorf("%w: %w", errGreetingRefused, err)), false
		}
		return temporary(host, banner.code, nonempty(banner.text(), "SMTP connection failed"), err), false
	}
	defer client.close()

	ext, resp, err := client.hello()
	if err != nil {
		return classifyPreTLSHelloError(host, resp, err, enforceMTASTS), false
	}
	_, offered := ext["STARTTLS"]
	switch {
	case offered && useTLS:
		resp, err = client.startTLS()
		if err != nil {
			return temporary(host, resp.code, nonempty(resp.text(), "STARTTLS failed"), err), true
		}
		if _, resp, err = client.hello(); err != nil {
			return classifySMTPError(host, resp, err), false
		}
	case enforceMTASTS:
		return temporary(host, 0, "MTA-STS policy requires STARTTLS", errors.New("MTA-STS STARTTLS required")), false
	}

	resp, err = client.send(sender, recipient, raw)
	if err != nil {
		return classifySMTPError(host, resp, err), false
	}
	client.quit()
	return domaindelivery.Result{Outcome: domaindelivery.OutcomeDelivered, RemoteHost: host, SMTPCode: resp.code, Response: resp.text()}, false
}

// errGreetingRefused marks a host that answered the connection itself with 5xx.
// It speaks for that host only, not for the recipient (RFC 5321 section 3.1), so
// the domain's other hosts still get to answer.
var errGreetingRefused = errors.New("SMTP server refused the connection")

// conclusive reports a result no other host of the domain can change.
func conclusive(result domaindelivery.Result) bool {
	return result.Outcome == domaindelivery.OutcomeDelivered ||
		result.Outcome == domaindelivery.OutcomePermanent && !errors.Is(result.Err, errGreetingRefused)
}

// preferTemporary keeps a message queued while any host may still accept it.
func preferTemporary(last, result domaindelivery.Result) domaindelivery.Result {
	if last.Outcome == domaindelivery.OutcomeTemporary && result.Outcome == domaindelivery.OutcomePermanent {
		return last
	}
	return result
}

func classifyPreTLSHelloError(host string, resp response, err error, enforceMTASTS bool) domaindelivery.Result {
	// An enforcing MTA-STS destination is not authenticated until the TLS
	// handshake succeeds. Pre-TLS SMTP responses therefore cannot safely cause
	// a permanent bounce; an active interceptor could synthesize them.
	if enforceMTASTS {
		return temporary(host, resp.code, nonempty(resp.text(), "SMTP greeting failed before MTA-STS TLS"), err)
	}
	return classifySMTPError(host, resp, err)
}

func (t *DirectTransport) clientConfig(enforceMTASTS bool) clientConfig {
	policy := tlsOpportunistic
	if enforceMTASTS {
		policy = tlsVerifyPKIX
	}
	return clientConfig{
		heloName: t.cfg.HeloName, connectTimeout: t.cfg.ConnectTimeout, commandTimeout: t.cfg.CommandTimeout, dataTimeout: t.cfg.DataTimeout,
		tlsPolicy: policy,
	}
}

func validateConfig(cfg Config) error {
	if strings.TrimSpace(cfg.HeloName) == "" {
		return errors.New("SMTP client HELO name is required")
	}
	if cfg.ConnectTimeout <= 0 || cfg.CommandTimeout <= 0 || cfg.DataTimeout <= 0 {
		return errors.New("SMTP client timeouts must be positive")
	}
	return nil
}

func classifySMTPError(host string, resp response, err error) domaindelivery.Result {
	text := nonempty(resp.text(), errorText(err))
	if resp.code >= 500 && resp.code <= 599 {
		return permanent(host, resp.code, text, err)
	}
	return temporary(host, resp.code, text, err)
}

func permanent(host string, code int, text string, err error) domaindelivery.Result {
	return domaindelivery.Result{Outcome: domaindelivery.OutcomePermanent, RemoteHost: host, SMTPCode: code, Response: text, Err: err}
}

func temporary(host string, code int, text string, err error) domaindelivery.Result {
	return domaindelivery.Result{Outcome: domaindelivery.OutcomeTemporary, RemoteHost: host, SMTPCode: code, Response: text, Err: err}
}

func isTemporaryDNSError(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && (dnsErr.IsTemporary || dnsErr.IsTimeout)
}

func isNotFoundDNSError(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

func firstError(values ...error) error {
	for _, err := range values {
		if err != nil {
			return err
		}
	}
	return errors.New("unknown DNS error")
}

func nonempty(value, fallback string) string {
	if strings.TrimSpace(value) != "" {
		return strings.TrimSpace(value)
	}
	return fallback
}

func errorText(err error) string {
	if err == nil {
		return "SMTP delivery failed"
	}
	return err.Error()
}
