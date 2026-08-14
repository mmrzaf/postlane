package smtpclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	domaindelivery "postlane/internal/domain/delivery"
)

type Config struct {
	HeloName       string
	ConnectTimeout time.Duration
	CommandTimeout time.Duration
	DataTimeout    time.Duration
}

type DirectTransport struct {
	cfg      Config
	resolver *net.Resolver
}

func NewDirectTransport(cfg Config, resolver *net.Resolver) (*DirectTransport, error) {
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return &DirectTransport{cfg: cfg, resolver: resolver}, nil
}

func (t *DirectTransport) Deliver(ctx context.Context, job domaindelivery.Job, message domaindelivery.Message) domaindelivery.Result {
	_, domain, ok := strings.Cut(job.Recipient, "@")
	if !ok {
		return permanent("", 0, "invalid recipient domain", errors.New("invalid recipient domain"))
	}
	hosts, resolution := t.mxHosts(ctx, domain)
	if resolution.Outcome != "" {
		return resolution
	}

	var last domaindelivery.Result
	for _, host := range hosts {
		result := t.deliverHost(ctx, host, message.EnvelopeSender, job.Recipient, message.Raw)
		if result.Outcome == domaindelivery.OutcomeDelivered || result.Outcome == domaindelivery.OutcomePermanent {
			return result
		}
		last = result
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
			host := strings.TrimSuffix(strings.TrimSpace(record.Host), ".")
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
	// address records.
	ips, ipErr := t.resolver.LookupIPAddr(ctx, domain)
	if ipErr == nil && len(ips) > 0 {
		return []string{domain}, domaindelivery.Result{}
	}
	if isTemporaryDNSError(ipErr) {
		return nil, temporary(domain, 0, "temporary address lookup failure", ipErr)
	}
	return nil, permanent(domain, 0, "recipient domain has no deliverable MX or address records", firstError(err, ipErr))
}

func (t *DirectTransport) deliverHost(ctx context.Context, host, sender, recipient string, raw []byte) domaindelivery.Result {
	client, banner, err := dial(ctx, net.JoinHostPort(host, "25"), host, t.clientConfig())
	if err != nil {
		if banner.code >= 500 {
			return permanent(host, banner.code, banner.text(), err)
		}
		return temporary(host, banner.code, nonempty(banner.text(), "SMTP connection failed"), err)
	}
	defer client.close()

	ext, resp, err := client.hello()
	if err != nil {
		return classifySMTPError(host, resp, err)
	}
	if _, ok := ext["STARTTLS"]; ok {
		resp, err = client.startTLS()
		if err != nil {
			return temporary(host, resp.code, nonempty(resp.text(), "STARTTLS failed"), err)
		}
		if _, resp, err = client.hello(); err != nil {
			return classifySMTPError(host, resp, err)
		}
	}

	resp, err = client.send(sender, recipient, raw)
	if err != nil {
		return classifySMTPError(host, resp, err)
	}
	client.quit()
	return domaindelivery.Result{Outcome: domaindelivery.OutcomeDelivered, RemoteHost: host, SMTPCode: resp.code, Response: resp.text()}
}

func (t *DirectTransport) clientConfig() clientConfig {
	return clientConfig{
		heloName: t.cfg.HeloName, connectTimeout: t.cfg.ConnectTimeout, commandTimeout: t.cfg.CommandTimeout, dataTimeout: t.cfg.DataTimeout,
		tlsPolicy: tlsOpportunistic,
	}
}

type RelayConfig struct {
	Config
	Host       string
	Port       int
	Username   string
	Password   string
	RequireTLS bool
}

type RelayTransport struct{ cfg RelayConfig }

func NewRelayTransport(cfg RelayConfig) (*RelayTransport, error) {
	if err := validateConfig(cfg.Config); err != nil {
		return nil, err
	}
	cfg.Host = strings.TrimSpace(cfg.Host)
	if cfg.Host == "" || cfg.Port <= 0 || cfg.Port > 65535 {
		return nil, errors.New("relay host and valid port are required")
	}
	if (cfg.Username == "") != (cfg.Password == "") {
		return nil, errors.New("relay username and password must be configured together")
	}
	if cfg.Username != "" && !cfg.RequireTLS {
		return nil, errors.New("authenticated relay requires TLS")
	}
	return &RelayTransport{cfg: cfg}, nil
}

func (t *RelayTransport) Deliver(ctx context.Context, job domaindelivery.Job, message domaindelivery.Message) domaindelivery.Result {
	host := t.cfg.Host
	client, banner, err := dial(ctx, net.JoinHostPort(host, fmt.Sprint(t.cfg.Port)), host, clientConfig{
		heloName: t.cfg.HeloName, connectTimeout: t.cfg.ConnectTimeout, commandTimeout: t.cfg.CommandTimeout, dataTimeout: t.cfg.DataTimeout,
		tlsPolicy: tlsVerifyPKIX,
	})
	if err != nil {
		return temporary(host, banner.code, nonempty(banner.text(), "relay connection failed"), err)
	}
	defer client.close()

	ext, resp, err := client.hello()
	if err != nil {
		return temporary(host, resp.code, nonempty(resp.text(), "relay EHLO failed"), err)
	}
	tlsActive := false
	if _, ok := ext["STARTTLS"]; ok {
		resp, err = client.startTLS()
		if err != nil {
			return temporary(host, resp.code, nonempty(resp.text(), "relay STARTTLS failed"), err)
		}
		ext, resp, err = client.hello()
		if err != nil {
			return temporary(host, resp.code, nonempty(resp.text(), "relay EHLO after TLS failed"), err)
		}
		tlsActive = true
	} else if t.cfg.RequireTLS {
		return temporary(host, 0, "relay does not advertise STARTTLS", errors.New("relay TLS required"))
	}

	if t.cfg.Username != "" {
		if !tlsActive {
			return temporary(host, 0, "refusing relay authentication without TLS", errors.New("relay authentication requires TLS"))
		}
		authExt, ok := ext["AUTH"]
		if !ok || !containsWordFold(authExt, "PLAIN") {
			return temporary(host, 0, "relay does not support AUTH PLAIN", errors.New("unsupported relay authentication"))
		}
		resp, err = client.authPlain(t.cfg.Username, t.cfg.Password)
		if err != nil {
			// Relay credentials are an operator configuration failure. Keep mail
			// deferred rather than bouncing every user message as undeliverable.
			return temporary(host, resp.code, nonempty(resp.text(), "relay authentication failed"), err)
		}
	}

	resp, err = client.send(message.EnvelopeSender, job.Recipient, message.Raw)
	if err != nil {
		return classifySMTPError(host, resp, err)
	}
	client.quit()
	return domaindelivery.Result{Outcome: domaindelivery.OutcomeDelivered, RemoteHost: host, SMTPCode: resp.code, Response: resp.text()}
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

func containsWordFold(value, word string) bool {
	for _, field := range strings.Fields(value) {
		if strings.EqualFold(field, word) {
			return true
		}
	}
	return false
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
