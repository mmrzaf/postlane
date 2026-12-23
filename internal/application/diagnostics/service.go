package diagnostics

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"postlane/internal/application/routing"
)

type Options struct {
	Domain             string
	Hostname           string
	DKIMSelector       string
	DKIMPrivateKeyFile string
	SMTPPort           int
	SubmissionEnabled  bool
	SubmissionPort     int
	HTTPSHost          string
	HTTPSPort          int
	HTTPSIsTLS         bool
	Timeout            time.Duration
}

type Service struct {
	resolver   Resolver
	tls        TLSProbe
	dkim       DKIMInspector
	recipients Recipients
	opts       Options
	now        func() time.Time
}

func NewService(resolver Resolver, tls TLSProbe, dkim DKIMInspector, recipients Recipients, opts Options) (*Service, error) {
	if resolver == nil || tls == nil || dkim == nil || recipients == nil {
		return nil, errors.New("diagnostic dependencies are required")
	}
	opts.Domain = normalizeDomain(opts.Domain)
	opts.Hostname = normalizeDomain(opts.Hostname)
	if opts.Domain == "" || opts.Hostname == "" {
		return nil, errors.New("diagnostic domain and hostname are required")
	}
	if strings.TrimSpace(opts.DKIMSelector) == "" || strings.TrimSpace(opts.DKIMPrivateKeyFile) == "" {
		return nil, errors.New("DKIM diagnostics require selector and private key file")
	}
	if opts.SMTPPort <= 0 || opts.SMTPPort > 65535 {
		opts.SMTPPort = 25
	}
	if opts.SubmissionPort <= 0 || opts.SubmissionPort > 65535 {
		opts.SubmissionPort = 587
	}
	if opts.HTTPSPort <= 0 || opts.HTTPSPort > 65535 {
		opts.HTTPSPort = 443
	}
	if opts.HTTPSHost == "" {
		opts.HTTPSHost = opts.Hostname
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	return &Service{resolver: resolver, tls: tls, dkim: dkim, recipients: recipients, opts: opts, now: func() time.Time { return time.Now().UTC() }}, nil
}

func (s *Service) Run(ctx context.Context) Report {
	started := s.now()
	type result struct{ check Check }
	checks := []func(context.Context) Check{
		s.checkAddresses,
		s.checkMX,
		s.checkPTR,
		s.checkSPF,
		s.checkDKIM,
		s.checkDMARC,
		s.checkPostmaster,
		s.checkSMTP,
	}
	if s.opts.SubmissionEnabled {
		checks = append(checks, s.checkSubmission)
	}
	checks = append(checks, s.checkHTTPS)

	out := make(chan result, len(checks))
	var wg sync.WaitGroup
	for _, fn := range checks {
		fn := fn
		wg.Add(1)
		go func() {
			defer wg.Done()
			checkCtx, cancel := context.WithTimeout(ctx, s.opts.Timeout)
			defer cancel()
			out <- result{check: fn(checkCtx)}
		}()
	}
	wg.Wait()
	close(out)

	report := Report{Domain: s.opts.Domain, Hostname: s.opts.Hostname, CheckedAt: started}
	for value := range out {
		report.Checks = append(report.Checks, value.check)
	}
	order := map[string]int{"dns-address": 0, "dns-mx": 1, "dns-ptr": 2, "dns-spf": 3, "dns-dkim": 4, "dns-dmarc": 5, "postmaster": 6, "smtp-tls": 7, "submission-tls": 8, "https-tls": 9}
	sort.SliceStable(report.Checks, func(i, j int) bool { return order[report.Checks[i].Key] < order[report.Checks[j].Key] })
	return report
}

func (s *Service) timed(key, name string, fn func() (Status, string, string)) Check {
	started := s.now()
	status, summary, detail := fn()
	return Check{Key: key, Name: name, Status: status, Summary: summary, Detail: detail, CheckedAt: started, Duration: s.now().Sub(started)}
}

func (s *Service) checkAddresses(ctx context.Context) Check {
	return s.timed("dns-address", "Mail hostname address", func() (Status, string, string) {
		ips, err := s.resolver.LookupIPAddr(ctx, s.opts.Hostname)
		if err != nil || len(ips) == 0 {
			return StatusFail, "mail hostname has no usable A/AAAA result", errorDetail(err)
		}
		values := make([]string, 0, len(ips))
		for _, ip := range ips {
			values = append(values, ip.IP.String())
		}
		sort.Strings(values)
		return StatusPass, strings.Join(values, ", "), "The SMTP hostname resolves to at least one IP address."
	})
}

func (s *Service) checkMX(ctx context.Context) Check {
	return s.timed("dns-mx", "MX record", func() (Status, string, string) {
		mx, err := s.resolver.LookupMX(ctx, s.opts.Domain)
		if err != nil || len(mx) == 0 {
			return StatusFail, "domain has no MX record", errorDetail(err)
		}
		values := make([]string, 0, len(mx))
		matched := false
		for _, record := range mx {
			host := normalizeDomain(record.Host)
			values = append(values, fmt.Sprintf("%d %s", record.Pref, host))
			if host == s.opts.Hostname {
				matched = true
			}
		}
		if !matched {
			return StatusWarn, strings.Join(values, ", "), "MX exists but none points to the configured mail hostname. This is valid only if inbound mail is intentionally handled elsewhere."
		}
		return StatusPass, strings.Join(values, ", "), "At least one MX record targets the configured mail hostname."
	})
}

func (s *Service) checkPTR(ctx context.Context) Check {
	return s.timed("dns-ptr", "Reverse DNS / PTR", func() (Status, string, string) {
		ips, err := s.resolver.LookupIPAddr(ctx, s.opts.Hostname)
		if err != nil || len(ips) == 0 {
			return StatusFail, "cannot resolve hostname before PTR check", errorDetail(err)
		}
		var found []string
		matched := false
		for _, item := range ips {
			names, lookupErr := s.resolver.LookupAddr(ctx, item.IP.String())
			if lookupErr != nil {
				continue
			}
			for _, name := range names {
				name = normalizeDomain(name)
				found = append(found, item.IP.String()+" → "+name)
				if name == s.opts.Hostname {
					matched = true
				}
			}
		}
		if len(found) == 0 {
			return StatusFail, "no PTR result matched the server IPs", "Configure reverse DNS/PTR with the VPS provider."
		}
		sort.Strings(found)
		if !matched {
			return StatusWarn, strings.Join(found, "; "), "PTR exists but does not point back to the configured mail hostname."
		}
		return StatusPass, strings.Join(found, "; "), "Reverse DNS includes the configured mail hostname."
	})
}

func (s *Service) checkSPF(ctx context.Context) Check {
	return s.timed("dns-spf", "SPF", func() (Status, string, string) {
		records, err := s.resolver.LookupTXT(ctx, s.opts.Domain)
		if err != nil {
			return StatusFail, "SPF lookup failed", errorDetail(err)
		}
		var spf []string
		for _, record := range records {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(record)), "v=spf1") {
				spf = append(spf, strings.TrimSpace(record))
			}
		}
		if len(spf) == 0 {
			return StatusFail, "no SPF record found", "Publish exactly one TXT record beginning with v=spf1."
		}
		if len(spf) > 1 {
			return StatusFail, "multiple SPF records found", strings.Join(spf, " | ")
		}
		return StatusPass, spf[0], "SPF record found."
	})
}

func (s *Service) checkDKIM(ctx context.Context) Check {
	return s.timed("dns-dkim", "DKIM", func() (Status, string, string) {
		key, err := s.dkim.Inspect(s.opts.DKIMPrivateKeyFile)
		if err != nil {
			return StatusFail, "cannot inspect configured DKIM private key", errorDetail(err)
		}
		name := strings.TrimSpace(s.opts.DKIMSelector) + "._domainkey." + s.opts.Domain
		records, err := s.resolver.LookupTXT(ctx, name)
		if err != nil {
			return StatusFail, "DKIM DNS lookup failed", errorDetail(err)
		}
		expected := compactTXT(key.PublicRecord)
		for _, record := range records {
			if compactTXT(record) == expected {
				return StatusPass, fmt.Sprintf("selector %s · RSA %d-bit", s.opts.DKIMSelector, key.Bits), "The published DKIM public key matches the configured private key."
			}
		}
		if len(records) == 0 {
			return StatusFail, "DKIM selector record is missing", "Publish TXT at " + name + ": " + key.PublicRecord
		}
		return StatusFail, "published DKIM key does not match the configured private key", "Expected TXT at " + name + ": " + key.PublicRecord
	})
}

func (s *Service) checkDMARC(ctx context.Context) Check {
	return s.timed("dns-dmarc", "DMARC", func() (Status, string, string) {
		name := "_dmarc." + s.opts.Domain
		records, err := s.resolver.LookupTXT(ctx, name)
		if err != nil {
			return StatusFail, "DMARC lookup failed", errorDetail(err)
		}
		var dmarc []string
		for _, record := range records {
			if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(record)), "V=DMARC1;") {
				dmarc = append(dmarc, strings.TrimSpace(record))
			}
		}
		if len(dmarc) == 0 {
			return StatusFail, "no DMARC record found", "Publish a TXT record at " + name + " beginning with v=DMARC1;."
		}
		if len(dmarc) > 1 {
			return StatusFail, "multiple DMARC records found", strings.Join(dmarc, " | ")
		}
		return StatusPass, dmarc[0], "Direct DMARC policy record found for the configured domain."
	})
}

func (s *Service) checkPostmaster(ctx context.Context) Check {
	return s.timed("postmaster", "Postmaster address", func() (Status, string, string) {
		address := "postmaster@" + s.opts.Domain
		_, err := s.recipients.CheckRecipient(ctx, address)
		switch {
		case err == nil:
			return StatusPass, address, "Other mail operators can reach you at the address RFC 5321 reserves for them."
		case errors.Is(err, routing.ErrRecipientNotFound), errors.Is(err, routing.ErrRecipientDisabled), errors.Is(err, routing.ErrRecipientUnavailable):
			return StatusWarn, address + " does not accept mail", "Every mail domain must accept this address (RFC 5321). Add it under Addresses and deliver it to an account somebody reads."
		default:
			return StatusFail, "cannot look up the postmaster address", errorDetail(err)
		}
	})
}

func (s *Service) checkSMTP(ctx context.Context) Check {
	return s.timed("smtp-tls", "SMTP STARTTLS", func() (Status, string, string) {
		info, err := s.tls.ProbeSMTP(ctx, s.opts.Hostname, s.opts.SMTPPort)
		if err != nil {
			return StatusFail, "SMTP STARTTLS probe failed", errorDetail(err)
		}
		return s.tlsVerdict(info, "The configured public SMTP endpoint negotiated verified TLS.")
	})
}

func (s *Service) checkSubmission(ctx context.Context) Check {
	return s.timed("submission-tls", "Submission STARTTLS", func() (Status, string, string) {
		info, err := s.tls.ProbeSMTP(ctx, s.opts.Hostname, s.opts.SubmissionPort)
		if err != nil {
			return StatusFail, "submission STARTTLS probe failed", errorDetail(err)
		}
		return s.tlsVerdict(info, "The configured submission endpoint negotiated verified TLS.")
	})
}

func (s *Service) checkHTTPS(ctx context.Context) Check {
	return s.timed("https-tls", "Webmail HTTPS", func() (Status, string, string) {
		if !s.opts.HTTPSIsTLS {
			return StatusWarn, "public origin uses HTTP", "Use HTTPS for any non-local deployment."
		}
		info, err := s.tls.ProbeHTTPS(ctx, s.opts.HTTPSHost, s.opts.HTTPSPort)
		if err != nil {
			return StatusFail, "HTTPS TLS probe failed", errorDetail(err)
		}
		return s.tlsVerdict(info, "The configured public webmail endpoint presents a valid TLS certificate.")
	})
}

// certificateNotice is how close to its end a certificate counts as not renewed.
const certificateNotice = 14 * 24 * time.Hour

func (s *Service) tlsVerdict(info TLSInfo, detail string) (Status, string, string) {
	if !info.NotAfter.IsZero() && info.NotAfter.Sub(s.now()) < certificateNotice {
		return StatusWarn, tlsSummary(info), "The certificate ends soon. Check that it is being renewed and that the new files reach this server."
	}
	return StatusPass, tlsSummary(info), detail
}

func tlsSummary(info TLSInfo) string {
	parts := []string{info.Version}
	if info.Cipher != "" {
		parts = append(parts, info.Cipher)
	}
	if !info.NotAfter.IsZero() {
		parts = append(parts, "expires "+info.NotAfter.UTC().Format("2006-01-02"))
	}
	return strings.Join(parts, " · ")
}

func normalizeDomain(value string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
}
func compactTXT(value string) string {
	return strings.Join(strings.Fields(strings.TrimSpace(value)), "")
}
func errorDetail(err error) string {
	if err == nil {
		return "No usable DNS or network result was returned."
	}
	return err.Error()
}
