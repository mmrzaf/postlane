package emailauth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	stdmail "net/mail"
	"strings"

	"blitiri.com.ar/go/spf"
	"github.com/emersion/go-msgauth/dkim"
	"golang.org/x/net/idna"

	"postlane/internal/application/inboundpolicy"
	"postlane/internal/domain/authentication"
)

type Resolver interface {
	LookupTXT(context.Context, string) ([]string, error)
	LookupMX(context.Context, string) ([]*net.MX, error)
	LookupIPAddr(context.Context, string) ([]net.IPAddr, error)
	LookupAddr(context.Context, string) ([]string, error)
	DomainExists(context.Context, string) (bool, error)
}

type Engine struct {
	resolver   Resolver
	authservID string
}

func NewEngine(resolver Resolver, authservID string) (*Engine, error) {
	if resolver == nil {
		return nil, fmt.Errorf("email authentication resolver is required")
	}
	authservID = strings.ToLower(strings.TrimSpace(authservID))
	if authservID == "" || strings.ContainsAny(authservID, "\r\n; \t") {
		return nil, fmt.Errorf("valid authentication service id is required")
	}
	return &Engine{resolver: resolver, authservID: authservID}, nil
}

func (e *Engine) Evaluate(ctx context.Context, in inboundpolicy.AuthInput) (authentication.Results, error) {
	results := authentication.Results{}
	results.SPF = e.checkSPF(ctx, in)
	results.DKIM = e.checkDKIM(ctx, in.RawMessage)
	results.DMARC = e.checkDMARC(ctx, in.RawMessage, results.SPF, results.DKIM)
	results.AuthenticationResults = formatAuthenticationResults(e.authservID, results)
	return results, nil
}

func (e *Engine) checkSPF(ctx context.Context, in inboundpolicy.AuthInput) authentication.SPF {
	// DMARC uses only the RFC5321.MailFrom identity. RFC 7208 defines the
	// MailFrom identity for a null reverse-path as postmaster@HELO, so perform
	// that substitution before asking the SPF evaluator rather than switching
	// DMARC over to the distinct HELO identity.
	sender := strings.TrimSpace(in.MailFrom)
	domain := senderDomain(sender)
	if sender == "" {
		domain = normalizeDomain(in.HeloName)
		if domain != "" {
			sender = "postmaster@" + domain
		}
	}
	if in.RemoteIP == nil || domain == "" {
		return authentication.SPF{Result: authentication.ResultNone, Domain: domain, Identity: "mailfrom", Reason: "missing SPF MAIL FROM identity or client IP"}
	}
	result, err := spf.CheckHostWithSender(in.RemoteIP, in.HeloName, sender,
		spf.WithContext(ctx), spf.WithResolver(e.resolver))
	return authentication.SPF{
		Result: mapSPFResult(result), Domain: domain, Identity: "mailfrom",
		Reason: safeReason(err),
	}
}

func (e *Engine) checkDKIM(ctx context.Context, raw []byte) authentication.DKIM {
	lookup := func(domain string) ([]string, error) { return e.resolver.LookupTXT(ctx, domain) }
	verifications, err := dkim.VerifyWithOptions(bytes.NewReader(raw), &dkim.VerifyOptions{
		LookupTXT: lookup, MaxVerifications: 20,
	})
	if len(verifications) == 0 {
		if err == nil {
			return authentication.DKIM{Result: authentication.ResultNone}
		}
		if dkim.IsTempFail(err) {
			return authentication.DKIM{Result: authentication.ResultTempError}
		}
		return authentication.DKIM{Result: authentication.ResultPermError}
	}

	out := authentication.DKIM{Result: authentication.ResultFail}
	hasTemp := false
	hasPerm := false
	for _, verification := range verifications {
		sig := authentication.DKIMSignature{Domain: normalizeDomain(verification.Domain), Identifier: strings.TrimSpace(verification.Identifier)}
		switch {
		case verification.Err == nil:
			sig.Result = authentication.ResultPass
			out.Result = authentication.ResultPass
		case dkim.IsTempFail(verification.Err):
			sig.Result = authentication.ResultTempError
			hasTemp = true
		case dkim.IsPermFail(verification.Err):
			sig.Result = authentication.ResultPermError
			hasPerm = true
		default:
			sig.Result = authentication.ResultFail
		}
		sig.Reason = safeReason(verification.Err)
		out.Signatures = append(out.Signatures, sig)
	}
	if out.Result != authentication.ResultPass {
		if hasTemp {
			out.Result = authentication.ResultTempError
		} else if hasPerm {
			out.Result = authentication.ResultPermError
		}
	}
	if err != nil && out.Result == authentication.ResultFail {
		if dkim.IsTempFail(err) {
			out.Result = authentication.ResultTempError
		}
		if dkim.IsPermFail(err) {
			out.Result = authentication.ResultPermError
		}
	}
	return out
}

func fromDomain(raw []byte) (string, error) {
	msg, err := stdmail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return "", fmt.Errorf("parse message for DMARC: %w", err)
	}
	fromFields := msg.Header["From"]
	if len(fromFields) != 1 {
		return "", fmt.Errorf("DMARC requires exactly one valid RFC5322 From field")
	}
	addresses, err := stdmail.ParseAddressList(fromFields[0])
	if err != nil || len(addresses) == 0 {
		return "", fmt.Errorf("DMARC requires a valid RFC5322 From field")
	}
	domains := make(map[string]struct{}, len(addresses))
	for _, address := range addresses {
		domain := senderDomain(address.Address)
		if domain == "" {
			return "", fmt.Errorf("RFC5322 From has no domain")
		}
		domain, err = idna.Lookup.ToASCII(domain)
		if err != nil {
			return "", fmt.Errorf("RFC5322 From domain is not a valid IDNA domain: %w", err)
		}
		domain = normalizeDomain(domain)
		domains[domain] = struct{}{}
	}
	if len(domains) != 1 {
		return "", fmt.Errorf("DMARC requires exactly one RFC5322 From domain")
	}
	for domain := range domains {
		return domain, nil
	}
	return "", fmt.Errorf("RFC5322 From has no domain")
}

func mapSPFResult(result spf.Result) authentication.Result {
	switch result {
	case spf.Pass:
		return authentication.ResultPass
	case spf.Fail:
		return authentication.ResultFail
	case spf.SoftFail:
		return authentication.ResultSoftFail
	case spf.Neutral:
		return authentication.ResultNeutral
	case spf.TempError:
		return authentication.ResultTempError
	case spf.PermError:
		return authentication.ResultPermError
	default:
		return authentication.ResultNone
	}
}

func senderDomain(address string) string {
	address = strings.TrimSpace(address)
	idx := strings.LastIndexByte(address, '@')
	if idx < 0 || idx == len(address)-1 {
		return ""
	}
	return normalizeDomain(address[idx+1:])
}

func normalizeDomain(domain string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
}

func safeReason(err error) string {
	if err == nil {
		return ""
	}
	s := strings.ReplaceAll(err.Error(), "\x00", "?")
	if len(s) > 512 {
		s = s[:512]
	}
	return s
}

func isTemporaryDNS(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && (dnsErr.IsTemporary || dnsErr.IsTimeout)
}

func formatAuthenticationResults(authservID string, r authentication.Results) string {
	var parts []string
	spfPart := fmt.Sprintf("spf=%s", r.SPF.Result)
	if r.SPF.Domain != "" {
		spfPart += " smtp.mailfrom=" + safeToken(r.SPF.Domain)
	}
	parts = append(parts, spfPart)
	if len(r.DKIM.Signatures) == 0 {
		parts = append(parts, "dkim="+string(r.DKIM.Result))
	} else {
		for _, sig := range r.DKIM.Signatures {
			part := "dkim=" + string(sig.Result)
			if sig.Domain != "" {
				part += " header.d=" + safeToken(sig.Domain)
			}
			parts = append(parts, part)
		}
	}
	dmarcPart := "dmarc=" + string(r.DMARC.Result)
	if r.DMARC.FromDomain != "" {
		dmarcPart += " header.from=" + safeToken(r.DMARC.FromDomain)
	}
	parts = append(parts, dmarcPart)
	return authservID + "; " + strings.Join(parts, "; ")
}

func safeToken(value string) string {
	value = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || strings.ContainsRune("._+-", r) {
			return r
		}
		return -1
	}, value)
	if value == "" {
		return "unknown"
	}
	return value
}
