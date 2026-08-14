package emailauth

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"

	"postlane/internal/domain/authentication"
)

// dmarcRecord is the subset of RFC 9989 policy metadata needed for validation
// and local message handling. Aggregate/reporting transport is intentionally out of scope.
type dmarcRecord struct {
	p, sp, np string
	testing   bool
	psd       string
	adkim     string
	aspf      string
	ruaValid  bool
	policyBad bool
}

type dmarcRecordAt struct {
	domain string
	record *dmarcRecord
}

type dmarcEvaluator struct {
	resolver Resolver
	records  map[string]recordCache
	orgs     map[string]orgCache
	exists   map[string]existCache
}

type recordCache struct {
	record *dmarcRecord
	err    error
}
type orgCache struct {
	domain string
	err    error
}
type existCache struct {
	exists bool
	err    error
}

func (e *Engine) checkDMARC(ctx context.Context, raw []byte, spfResult authentication.SPF, dkimResult authentication.DKIM) authentication.DMARC {
	author, err := fromDomain(raw)
	if err != nil {
		// RFC 9989 predicates DMARC on a valid, singular RFC5322.From field;
		// malformed input is outside DMARC rather than an authentication error.
		return authentication.DMARC{Result: authentication.ResultNone, Reason: safeReason(err)}
	}
	if author == "" {
		return authentication.DMARC{Result: authentication.ResultNone}
	}

	ev := &dmarcEvaluator{
		resolver: e.resolver,
		records:  make(map[string]recordCache),
		orgs:     make(map[string]orgCache),
		exists:   make(map[string]existCache),
	}
	record, policyDomain, orgDomain, err := ev.discoverPolicy(ctx, author)
	if err != nil {
		result := authentication.ResultPermError
		if isTemporaryDNS(err) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			result = authentication.ResultTempError
		}
		return authentication.DMARC{Result: result, FromDomain: author, Reason: safeReason(err)}
	}
	if record == nil {
		return authentication.DMARC{Result: authentication.ResultNone, FromDomain: author}
	}

	published, effective, applied, err := ev.assessmentPolicy(ctx, author, policyDomain, record)
	if err != nil {
		result := authentication.ResultPermError
		if isTemporaryDNS(err) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			result = authentication.ResultTempError
		}
		return authentication.DMARC{Result: result, FromDomain: author, PolicyDomain: policyDomain, OrganizationalDomain: orgDomain, Reason: safeReason(err)}
	}
	if !applied {
		return authentication.DMARC{Result: authentication.ResultNone, FromDomain: author, PolicyDomain: policyDomain, OrganizationalDomain: orgDomain, Reason: "DMARC policy record contains unusable policy syntax"}
	}

	alignedSPF := false
	if spfResult.Result == authentication.ResultPass && spfResult.Identity == "mailfrom" {
		alignedSPF, err = ev.aligned(ctx, author, spfResult.Domain, record.aspf)
		if err != nil {
			return authentication.DMARC{Result: classifyDMARCDNSError(err), FromDomain: author, PolicyDomain: policyDomain, OrganizationalDomain: orgDomain, PublishedPolicy: published, Policy: effective, Testing: record.testing, PSD: record.psd, Reason: safeReason(err)}
		}
	}
	alignedDKIM := false
	for _, sig := range dkimResult.Signatures {
		if sig.Result != authentication.ResultPass {
			continue
		}
		alignedDKIM, err = ev.aligned(ctx, author, sig.Domain, record.adkim)
		if err != nil {
			return authentication.DMARC{Result: classifyDMARCDNSError(err), FromDomain: author, PolicyDomain: policyDomain, OrganizationalDomain: orgDomain, PublishedPolicy: published, Policy: effective, Testing: record.testing, PSD: record.psd, Reason: safeReason(err)}
		}
		if alignedDKIM {
			break
		}
	}

	result := authentication.ResultFail
	if alignedSPF || alignedDKIM {
		result = authentication.ResultPass
	}
	return authentication.DMARC{
		Result: result, FromDomain: author, PolicyDomain: policyDomain,
		OrganizationalDomain: orgDomain, PublishedPolicy: published, Policy: effective,
		Testing: record.testing, PSD: record.psd, AlignedSPF: alignedSPF, AlignedDKIM: alignedDKIM,
	}
}

func classifyDMARCDNSError(err error) authentication.Result {
	if isTemporaryDNS(err) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return authentication.ResultTempError
	}
	return authentication.ResultPermError
}

// discoverPolicy follows RFC 9989 section 4.10.1: exact Author Domain first,
// then a bounded DNS tree walk to the Organizational Domain or PSD.
func (d *dmarcEvaluator) discoverPolicy(ctx context.Context, author string) (*dmarcRecord, string, string, error) {
	author = normalizeDomain(author)
	direct, err := d.lookupRecord(ctx, author)
	if err != nil {
		return nil, "", "", err
	}
	if direct != nil {
		// An exact Author Domain policy is already sufficient for policy
		// discovery. Do not make parent DNS availability a prerequisite for
		// applying that record; relaxed alignment will resolve organizational
		// domains lazily only when the authenticated identifier differs.
		return direct, author, author, nil
	}

	start := policyWalkStart(author)
	if start == "" {
		return nil, "", author, nil
	}
	entries, err := d.walk(ctx, start)
	if err != nil {
		return nil, "", "", err
	}
	if len(entries) == 0 {
		return nil, "", author, nil
	}
	org := selectOrganizationalDomain(author, entries)

	// Prefer a record at the selected Organizational Domain. When the org was
	// inferred from psd=y and has no record of its own, the PSD record applies.
	for _, entry := range entries {
		if entry.domain == org {
			return entry.record, entry.domain, org, nil
		}
	}
	for _, entry := range entries {
		if entry.record.psd == "y" && isImmediateChild(org, entry.domain) {
			return entry.record, entry.domain, org, nil
		}
	}
	// With no PSD marker, rule 3 makes the shortest record the org itself.
	entry := entries[len(entries)-1]
	return entry.record, entry.domain, org, nil
}

func (d *dmarcEvaluator) assessmentPolicy(ctx context.Context, author, policyDomain string, r *dmarcRecord) (published, effective string, applied bool, err error) {
	if r.policyBad {
		if !r.ruaValid {
			return "", "", false, nil
		}
		published = "none"
	} else if author == policyDomain {
		published = r.p
	} else {
		if r.np != "" {
			exists, existsErr := d.domainExists(ctx, author)
			if existsErr != nil {
				return "", "", false, existsErr
			}
			if !exists {
				published = r.np
			}
		}
		if published == "" && r.sp != "" {
			published = r.sp
		}
		if published == "" {
			published = r.p
		}
	}
	if published == "" {
		published = "none"
	}
	effective = published
	if r.testing {
		switch published {
		case "reject":
			effective = "quarantine"
		case "quarantine":
			effective = "none"
		}
	}
	return published, effective, true, nil
}

func (d *dmarcEvaluator) aligned(ctx context.Context, author, identifier, mode string) (bool, error) {
	author, identifier = normalizeDomain(author), normalizeDomain(identifier)
	if author == "" || identifier == "" {
		return false, nil
	}
	if author == identifier {
		return true, nil
	}
	if mode == "s" {
		return false, nil
	}
	authorOrg, err := d.organizationalDomain(ctx, author)
	if err != nil {
		return false, err
	}
	identifierOrg, err := d.organizationalDomain(ctx, identifier)
	if err != nil {
		return false, err
	}
	return authorOrg != "" && authorOrg == identifierOrg, nil
}

func (d *dmarcEvaluator) organizationalDomain(ctx context.Context, domain string) (string, error) {
	domain = normalizeDomain(domain)
	if cached, ok := d.orgs[domain]; ok {
		return cached.domain, cached.err
	}
	entries, err := d.walk(ctx, domain)
	org := domain
	if err == nil && len(entries) > 0 {
		org = selectOrganizationalDomain(domain, entries)
	}
	d.orgs[domain] = orgCache{domain: org, err: err}
	return org, err
}

func (d *dmarcEvaluator) walk(ctx context.Context, start string) ([]dmarcRecordAt, error) {
	targets := treeWalkTargets(start)
	entries := make([]dmarcRecordAt, 0, len(targets))
	for _, target := range targets {
		record, err := d.lookupRecord(ctx, target)
		if err != nil {
			return nil, err
		}
		if record == nil {
			continue
		}
		entries = append(entries, dmarcRecordAt{domain: target, record: record})
		if record.psd == "y" || record.psd == "n" {
			break
		}
	}
	return entries, nil
}

func (d *dmarcEvaluator) lookupRecord(ctx context.Context, domain string) (*dmarcRecord, error) {
	domain = normalizeDomain(domain)
	if cached, ok := d.records[domain]; ok {
		return cached.record, cached.err
	}
	records, err := d.resolver.LookupTXT(ctx, "_dmarc."+domain)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			err = nil
			records = nil
		} else {
			d.records[domain] = recordCache{err: err}
			return nil, err
		}
	}
	var candidates []*dmarcRecord
	for _, txt := range records {
		if record, ok := parseDMARCRecord(txt); ok {
			candidates = append(candidates, record)
		}
	}
	var record *dmarcRecord
	if len(candidates) == 1 {
		record = candidates[0]
	}
	d.records[domain] = recordCache{record: record}
	return record, nil
}

func (d *dmarcEvaluator) domainExists(ctx context.Context, domain string) (bool, error) {
	domain = normalizeDomain(domain)
	if cached, ok := d.exists[domain]; ok {
		return cached.exists, cached.err
	}
	exists, err := d.resolver.DomainExists(ctx, domain)
	d.exists[domain] = existCache{exists: exists, err: err}
	return exists, err
}

func parseDMARCRecord(txt string) (*dmarcRecord, bool) {
	parts := strings.Split(strings.TrimSpace(txt), ";")
	if len(parts) == 0 {
		return nil, false
	}
	key, value, ok := splitDMARCTag(parts[0])
	if !ok || strings.ToLower(key) != "v" || value != "DMARC1" {
		return nil, false
	}
	r := &dmarcRecord{p: "none", psd: "u", adkim: "r", aspf: "r"}
	seen := map[string]bool{"v": true}
	for _, raw := range parts[1:] {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		key, value, ok = splitDMARCTag(raw)
		if !ok {
			continue
		}
		key = strings.ToLower(key)
		if seen[key] {
			if key == "p" || key == "sp" || key == "np" {
				r.policyBad = true
			}
			continue
		}
		seen[key] = true
		switch key {
		case "p":
			if validDMARCPolicy(value) {
				r.p = value
			} else {
				r.policyBad = true
			}
		case "sp":
			if validDMARCPolicy(value) {
				r.sp = value
			} else {
				r.policyBad = true
			}
		case "np":
			if validDMARCPolicy(value) {
				r.np = value
			} else {
				r.policyBad = true
			}
		case "t":
			if value == "y" {
				r.testing = true
			} // invalid syntax falls back to default n
		case "psd":
			if value == "y" || value == "n" || value == "u" {
				r.psd = value
			}
		case "adkim":
			if value == "s" || value == "r" {
				r.adkim = value
			}
		case "aspf":
			if value == "s" || value == "r" {
				r.aspf = value
			}
		case "rua":
			r.ruaValid = validDMARCURIList(value)
			// Unknown tags, including obsolete pct, are intentionally ignored.
		}
	}
	return r, true
}

func splitDMARCTag(s string) (string, string, bool) {
	idx := strings.IndexByte(s, '=')
	if idx <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(s[:idx])
	value := strings.TrimSpace(s[idx+1:])
	if key == "" || value == "" {
		return "", "", false
	}
	return key, value, true
}

func validDMARCPolicy(v string) bool {
	return v == "none" || v == "quarantine" || v == "reject"
}

func validDMARCURIList(v string) bool {
	for _, candidate := range strings.Split(v, ",") {
		candidate = strings.TrimSpace(candidate)
		if idx := strings.LastIndexByte(candidate, '!'); idx > 0 && validDMARCSizeSuffix(candidate[idx+1:]) {
			candidate = candidate[:idx]
		}
		u, err := url.Parse(candidate)
		if err == nil && u.Scheme != "" {
			return true
		}
	}
	return false
}

func validDMARCSizeSuffix(value string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return false
	}
	if last := value[len(value)-1]; last == 'k' || last == 'm' || last == 'g' || last == 't' {
		value = value[:len(value)-1]
	}
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// treeWalkTargets implements RFC 9989 section 4.10's anti-abuse shortcut.
func treeWalkTargets(start string) []string {
	start = normalizeDomain(start)
	labels := splitLabels(start)
	if len(labels) == 0 {
		return nil
	}
	targets := []string{start}
	if len(labels) >= 8 {
		labels = labels[len(labels)-7:]
	} else {
		labels = labels[1:]
	}
	for len(labels) > 0 && len(targets) < 8 {
		targets = append(targets, strings.Join(labels, "."))
		labels = labels[1:]
	}
	return targets
}

func policyWalkStart(author string) string {
	labels := splitLabels(author)
	if len(labels) <= 1 {
		return ""
	}
	if len(labels) > 8 {
		return strings.Join(labels[len(labels)-7:], ".")
	}
	return strings.Join(labels[1:], ".")
}

func selectOrganizationalDomain(subject string, entries []dmarcRecordAt) string {
	subject = normalizeDomain(subject)
	for _, entry := range entries {
		if entry.record.psd == "n" {
			return entry.domain
		}
	}
	for _, entry := range entries {
		if entry.domain == subject || entry.record.psd != "y" {
			continue
		}
		if child := oneLabelBelow(subject, entry.domain); child != "" {
			return child
		}
	}
	if len(entries) > 0 {
		return entries[len(entries)-1].domain
	}
	return subject
}

func oneLabelBelow(subject, ancestor string) string {
	subjectLabels, ancestorLabels := splitLabels(subject), splitLabels(ancestor)
	if len(subjectLabels) <= len(ancestorLabels) || !domainWithin(subject, ancestor) {
		return ""
	}
	return strings.Join(subjectLabels[len(subjectLabels)-len(ancestorLabels)-1:], ".")
}

func isImmediateChild(child, parent string) bool {
	return oneLabelBelow(child, parent) == normalizeDomain(child)
}

func domainWithin(domain, ancestor string) bool {
	domain, ancestor = normalizeDomain(domain), normalizeDomain(ancestor)
	return domain == ancestor || strings.HasSuffix(domain, "."+ancestor)
}

func splitLabels(domain string) []string {
	domain = normalizeDomain(domain)
	if domain == "" {
		return nil
	}
	parts := strings.Split(domain, ".")
	out := parts[:0]
	for _, part := range parts {
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}
