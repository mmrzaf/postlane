package emailauth

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"postlane/internal/application/inboundpolicy"
	"postlane/internal/domain/authentication"
	platformdkim "postlane/internal/platform/dkim"
)

type fakeResolver struct {
	txt       map[string][]string
	mx        map[string][]*net.MX
	ips       map[string][]net.IPAddr
	ptr       map[string][]string
	exists    map[string]bool
	txtLookup []string
}

func (r *fakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	name = normalizeDomain(name)
	r.txtLookup = append(r.txtLookup, name)
	if v, ok := r.txt[name]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}
func (r *fakeResolver) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	if v, ok := r.mx[normalizeDomain(name)]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}
func (r *fakeResolver) LookupIPAddr(_ context.Context, name string) ([]net.IPAddr, error) {
	if v, ok := r.ips[normalizeDomain(name)]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}
func (r *fakeResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if v, ok := r.ptr[addr]; ok {
		return v, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: addr, IsNotFound: true}
}
func (r *fakeResolver) DomainExists(_ context.Context, domain string) (bool, error) {
	domain = normalizeDomain(domain)
	if v, ok := r.exists[domain]; ok {
		return v, nil
	}
	return true, nil
}

func newFakeResolver() *fakeResolver {
	return &fakeResolver{
		txt: map[string][]string{}, mx: map[string][]*net.MX{}, ips: map[string][]net.IPAddr{},
		ptr: map[string][]string{}, exists: map[string]bool{},
	}
}

func TestEngineSPFDKIMDMARCPass(t *testing.T) {
	privatePEM, publicKey, err := platformdkim.GenerateRSA(2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "dkim.pem")
	if err := os.WriteFile(keyPath, privatePEM, 0600); err != nil {
		t.Fatal(err)
	}
	signer, err := platformdkim.NewSigner(platformdkim.Config{Domain: "example.net", Selector: "mail", PrivateKeyFile: keyPath})
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("From: Alice <alice@example.net>\r\nTo: support@example.com\r\nSubject: hi\r\nDate: Tue, 14 Aug 2026 12:00:00 +0000\r\nMessage-ID: <x@example.net>\r\n\r\nhello\r\n")
	signed, err := signer.Sign(raw)
	if err != nil {
		t.Fatal(err)
	}

	resolver := newFakeResolver()
	resolver.txt["example.net"] = []string{"v=spf1 ip4:203.0.113.10 -all"}
	resolver.txt["mail._domainkey.example.net"] = []string{platformdkim.PublicRecord(publicKey)}
	resolver.txt["_dmarc.example.net"] = []string{"v=DMARC1; p=reject; adkim=r; aspf=r"}
	engine, err := NewEngine(resolver, "mail.example.com")
	if err != nil {
		t.Fatal(err)
	}
	got, err := engine.Evaluate(context.Background(), inboundpolicy.AuthInput{
		RemoteIP: net.ParseIP("203.0.113.10"), HeloName: "mx.example.net", MailFrom: "bounce@example.net", RawMessage: signed,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.SPF.Result != authentication.ResultPass {
		t.Fatalf("SPF=%s reason=%s", got.SPF.Result, got.SPF.Reason)
	}
	if got.DKIM.Result != authentication.ResultPass {
		t.Fatalf("DKIM=%s %#v", got.DKIM.Result, got.DKIM.Signatures)
	}
	if got.DMARC.Result != authentication.ResultPass || !got.DMARC.AlignedSPF || !got.DMARC.AlignedDKIM {
		t.Fatalf("DMARC=%+v", got.DMARC)
	}
	if got.DMARC.PublishedPolicy != "reject" || got.DMARC.Policy != "reject" {
		t.Fatalf("DMARC policy=%+v", got.DMARC)
	}
	if got.AuthenticationResults == "" {
		t.Fatal("missing Authentication-Results")
	}
}

func TestDMARCRelaxedAlignmentUsesRFC9989TreeWalk(t *testing.T) {
	resolver := newFakeResolver()
	resolver.txt["_dmarc.example.test"] = []string{"v=DMARC1; p=reject; aspf=r"}
	engine, _ := NewEngine(resolver, "mail.local.test")
	raw := []byte("From: Alice <alice@news.example.test>\r\nTo: x@test.invalid\r\n\r\nhello\r\n")
	got := engine.checkDMARC(context.Background(), raw,
		authentication.SPF{Result: authentication.ResultPass, Domain: "bounce.example.test", Identity: "mailfrom"},
		authentication.DKIM{})
	if got.Result != authentication.ResultPass || !got.AlignedSPF {
		t.Fatalf("DMARC=%+v", got)
	}
	if got.PolicyDomain != "example.test" || got.OrganizationalDomain != "example.test" {
		t.Fatalf("domains=%+v", got)
	}
}

func TestDMARCTestModeDowngradesPolicy(t *testing.T) {
	resolver := newFakeResolver()
	resolver.txt["_dmarc.example.test"] = []string{"v=DMARC1; p=reject; sp=reject; t=y"}
	engine, _ := NewEngine(resolver, "mail.local.test")
	raw := []byte("From: Alice <alice@sub.example.test>\r\nTo: x@test.invalid\r\n\r\nhello\r\n")
	got := engine.checkDMARC(context.Background(), raw, authentication.SPF{}, authentication.DKIM{})
	if got.Result != authentication.ResultFail || !got.Testing {
		t.Fatalf("DMARC=%+v", got)
	}
	if got.PublishedPolicy != "reject" || got.Policy != "quarantine" {
		t.Fatalf("policy=%+v", got)
	}
}

func TestDMARCNonexistentSubdomainUsesNP(t *testing.T) {
	resolver := newFakeResolver()
	resolver.txt["_dmarc.example.test"] = []string{"v=DMARC1; p=none; sp=quarantine; np=reject"}
	resolver.exists["missing.example.test"] = false
	engine, _ := NewEngine(resolver, "mail.local.test")
	raw := []byte("From: Alice <alice@missing.example.test>\r\nTo: x@test.invalid\r\n\r\nhello\r\n")
	got := engine.checkDMARC(context.Background(), raw, authentication.SPF{}, authentication.DKIM{})
	if got.PublishedPolicy != "reject" || got.Policy != "reject" {
		t.Fatalf("DMARC=%+v", got)
	}
}

func TestDMARCDirectPolicyDoesNotRequireParentDNS(t *testing.T) {
	resolver := newFakeResolver()
	resolver.txt["_dmarc.example.test"] = []string{"v=DMARC1; p=reject; aspf=s; adkim=s"}
	engine, _ := NewEngine(resolver, "mail.local.test")
	raw := []byte("From: Alice <alice@example.test>\r\nTo: x@test.invalid\r\n\r\nhello\r\n")
	got := engine.checkDMARC(context.Background(), raw, authentication.SPF{}, authentication.DKIM{})
	if got.Result != authentication.ResultFail || got.PolicyDomain != "example.test" {
		t.Fatalf("DMARC=%+v", got)
	}
	if !reflect.DeepEqual(resolver.txtLookup, []string{"_dmarc.example.test"}) {
		t.Fatalf("unexpected DNS walk for direct policy: %v", resolver.txtLookup)
	}
}

func TestDMARCURIListOnlyStripsValidSizeSuffix(t *testing.T) {
	if !validDMARCURIList("mailto:dmarc@example.test!10m") {
		t.Fatal("valid report URI with size suffix rejected")
	}
	if !validDMARCURIList("https://example.test/report!not-a-size") {
		t.Fatal("literal exclamation in URI should remain parseable")
	}
}

func TestDMARCObsoletePctIsIgnored(t *testing.T) {
	record, ok := parseDMARCRecord("v=DMARC1; p=reject; pct=0")
	if !ok || record.p != "reject" || record.testing {
		t.Fatalf("record=%+v ok=%v", record, ok)
	}
}

func TestDMARCInvalidPolicyWithoutReportingDisablesProcessing(t *testing.T) {
	resolver := newFakeResolver()
	resolver.txt["_dmarc.example.test"] = []string{"v=DMARC1; p=banana"}
	engine, _ := NewEngine(resolver, "mail.local.test")
	raw := []byte("From: Alice <alice@example.test>\r\nTo: x@test.invalid\r\n\r\nhello\r\n")
	got := engine.checkDMARC(context.Background(), raw, authentication.SPF{}, authentication.DKIM{})
	if got.Result != authentication.ResultNone {
		t.Fatalf("DMARC=%+v", got)
	}
}

func TestDMARCInvalidPolicyWithValidRUAActsAsNone(t *testing.T) {
	resolver := newFakeResolver()
	resolver.txt["_dmarc.example.test"] = []string{"v=DMARC1; p=banana; rua=mailto:dmarc@example.test"}
	engine, _ := NewEngine(resolver, "mail.local.test")
	raw := []byte("From: Alice <alice@example.test>\r\nTo: x@test.invalid\r\n\r\nhello\r\n")
	got := engine.checkDMARC(context.Background(), raw, authentication.SPF{}, authentication.DKIM{})
	if got.Result != authentication.ResultFail || got.Policy != "none" || got.PublishedPolicy != "none" {
		t.Fatalf("DMARC=%+v", got)
	}
}

func TestDMARCTreeWalkCapsAtEightQueries(t *testing.T) {
	start := "a.b.c.d.e.f.g.h.i.j.mail.example.com"
	got := treeWalkTargets(start)
	want := []string{
		"a.b.c.d.e.f.g.h.i.j.mail.example.com",
		"g.h.i.j.mail.example.com",
		"h.i.j.mail.example.com",
		"i.j.mail.example.com",
		"j.mail.example.com",
		"mail.example.com",
		"example.com",
		"com",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("targets=%v want=%v", got, want)
	}
}

func TestOrganizationalDomainHonorsPSDMarkers(t *testing.T) {
	entries := []dmarcRecordAt{
		{domain: "giant.bank.example", record: &dmarcRecord{}},
		{domain: "bank.example", record: &dmarcRecord{psd: "y"}},
	}
	if got := selectOrganizationalDomain("giant.bank.example", entries); got != "giant.bank.example" {
		t.Fatalf("org=%q", got)
	}
	entries = []dmarcRecordAt{{domain: "dept.example.test", record: &dmarcRecord{psd: "n"}}}
	if got := selectOrganizationalDomain("mail.dept.example.test", entries); got != "dept.example.test" {
		t.Fatalf("org=%q", got)
	}
}

func TestFromDomainRejectsRepeatedFieldAndMultipleDomains(t *testing.T) {
	for name, raw := range map[string]string{
		"repeated":         "From: a@example.test\r\nFrom: b@example.test\r\n\r\nbody\r\n",
		"multiple-domains": "From: a@example.test, b@other.test\r\n\r\nbody\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			if domain, err := fromDomain([]byte(raw)); err == nil {
				t.Fatalf("domain=%q, expected DMARC extraction failure", domain)
			}
		})
	}
}

func TestFromDomainAllowsMultipleAuthorsWithOneDomainAndConvertsIDNA(t *testing.T) {
	domain, err := fromDomain([]byte("From: a@bücher.example, b@bücher.example\r\n\r\nbody\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if domain != "xn--bcher-kva.example" {
		t.Fatalf("domain=%q", domain)
	}
}

func TestNullReversePathUsesMailFromIdentityForDMARC(t *testing.T) {
	resolver := newFakeResolver()
	resolver.txt["mx.example.test"] = []string{"v=spf1 ip4:203.0.113.10 -all"}
	engine, _ := NewEngine(resolver, "mail.local.test")
	got := engine.checkSPF(context.Background(), inboundpolicy.AuthInput{
		RemoteIP: net.ParseIP("203.0.113.10"), HeloName: "mx.example.test", MailFrom: "",
	})
	if got.Result != authentication.ResultPass || got.Identity != "mailfrom" || got.Domain != "mx.example.test" {
		t.Fatalf("SPF=%+v", got)
	}
}

// A From field DMARC cannot read escapes the domain's policy, so everything a
// mail client would show as a sender has to be read.
func TestFromDomainReadsWhatMailClientsShow(t *testing.T) {
	for name, from := range map[string]string{
		"legacy charset name": "=?windows-1256?B?48zj5g==?= <a@example.test>",
		"unknown charset":     "=?x-none?Q?Bank?= <a@example.test>",
		"unquoted comma":      "Bank, Inc. <a@example.test>",
		"address as name":     "a@example.test <a@example.test>",
		"raw 8-bit name":      "Caf\xe9 <a@example.test>",
	} {
		for _, prefix := range []string{"", "not a header line\r\n"} {
			domain, err := fromDomain([]byte(prefix + "From: " + from + "\r\n\r\nbody\r\n"))
			if err != nil || domain != "example.test" {
				t.Errorf("%s (prefix %q): domain=%q err=%v", name, prefix, domain, err)
			}
		}
	}
}

func TestReputationReadsListAnswers(t *testing.T) {
	const reversed = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2."
	resolver := newFakeResolver()
	answer := func(name, ip string) { resolver.ips[name] = []net.IPAddr{{IP: net.ParseIP(ip)}} }
	answer(reversed+"listed.test", "127.0.0.2")
	answer(reversed+"refused.test", "127.255.255.254")
	answer(reversed+"expired.test", "203.0.113.9")
	answer("7.113.0.203.listed.test", "127.0.0.4")
	checker, err := NewReputationChecker(resolver, []string{"clean.test", "listed.test", "refused.test", "expired.test"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := checker.Check(context.Background(), inboundpolicy.ReputationInput{RemoteIP: net.ParseIP("2001:db8::1")})
	if err != nil || !reflect.DeepEqual(got.ListedZones, []string{"listed.test"}) || !reflect.DeepEqual(got.TempErrors, []string{"refused.test", "expired.test"}) {
		t.Fatalf("IPv6 result = %+v, %v", got, err)
	}
	got, err = checker.Check(context.Background(), inboundpolicy.ReputationInput{RemoteIP: net.ParseIP("203.0.113.7")})
	if err != nil || !reflect.DeepEqual(got.ListedZones, []string{"listed.test"}) || got.TempErrors != nil {
		t.Fatalf("IPv4 result = %+v, %v", got, err)
	}
}

func TestReasonsFromHostileSignaturesCanBeStored(t *testing.T) {
	engine, err := NewEngine(newFakeResolver(), "mail.example.com")
	if err != nil {
		t.Fatal(err)
	}
	// The error text quotes the domain and is cut to a fixed length, which must
	// not split a character: PostgreSQL would refuse the whole message.
	for pad := range 4 {
		domain := strings.Repeat("a", pad) + strings.Repeat("\u20ac", 400) + ".example"
		raw := "DKIM-Signature: v=1; a=rsa-sha256; d=" + domain + "; i=\xff@" + domain + "; s=s; h=from; bh=AA==; b=AA==\r\nFrom: a@example.org\r\n\r\nhi\r\n"
		results, err := engine.Evaluate(context.Background(), inboundpolicy.AuthInput{RemoteIP: net.ParseIP("192.0.2.1"), HeloName: "x.example.org", MailFrom: "a@example.org", RawMessage: []byte(raw)})
		if err != nil {
			t.Fatal(err)
		}
		if len(results.DKIM.Signatures) != 1 {
			t.Fatalf("signatures = %#v", results.DKIM.Signatures)
		}
		signature := results.DKIM.Signatures[0]
		for _, value := range []string{signature.Domain, signature.Identifier, signature.Reason} {
			if !utf8.ValidString(value) {
				t.Errorf("pad %d: %q is not valid UTF-8", pad, value)
			}
		}
	}
}
