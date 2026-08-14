package diagnostics

import (
	"context"
	"net"
	"testing"
	"time"
)

type diagResolverFake struct{ mismatchDKIM bool }

func (f diagResolverFake) LookupTXT(_ context.Context, name string) ([]string, error) {
	switch name {
	case "example.com":
		return []string{"v=spf1 mx -all"}, nil
	case "mail._domainkey.example.com":
		if f.mismatchDKIM {
			return []string{"v=DKIM1; k=rsa; p=wrong"}, nil
		}
		return []string{"v=DKIM1; k=rsa; p=expected"}, nil
	case "_dmarc.example.com":
		return []string{"v=DMARC1; p=reject"}, nil
	default:
		return nil, nil
	}
}
func (diagResolverFake) LookupMX(context.Context, string) ([]*net.MX, error) {
	return []*net.MX{{Host: "mail.example.com.", Pref: 10}}, nil
}
func (diagResolverFake) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("203.0.113.10")}}, nil
}
func (diagResolverFake) LookupAddr(context.Context, string) ([]string, error) {
	return []string{"mail.example.com."}, nil
}

type diagTLSFake struct{}

func (diagTLSFake) ProbeSMTP(context.Context, string, int) (TLSInfo, error) {
	return TLSInfo{Version: "TLS 1.3", NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}, nil
}
func (diagTLSFake) ProbeHTTPS(context.Context, string, int) (TLSInfo, error) {
	return TLSInfo{Version: "TLS 1.3"}, nil
}

type diagDKIMFake struct{}

func (diagDKIMFake) Inspect(string) (DKIMKeyInfo, error) {
	return DKIMKeyInfo{Bits: 2048, PublicRecord: "v=DKIM1; k=rsa; p=expected"}, nil
}

func TestDiagnosticsAllConfiguredChecksPass(t *testing.T) {
	t.Parallel()
	service, err := NewService(diagResolverFake{}, diagTLSFake{}, diagDKIMFake{}, Options{Domain: "example.com", Hostname: "mail.example.com", DKIMEnabled: true, DKIMSelector: "mail", DKIMPrivateKeyFile: "/key", SMTPPort: 25, SubmissionEnabled: true, SubmissionPort: 587, HTTPSHost: "mail.example.com", HTTPSPort: 443, HTTPSIsTLS: true, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	report := service.Run(context.Background())
	if len(report.Checks) != 9 {
		t.Fatalf("checks=%d %#v", len(report.Checks), report.Checks)
	}
	pass, warn, fail := report.Counts()
	if pass != 9 || warn != 0 || fail != 0 {
		t.Fatalf("counts pass=%d warn=%d fail=%d checks=%#v", pass, warn, fail, report.Checks)
	}
	for i, key := range []string{"dns-address", "dns-mx", "dns-ptr", "dns-spf", "dns-dkim", "dns-dmarc", "smtp-tls", "submission-tls", "https-tls"} {
		if report.Checks[i].Key != key {
			t.Fatalf("check[%d]=%q want %q", i, report.Checks[i].Key, key)
		}
	}
}

func TestDiagnosticsDetectsDKIMMismatch(t *testing.T) {
	t.Parallel()
	service, err := NewService(diagResolverFake{mismatchDKIM: true}, diagTLSFake{}, diagDKIMFake{}, Options{Domain: "example.com", Hostname: "mail.example.com", DKIMEnabled: true, DKIMSelector: "mail", DKIMPrivateKeyFile: "/key", SMTPPort: 25, HTTPSHost: "mail.example.com", HTTPSPort: 443, HTTPSIsTLS: true})
	if err != nil {
		t.Fatal(err)
	}
	report := service.Run(context.Background())
	for _, check := range report.Checks {
		if check.Key == "dns-dkim" {
			if check.Status != StatusFail {
				t.Fatalf("dkim=%#v", check)
			}
			return
		}
	}
	t.Fatal("dkim check missing")
}
