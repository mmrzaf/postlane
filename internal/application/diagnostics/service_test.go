package diagnostics

import (
	"context"
	"net"
	"testing"
	"time"

	"postlane/internal/application/routing"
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

type diagRecipientsFake struct{ err error }

func (f diagRecipientsFake) CheckRecipient(_ context.Context, address string) (string, error) {
	return address, f.err
}

func TestDiagnosticsWarnsBeforeThingsBreak(t *testing.T) {
	service, err := NewService(diagResolverFake{}, diagTLSFake{}, diagDKIMFake{}, diagRecipientsFake{err: routing.ErrRecipientNotFound}, Options{Domain: "example.com", Hostname: "mail.example.com", DKIMSelector: "mail", DKIMPrivateKeyFile: "/key", HTTPSIsTLS: true})
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC) }
	statuses := map[string]Status{}
	for _, check := range service.Run(context.Background()).Checks {
		statuses[check.Key] = check.Status
	}
	if statuses["postmaster"] != StatusWarn {
		t.Errorf("missing postmaster address = %q", statuses["postmaster"])
	}
	if statuses["smtp-tls"] != StatusWarn {
		t.Errorf("certificate ending in a week = %q", statuses["smtp-tls"])
	}
}

func TestDiagnosticsAllConfiguredChecksPass(t *testing.T) {
	t.Parallel()
	service, err := NewService(diagResolverFake{}, diagTLSFake{}, diagDKIMFake{}, diagRecipientsFake{}, Options{Domain: "example.com", Hostname: "mail.example.com", DKIMSelector: "mail", DKIMPrivateKeyFile: "/key", SMTPPort: 25, SubmissionEnabled: true, SubmissionPort: 587, HTTPSHost: "mail.example.com", HTTPSPort: 443, HTTPSIsTLS: true, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) }
	report := service.Run(context.Background())
	if len(report.Checks) != 10 {
		t.Fatalf("checks=%d %#v", len(report.Checks), report.Checks)
	}
	pass, warn, fail := report.Counts()
	if pass != 10 || warn != 0 || fail != 0 {
		t.Fatalf("counts pass=%d warn=%d fail=%d checks=%#v", pass, warn, fail, report.Checks)
	}
	for i, key := range []string{"dns-address", "dns-mx", "dns-ptr", "dns-spf", "dns-dkim", "dns-dmarc", "postmaster", "smtp-tls", "submission-tls", "https-tls"} {
		if report.Checks[i].Key != key {
			t.Fatalf("check[%d]=%q want %q", i, report.Checks[i].Key, key)
		}
	}
}

func TestDiagnosticsDetectsDKIMMismatch(t *testing.T) {
	t.Parallel()
	service, err := NewService(diagResolverFake{mismatchDKIM: true}, diagTLSFake{}, diagDKIMFake{}, diagRecipientsFake{}, Options{Domain: "example.com", Hostname: "mail.example.com", DKIMSelector: "mail", DKIMPrivateKeyFile: "/key", SMTPPort: 25, HTTPSHost: "mail.example.com", HTTPSPort: 443, HTTPSIsTLS: true})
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
