package smtpclient

import (
	"bufio"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"

	domaindelivery "postlane/internal/domain/delivery"
)

func TestHELOFallbackDoesNotSendESMTPSIZEAndDataIsDotStuffed(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	client := &smtpClient{
		cfg:  clientConfig{heloName: "mail.example.com", commandTimeout: time.Second, dataTimeout: time.Second},
		conn: clientConn, reader: bufio.NewReader(clientConn), writer: bufio.NewWriter(clientConn), host: "mx.example.net",
		// Simulate a second hello after a prior successful EHLO (for example
		// after STARTTLS). The HELO fallback must clear ESMTP state.
		esmtp: true,
	}

	errCh := make(chan error, 1)
	dataCh := make(chan string, 1)
	go func() {
		r := bufio.NewReader(serverConn)
		w := bufio.NewWriter(serverConn)
		read := func() (string, error) { line, err := r.ReadString('\n'); return strings.TrimRight(line, "\r\n"), err }
		write := func(v string) error {
			if _, err := w.WriteString(v + "\r\n"); err != nil {
				return err
			}
			return w.Flush()
		}
		line, err := read()
		if err != nil {
			errCh <- err
			return
		}
		if line != "EHLO mail.example.com" {
			errCh <- &testSMTPError{"unexpected: " + line}
			return
		}
		if err = write("500 EHLO not supported"); err != nil {
			errCh <- err
			return
		}
		line, err = read()
		if err != nil {
			errCh <- err
			return
		}
		if line != "HELO mail.example.com" {
			errCh <- &testSMTPError{"unexpected: " + line}
			return
		}
		if err = write("250 hello"); err != nil {
			errCh <- err
			return
		}
		line, err = read()
		if err != nil {
			errCh <- err
			return
		}
		if line != "MAIL FROM:<me@example.com>" {
			errCh <- &testSMTPError{"MAIL command: " + line}
			return
		}
		if err = write("250 ok"); err != nil {
			errCh <- err
			return
		}
		line, err = read()
		if err != nil {
			errCh <- err
			return
		}
		if line != "RCPT TO:<bob@example.net>" {
			errCh <- &testSMTPError{"RCPT command: " + line}
			return
		}
		if err = write("250 ok"); err != nil {
			errCh <- err
			return
		}
		line, err = read()
		if err != nil {
			errCh <- err
			return
		}
		if line != "DATA" {
			errCh <- &testSMTPError{"DATA command: " + line}
			return
		}
		if err = write("354 continue"); err != nil {
			errCh <- err
			return
		}
		var data strings.Builder
		for {
			line, err = read()
			if err != nil {
				errCh <- err
				return
			}
			if line == "." {
				break
			}
			data.WriteString(line)
			data.WriteString("\r\n")
		}
		dataCh <- data.String()
		if err = write("250 queued"); err != nil {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	ext, _, err := client.hello()
	if err != nil {
		t.Fatal(err)
	}
	if len(ext) != 0 || client.esmtp {
		t.Fatalf("fallback should not be ESMTP: ext=%v esmtp=%v", ext, client.esmtp)
	}
	resp, err := client.send("me@example.com", "bob@example.net", []byte("Subject: hi\n\n.line\nend"))
	if err != nil {
		t.Fatal(err)
	}
	if resp.code != 250 {
		t.Fatalf("code=%d", resp.code)
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	data := <-dataCh
	if !strings.Contains(data, "\r\n..line\r\n") {
		t.Fatalf("DATA was not dot-stuffed: %q", data)
	}
}

type testSMTPError struct{ value string }

func (e *testSMTPError) Error() string { return e.value }

func TestParseExtensions(t *testing.T) {
	ext := parseExtensions([]string{"mx.example.net hello", "SIZE 25000000", "STARTTLS", "AUTH PLAIN LOGIN"})
	if ext["SIZE"] != "25000000" || ext["STARTTLS"] != "" || ext["AUTH"] != "PLAIN LOGIN" {
		t.Fatalf("extensions=%v", ext)
	}
}

func TestTLSConfigPolicy(t *testing.T) {
	direct := tlsConfigForHost("mx.example.net", tlsOpportunistic)
	if !direct.InsecureSkipVerify || direct.MinVersion != tls.VersionTLS12 {
		t.Fatalf("opportunistic TLS config = %#v", direct)
	}
	verified := tlsConfigForHost("mx.example.net", tlsVerifyPKIX)
	if verified.InsecureSkipVerify || verified.ServerName != "mx.example.net" || verified.MinVersion != tls.VersionTLS12 {
		t.Fatalf("verified TLS config = %#v", verified)
	}
}

func TestDNSFailureClassification(t *testing.T) {
	t.Parallel()
	temporaryErr := &net.DNSError{Err: "timeout", Name: "example.net", IsTimeout: true, IsTemporary: true}
	if !isTemporaryDNSError(temporaryErr) || isNotFoundDNSError(temporaryErr) {
		t.Fatalf("temporary DNS error classified incorrectly: %#v", temporaryErr)
	}
	notFound := &net.DNSError{Err: "no such host", Name: "example.net", IsNotFound: true}
	if isTemporaryDNSError(notFound) || !isNotFoundDNSError(notFound) {
		t.Fatalf("not-found DNS error classified incorrectly: %#v", notFound)
	}
}

func TestReadResponseRejectsOverlongLineWithoutUnboundedRead(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	client := &smtpClient{
		cfg:  clientConfig{commandTimeout: time.Second},
		conn: clientConn, reader: bufio.NewReaderSize(clientConn, 128), writer: bufio.NewWriter(clientConn),
	}
	go func() {
		_, _ = serverConn.Write([]byte("250-" + strings.Repeat("x", maxResponseLineBytes+32) + "\r\n250 done\r\n"))
	}()
	if _, err := client.readResponse(time.Second); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("error=%v", err)
	}
}

func TestMTASTSPolicyParsingAndMatching(t *testing.T) {
	policy, err := parseMTASTSPolicy([]byte("version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.mx.example.net\r\nmax_age: 604800\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if policy.Mode != mtaSTSModeEnforce || policy.MaxAge != 7*24*time.Hour {
		t.Fatalf("policy=%+v", policy)
	}
	for _, host := range []string{"mail.example.com", "a.mx.example.net"} {
		if !policy.MatchesMX(host) {
			t.Fatalf("expected %s to match", host)
		}
	}
	for _, host := range []string{"example.com", "mx.example.net", "a.b.mx.example.net"} {
		if policy.MatchesMX(host) {
			t.Fatalf("expected %s not to match", host)
		}
	}
}

func TestMTASTSTXTParsing(t *testing.T) {
	id, err := parseMTASTSTXT("v=STSv1; id=20260816A; extension=value;")
	if err != nil || id != "20260816A" {
		t.Fatalf("id=%q err=%v", id, err)
	}
	for _, record := range []string{"v=STSv1;", "v=STSv1; id=bad-id;", "v=STSv2; id=abc;"} {
		if _, err := parseMTASTSTXT(record); err == nil {
			t.Fatalf("expected %q to be rejected", record)
		}
	}
}

func TestPublicDeliveryIPRejectsInternalAndReservedRanges(t *testing.T) {
	for _, value := range []string{"127.0.0.1", "10.2.3.4", "100.64.1.2", "169.254.1.1", "192.168.1.20", "198.18.0.1", "203.0.113.20", "::1", "fc00::1", "fe80::1", "2001:db8::1"} {
		if isPublicDeliveryIP(net.ParseIP(value)) {
			t.Fatalf("expected %s to be blocked", value)
		}
	}
	for _, value := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		if !isPublicDeliveryIP(net.ParseIP(value)) {
			t.Fatalf("expected %s to be public", value)
		}
	}
}

func TestMTAStsPreTLSPermanentGreetingIsDeferred(t *testing.T) {
	err := &testSMTPError{value: "peer rejected greeting"}
	resp := response{code: 550, lines: []string{"5.7.1 rejected"}}
	enforced := classifyPreTLSHelloError("mx.example.net", resp, err, true)
	if enforced.Outcome != domaindelivery.OutcomeTemporary {
		t.Fatalf("enforcing MTA-STS pre-TLS outcome = %q, want temporary", enforced.Outcome)
	}
	plain := classifyPreTLSHelloError("mx.example.net", resp, err, false)
	if plain.Outcome != domaindelivery.OutcomePermanent {
		t.Fatalf("ordinary SMTP pre-TLS outcome = %q, want permanent", plain.Outcome)
	}
}
