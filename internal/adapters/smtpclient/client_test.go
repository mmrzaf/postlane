package smtpclient

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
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
	// The greeting line is never a keyword, even when it looks like one.
	if ext := parseExtensions([]string{"STARTTLS", "SIZE 10"}); len(ext) != 1 || ext["SIZE"] != "10" {
		t.Fatalf("greeting parsed as keyword: %v", ext)
	}
}

func TestTLSConfigPolicy(t *testing.T) {
	direct := tlsConfigForHost("mx.example.net", tlsOpportunistic)
	if !direct.InsecureSkipVerify || direct.MinVersion != tls.VersionTLS10 {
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
	for _, value := range []string{"127.0.0.1", "10.2.3.4", "100.64.1.2", "169.254.1.1", "192.168.1.20", "198.18.0.1", "203.0.113.20", "::1", "fc00::1", "fe80::1", "2001:db8::1", "fec0::1", "192.88.99.1", "64:ff9b::10.2.3.4", "64:ff9b::7f00:1", "64:ff9b:1::1", "2002:7f00:1::1", "2002:a00:1::1", "2001::1"} {
		if isPublicDeliveryIP(net.ParseIP(value)) {
			t.Fatalf("expected %s to be blocked", value)
		}
	}
	for _, value := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "64:ff9b::8.8.8.8"} {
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

func TestSendRefusesLocallyWhenRemoteCannotAcceptMessage(t *testing.T) {
	cases := []struct {
		name string
		ext  map[string]string
		raw  string
		code int
	}{
		{"over advertised SIZE", map[string]string{"SIZE": "10"}, "Subject: this is longer than ten bytes\r\n\r\nbody", 552},
		{"8-bit body without 8BITMIME", map[string]string{"SIZE": "0"}, "Subject: caf\xc3\xa9\r\n\r\nbody", 554},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := &smtpClient{esmtp: true, ext: tc.ext}
			resp, err := client.send("a@example.com", "b@example.net", []byte(tc.raw))
			if err == nil || resp.code != tc.code {
				t.Fatalf("code=%d err=%v, want local %d rejection", resp.code, err, tc.code)
			}
			if got := classifySMTPError("mx", resp, err).Outcome; got != domaindelivery.OutcomePermanent {
				t.Fatalf("outcome = %v, want permanent", got)
			}
		})
	}
}

func TestMailFromParametersFollowAdvertisedCapabilities(t *testing.T) {
	run := func(ext map[string]string, raw string) string {
		clientConn, serverConn := net.Pipe()
		defer clientConn.Close()
		defer serverConn.Close()
		client := &smtpClient{
			cfg:  clientConfig{commandTimeout: time.Second, dataTimeout: time.Second},
			conn: clientConn, reader: bufio.NewReader(clientConn), writer: bufio.NewWriter(clientConn),
			esmtp: ext != nil, ext: ext,
		}
		line := make(chan string, 1)
		go func() {
			l, _ := bufio.NewReader(serverConn).ReadString('\n')
			line <- strings.TrimSpace(l)
			_, _ = serverConn.Write([]byte("550 stop\r\n"))
		}()
		_, _ = client.send("a@example.com", "b@example.net", []byte(raw))
		return <-line
	}
	if got := run(map[string]string{"SIZE": "1000", "8BITMIME": ""}, "x: caf\xc3\xa9\r\n\r\n"); got != "MAIL FROM:<a@example.com> SIZE=12 BODY=8BITMIME" {
		t.Fatalf("advertised: %q", got)
	}
	if got := run(map[string]string{"STARTTLS": ""}, "x: y\r\n\r\n"); got != "MAIL FROM:<a@example.com>" {
		t.Fatalf("ESMTP without SIZE must not send SIZE: %q", got)
	}
}

func newPipeClient(ctx context.Context) (*smtpClient, net.Conn) {
	clientConn, serverConn := net.Pipe()
	client := &smtpClient{
		cfg:  clientConfig{heloName: "mail.example.com", commandTimeout: time.Minute, dataTimeout: time.Minute},
		conn: clientConn, reader: bufio.NewReader(clientConn), writer: bufio.NewWriter(clientConn), host: "mx.example.net",
	}
	client.watch(ctx, clientConn)
	return client, serverConn
}

func TestCancellationInterruptsBlockedRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	client, server := newPipeClient(ctx)
	defer client.close()
	defer server.Close()
	go func() { _, _ = bufio.NewReader(server).ReadString('\n') }() // never replies

	done := make(chan error, 1)
	go func() { _, err := client.command(time.Minute, "NOOP"); done <- err }()
	// The server has consumed the command, so the client is now blocked reading.
	time.AfterFunc(50*time.Millisecond, cancel)
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("command succeeded despite cancellation")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked read was not interrupted by cancellation")
	}
}

func TestCancellationBetweenCommandsIsNotLost(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	client, server := newPipeClient(ctx)
	defer client.close()
	defer server.Close()
	cancel()
	time.Sleep(20 * time.Millisecond) // let the watcher fire before the next command arms its deadline
	if _, err := client.command(time.Minute, "NOOP"); !errors.Is(err, context.Canceled) {
		t.Fatalf("command after cancellation: err = %v, want context.Canceled", err)
	}
}

func TestCancellationAfterDataTerminatorDoesNotAbandonFinalReply(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	client, server := newPipeClient(ctx)
	defer client.close()
	defer server.Close()
	client.ext = map[string]string{}
	go func() {
		r := bufio.NewReader(server)
		for _, reply := range []string{"250 ok", "250 ok", "354 go"} {
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			_, _ = server.Write([]byte(reply + "\r\n"))
		}
		for { // consume the body through the terminator
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if line == ".\r\n" {
				break
			}
		}
		cancel() // shutdown begins while the server is deciding
		time.Sleep(100 * time.Millisecond)
		_, _ = server.Write([]byte("250 2.0.0 queued\r\n"))
	}()
	resp, err := client.send("a@example.com", "b@example.net", []byte("Subject: x\r\n\r\nbody\r\n"))
	if err != nil || resp.code != 250 {
		t.Fatalf("final reply lost after DATA: code=%d err=%v", resp.code, err)
	}
}

// fakeMX accepts sessions on loopback. It offers STARTTLS but answers the TLS
// ClientHello with garbage, as a misconfigured MTA does, and records whether a
// plaintext session then delivered the message.
func fakeMX(t *testing.T) (port string, delivered <-chan string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	got := make(chan string, 1)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				r := bufio.NewReader(conn)
				reply := func(v string) { _, _ = conn.Write([]byte(v + "\r\n")) }
				reply("220 mx.example.net ESMTP")
				var data strings.Builder
				inData := false
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					line = strings.TrimRight(line, "\r\n")
					if inData {
						if line == "." {
							inData = false
							reply("250 2.0.0 queued")
							got <- data.String()
							continue
						}
						data.WriteString(line + "\n")
						continue
					}
					switch {
					case strings.HasPrefix(line, "EHLO"):
						reply("250-mx.example.net")
						reply("250 STARTTLS")
					case line == "STARTTLS":
						reply("220 go ahead")
						_, _ = conn.Write([]byte("this is not TLS\r\n"))
						return
					case line == "DATA":
						inData = true
						reply("354 go")
					case line == "QUIT":
						reply("221 bye")
						return
					default:
						reply("250 ok")
					}
				}
			}(conn)
		}
	}()
	_, port, _ = net.SplitHostPort(listener.Addr().String())
	return port, got
}

func TestOpportunisticTLSFailureFallsBackToPlaintext(t *testing.T) {
	t.Parallel()
	port, delivered := fakeMX(t)
	transport := &DirectTransport{cfg: DirectConfig{Config: Config{HeloName: "mail.example.com", ConnectTimeout: time.Second, CommandTimeout: 2 * time.Second, DataTimeout: 2 * time.Second}}, port: port}
	result := transport.deliverAddress(context.Background(), "mx.example.net", net.ParseIP("127.0.0.1"), "a@example.com", "b@example.net", []byte("Subject: x\r\n\r\nhello\r\n"), false)
	if result.Outcome != domaindelivery.OutcomeDelivered {
		t.Fatalf("result = %#v", result)
	}
	select {
	case body := <-delivered:
		if !strings.Contains(body, "hello") {
			t.Fatalf("body = %q", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("message not delivered in plaintext")
	}
}

func TestEnforcedMTASTSNeverFallsBackToPlaintext(t *testing.T) {
	t.Parallel()
	port, delivered := fakeMX(t)
	transport := &DirectTransport{cfg: DirectConfig{Config: Config{HeloName: "mail.example.com", ConnectTimeout: time.Second, CommandTimeout: 2 * time.Second, DataTimeout: 2 * time.Second}}, port: port}
	result := transport.deliverAddress(context.Background(), "mx.example.net", net.ParseIP("127.0.0.1"), "a@example.com", "b@example.net", []byte("Subject: x\r\n\r\nhello\r\n"), true)
	if result.Outcome != domaindelivery.OutcomeTemporary {
		t.Fatalf("result = %#v", result)
	}
	select {
	case <-delivered:
		t.Fatal("message was sent without the TLS MTA-STS requires")
	default:
	}
}

// refusingMX answers every connection with a 5xx greeting.
func refusingMX(t *testing.T) (port string) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("554 no service here\r\n"))
			_ = conn.Close()
		}
	}()
	_, port, _ = net.SplitHostPort(listener.Addr().String())
	return port
}

func TestRefusedGreetingLetsOtherHostsAnswer(t *testing.T) {
	t.Parallel()
	transport := &DirectTransport{cfg: DirectConfig{Config: Config{HeloName: "mail.example.com", ConnectTimeout: time.Second, CommandTimeout: 2 * time.Second, DataTimeout: 2 * time.Second}}, port: refusingMX(t)}
	refused := transport.deliverAddress(context.Background(), "mx1.example.net", net.ParseIP("127.0.0.1"), "a@example.com", "b@example.net", []byte("x"), false)
	if refused.Outcome != domaindelivery.OutcomePermanent || conclusive(refused) {
		t.Fatalf("result = %#v; want a refusal by this host only", refused)
	}
	if !conclusive(permanent("mx", 550, "no such user", errors.New("550"))) {
		t.Fatal("a refused recipient must settle the delivery")
	}
	busy := temporary("mx2.example.net", 451, "later", errors.New("451"))
	if got := preferTemporary(busy, refused); got.Outcome != domaindelivery.OutcomeTemporary {
		t.Fatalf("a busy host was forgotten: %#v", got)
	}
	if got := preferTemporary(domaindelivery.Result{}, refused); got.Outcome != domaindelivery.OutcomePermanent {
		t.Fatalf("every host refused, but result = %#v", got)
	}
}

// deadHosts is a domain with many mail servers, each at several addresses.
type deadHosts struct{ asked int }

func (*deadHosts) LookupMX(context.Context, string) ([]*net.MX, error) {
	var records []*net.MX
	for i := range 20 {
		records = append(records, &net.MX{Host: fmt.Sprintf("mx%d.example.net.", i), Pref: uint16(i)})
	}
	return records, nil
}
func (d *deadHosts) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	d.asked++
	return []net.IPAddr{{IP: net.ParseIP("8.8.8.8")}, {IP: net.ParseIP("8.8.4.4")}, {IP: net.ParseIP("1.1.1.1")}}, nil
}
func (*deadHosts) LookupTXT(_ context.Context, name string) ([]string, error) {
	return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func TestOneAttemptTriesABoundedNumberOfServers(t *testing.T) {
	resolver := &deadHosts{}
	transport, err := NewDirectTransport(DirectConfig{
		Config:        Config{HeloName: "mail.example.com", ConnectTimeout: time.Second, CommandTimeout: time.Second, DataTimeout: time.Second},
		MTASTSTimeout: time.Second, MTASTSCacheEntries: 1,
	}, resolver, nil)
	if err != nil {
		t.Fatal(err)
	}
	transport.port = "invalid" // no connection leaves this machine
	result := transport.Deliver(context.Background(), domaindelivery.Job{Recipient: "b@example.net"}, domaindelivery.Message{Raw: []byte("x")})
	if result.Outcome != domaindelivery.OutcomeTemporary {
		t.Fatalf("result = %#v", result)
	}
	// Three addresses a host: the tenth address belongs to the fourth host.
	if resolver.asked != 4 {
		t.Fatalf("looked up %d hosts, want 4", resolver.asked)
	}
}
