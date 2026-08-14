package smtpclient

import (
	"bufio"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"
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
	relay := tlsConfigForHost("relay.example.net", tlsVerifyPKIX)
	if relay.InsecureSkipVerify || relay.ServerName != "relay.example.net" || relay.MinVersion != tls.VersionTLS12 {
		t.Fatalf("relay TLS config = %#v", relay)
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

func TestRelayRejectsPlaintextAuthenticationConfiguration(t *testing.T) {
	_, err := NewRelayTransport(RelayConfig{
		Config: Config{HeloName: "mail.example.com", ConnectTimeout: time.Second, CommandTimeout: time.Second, DataTimeout: time.Second},
		Host:   "relay.example.net", Port: 587, Username: "user", Password: "secret", RequireTLS: false,
	})
	if err == nil || !strings.Contains(err.Error(), "requires TLS") {
		t.Fatalf("error=%v", err)
	}
}
