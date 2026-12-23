package smtp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"postlane/internal/application/inbound"
)

// startSession runs one server-side session on a pipe and returns the client
// end. The session ends when the test does.
func startSession(t *testing.T, handle func(context.Context, net.Conn)) (net.Conn, *bufio.Reader) {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); handle(ctx, serverConn); _ = serverConn.Close() }()
	t.Cleanup(func() { cancel(); _ = clientConn.Close(); <-done })
	return clientConn, bufio.NewReader(clientConn)
}

func writeAsync(t *testing.T, conn net.Conn, data string) {
	t.Helper()
	go func() { _, _ = io.WriteString(conn, data) }()
}

func TestInboundAcceptsPipelinedTransaction(t *testing.T) {
	t.Parallel()
	handler := &fakeHandler{}
	server := newTestServer(t, handler)
	conn, reader := startSession(t, server.handleConnection)
	wantCode(t, reader, 220)

	writeLine(t, conn, "EHLO sender.example")
	if lines := wantMultilineCode(t, reader, 250); !containsSMTPLine(lines, "PIPELINING") {
		t.Fatalf("PIPELINING not advertised: %v", lines)
	}
	// RFC 2920: the whole envelope arrives in one segment; every reply must
	// still come back, in order, without the client waiting in between.
	writeAsync(t, conn, "MAIL FROM:<alice@example.net>\r\nRCPT TO:<nobody@example.com>\r\nRCPT TO:<support@example.com>\r\nDATA\r\n")
	wantCode(t, reader, 250)
	wantCode(t, reader, 550)
	wantCode(t, reader, 250)
	wantCode(t, reader, 354)
	writeAsync(t, conn, "Subject: pipelined\r\n\r\nhello\r\n.\r\nQUIT\r\n")
	wantCode(t, reader, 250)
	wantCode(t, reader, 221)
	accepted, ok := handler.firstAccepted()
	if !ok || len(accepted.Envelope.Recipients) != 1 || accepted.Envelope.Recipients[0] != "support@example.com" {
		t.Fatalf("accepted = %#v", accepted)
	}
}

func TestStartTLSRefusesPipelinedPlaintextCommands(t *testing.T) {
	t.Parallel()
	certFile, keyFile := writeTestCertificate(t)
	server, err := NewServer(Config{
		Memory: NewMemoryBudget(64 << 20), Hostname: "mail.example.com", ListenAddress: "127.0.0.1:0",
		MaxConnections: 10, MaxRecipients: 10, MaxMessageBytes: 1024, MaxCommandBytes: 512, MaxDataLineBytes: 1000,
		IdleTimeout: 5 * time.Second, CommandTimeout: 5 * time.Second, DataTimeout: 5 * time.Second,
		TLSCertFile: certFile, TLSKeyFile: keyFile,
	}, &fakeHandler{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	conn, reader := startSession(t, server.handleConnection)
	wantCode(t, reader, 220)
	writeLine(t, conn, "EHLO sender.example")
	wantMultilineCode(t, reader, 250)
	// A man in the middle appends a command to STARTTLS; if it were kept it
	// would run inside the TLS session (CVE-2011-0411).
	writeAsync(t, conn, "STARTTLS\r\nRCPT TO:<support@example.com>\r\n")
	wantCode(t, reader, 554)
	if _, err := reader.ReadString('\n'); err == nil {
		t.Fatal("session continued after a pipelined STARTTLS")
	}
}

// submissionAfterTLS returns a TLS session that has sent EHLO.
func submissionAfterTLS(t *testing.T) (*bufio.Reader, *bufio.Writer) {
	t.Helper()
	server, _ := newTestSubmissionServer(t)
	conn, reader := startSession(t, server.handleConnection)
	w := bufio.NewWriter(conn)
	readSMTPTestResponse(t, reader)
	writeSMTPTestLine(t, w, "EHLO client.example")
	readSMTPTestResponse(t, reader)
	writeSMTPTestLine(t, w, "STARTTLS")
	if code, _ := readSMTPTestResponse(t, reader); code != 220 {
		t.Fatalf("STARTTLS code=%d", code)
	}
	tlsConn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) // test-only self-signed certificate
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	r, tw := bufio.NewReader(tlsConn), bufio.NewWriter(tlsConn)
	writeSMTPTestLine(t, tw, "EHLO client.example")
	if code, _ := readSMTPTestResponse(t, r); code != 250 {
		t.Fatalf("EHLO after TLS code=%d", code)
	}
	return r, tw
}

func TestSubmissionAuthExchanges(t *testing.T) {
	t.Parallel()
	plain := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	cases := []struct {
		name  string
		lines []string
		codes []int
	}{
		{"plain with matching authorization identity", []string{"AUTH PLAIN " + plain("alice\x00alice\x00secret")}, []int{235}},
		{"plain acting as someone else", []string{"AUTH PLAIN " + plain("bob\x00alice\x00secret")}, []int{501}},
		{"plain empty initial response is refused", []string{"AUTH PLAIN =", ""}, []int{501}},
		{"plain challenge", []string{"AUTH PLAIN", plain("\x00alice\x00secret")}, []int{334, 235}},
		{"plain cancelled", []string{"AUTH PLAIN", "*"}, []int{334, 501}},
		{"login", []string{"AUTH LOGIN", plain("alice"), plain("secret")}, []int{334, 334, 235}},
		{"login with initial username", []string{"AUTH LOGIN " + plain("alice"), plain("secret")}, []int{334, 235}},
		{"wrong password", []string{"AUTH PLAIN " + plain("\x00alice\x00wrong")}, []int{535}},
		{"unknown mechanism", []string{"AUTH CRAM-MD5"}, []int{501}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r, w := submissionAfterTLS(t)
			codes := []int{}
			for _, line := range tc.lines {
				writeSMTPTestLine(t, w, line)
				code, _ := readSMTPTestResponse(t, r)
				codes = append(codes, code)
				if code != 334 {
					break
				}
			}
			if !slices.Equal(codes, tc.codes) {
				t.Fatalf("codes = %v, want %v", codes, tc.codes)
			}
		})
	}
}

func TestSubmissionRefusesAuthInsideTransaction(t *testing.T) {
	t.Parallel()
	r, w := submissionAfterTLS(t)
	writeSMTPTestLine(t, w, "AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00alice\x00secret")))
	if code, _ := readSMTPTestResponse(t, r); code != 235 {
		t.Fatalf("AUTH code=%d", code)
	}
	writeSMTPTestLine(t, w, "MAIL FROM:<support@example.com>")
	readSMTPTestResponse(t, r)
	writeSMTPTestLine(t, w, "AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00alice\x00secret")))
	if code, _ := readSMTPTestResponse(t, r); code != 503 {
		t.Fatalf("second AUTH code=%d", code)
	}
}

func TestCertificateFilesReloadAfterRenewal(t *testing.T) {
	t.Parallel()
	certFile, keyFile := writeTestCertificate(t)
	files, err := newCertificateFiles(certFile, keyFile, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	files.now = func() time.Time { return clock }
	first, _ := files.certificate(nil)

	renewedCert, renewedKey := writeTestCertificate(t)
	for _, pair := range [][2]string{{renewedCert, certFile}, {renewedKey, keyFile}} {
		data, err := os.ReadFile(pair[0])
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(pair[1], data, 0o600); err != nil {
			t.Fatal(err)
		}
		future := clock.Add(time.Minute)
		if err := os.Chtimes(pair[1], future, future); err != nil {
			t.Fatal(err)
		}
	}
	if same, _ := files.certificate(nil); same != first {
		t.Fatal("reloaded before the recheck interval")
	}
	clock = clock.Add(certificateRecheck)
	renewed, _ := files.certificate(nil)
	if renewed == first || string(renewed.Certificate[0]) == string(first.Certificate[0]) {
		t.Fatal("renewed certificate was not loaded")
	}

	// A half-written renewal keeps the last good pair.
	if err := os.WriteFile(keyFile, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(certificateRecheck)
	if kept, _ := files.certificate(nil); kept != renewed {
		t.Fatal("a broken pair replaced the working certificate")
	}
}

func TestExpiringCertificateIsLoggedOnceADay(t *testing.T) {
	t.Parallel()
	certFile, keyFile := writeTestCertificate(t)
	var log bytes.Buffer
	files, err := newCertificateFiles(certFile, keyFile, slog.New(slog.NewTextHandler(&log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	log.Reset()
	expires := files.current.Leaf.NotAfter
	notices := func(at time.Time) int {
		files.now = func() time.Time { return at }
		files.nextScan = time.Time{}
		_, _ = files.certificate(nil)
		return strings.Count(log.String(), "expires soon")
	}
	files.nextNotice = time.Time{}
	for _, step := range []struct {
		before time.Duration
		want   int
	}{{15 * 24 * time.Hour, 0}, {13 * 24 * time.Hour, 1}, {13*24*time.Hour - time.Hour, 1}, {11 * 24 * time.Hour, 2}} {
		if got := notices(expires.Add(-step.before)); got != step.want {
			t.Errorf("%s before the end: %d notices, want %d", step.before, got, step.want)
		}
	}
}

func TestBareLFIsRefusedWithAReplyBeforeClosing(t *testing.T) {
	t.Parallel()
	for name, input := range map[string]string{
		"command": "EHLO sender.example\n",
		"data":    "EHLO sender.example\r\nMAIL FROM:<alice@example.net>\r\nRCPT TO:<support@example.com>\r\nDATA\r\nSubject: x\n\r\n.\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			handler := &fakeHandler{}
			server := newTestServer(t, handler)
			conn, reader := startSession(t, server.handleConnection)
			wantCode(t, reader, 220)
			writeAsync(t, conn, input)
			if name == "data" {
				wantMultilineCode(t, reader, 250)
				wantCode(t, reader, 250)
				wantCode(t, reader, 250)
				wantCode(t, reader, 354)
			}
			wantCode(t, reader, 521)
			if _, err := reader.ReadByte(); !errors.Is(err, io.EOF) {
				t.Fatalf("connection still open after bare LF: %v", err)
			}
			if _, ok := handler.firstAccepted(); ok {
				t.Fatal("message with bare LF was accepted")
			}
		})
	}
}

func TestOverlongCommandIsRefusedAndTheSessionContinues(t *testing.T) {
	t.Parallel()
	server := newTestServer(t, &fakeHandler{})
	conn, reader := startSession(t, server.handleConnection)
	wantCode(t, reader, 220)
	for _, length := range []int{600, 4094, 4095, 4096, 9000} {
		writeAsync(t, conn, "NOOP "+strings.Repeat("x", length)+"\r\n")
		wantCode(t, reader, 500)
	}
	writeLine(t, conn, "NOOP")
	wantCode(t, reader, 250)
}

func TestSessionWithoutAMessageIsClosedAfterTooManyCommands(t *testing.T) {
	t.Parallel()
	server := newTestServer(t, &fakeHandler{})
	conn, reader := startSession(t, server.handleConnection)
	wantCode(t, reader, 220)
	for range server.cfg.MaxRecipients + spareCommands {
		writeLine(t, conn, "NOOP")
		wantCode(t, reader, 250)
	}
	writeLine(t, conn, "NOOP")
	wantCode(t, reader, 421)
}

func TestShutdownTellsAnIdleClient(t *testing.T) {
	t.Parallel()
	server := newTestServer(t, &fakeHandler{})
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); server.handleConnection(ctx, serverConn); _ = serverConn.Close() }()
	reader := bufio.NewReader(clientConn)
	wantCode(t, reader, 220)
	stop()
	wantCode(t, reader, 421)
	<-done
}

// blockingHandler holds a message in Accept until released, and reports whether
// its context was cancelled meanwhile.
type blockingHandler struct {
	fakeHandler
	entered, release chan struct{}
}

func (h *blockingHandler) Accept(ctx context.Context, input inbound.AcceptInput) (inbound.AcceptResult, error) {
	close(h.entered)
	<-h.release
	if err := ctx.Err(); err != nil {
		return inbound.AcceptResult{}, err
	}
	return h.fakeHandler.Accept(ctx, input)
}

// A message being stored when the daemon stops must be confirmed: a sender that
// gets no reply sends the message again.
func TestShutdownConfirmsAMessageBeingStored(t *testing.T) {
	t.Parallel()
	handler := &blockingHandler{entered: make(chan struct{}), release: make(chan struct{})}
	server := newTestServer(t, handler)
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); server.handleConnection(ctx, serverConn); _ = serverConn.Close() }()
	reader := bufio.NewReader(clientConn)
	wantCode(t, reader, 220)
	for _, step := range []struct {
		line string
		code int
	}{{"HELO sender.example", 250}, {"MAIL FROM:<a@example.net>", 250}, {"RCPT TO:<support@example.com>", 250}, {"DATA", 354}} {
		writeLine(t, clientConn, step.line)
		wantCode(t, reader, step.code)
	}
	writeAsync(t, clientConn, "Subject: x\r\n\r\nhello\r\n.\r\n")
	<-handler.entered
	stop()
	close(handler.release)
	wantCode(t, reader, 250)
	wantCode(t, reader, 421)
	<-done
}
