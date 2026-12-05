package smtp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"postlane/internal/application/inbound"
	"postlane/internal/application/routing"
	appstorage "postlane/internal/application/storage"
)

type fakeHandler struct {
	mu       sync.Mutex
	accepted []inbound.AcceptInput
}

func (f *fakeHandler) CheckRecipient(_ context.Context, address string) (string, error) {
	if strings.EqualFold(address, "support@example.com") {
		return "support@example.com", nil
	}
	return "", routing.ErrRecipientNotFound
}

func (f *fakeHandler) Accept(_ context.Context, input inbound.AcceptInput) (inbound.AcceptResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.accepted = append(f.accepted, input)
	return inbound.AcceptResult{MessageID: "id-1", TraceID: "msg_test"}, nil
}

func (f *fakeHandler) firstAccepted() (inbound.AcceptInput, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.accepted) == 0 {
		return inbound.AcceptInput{}, false
	}
	return f.accepted[0], true
}

type sizedFakeHandler struct {
	fakeHandler
	declaredSize int64
	capacityErr  error
}

func (f *sizedFakeHandler) CheckRecipientSize(ctx context.Context, address string, declaredSize int64) (string, error) {
	f.declaredSize = declaredSize
	if f.capacityErr != nil {
		return "", f.capacityErr
	}
	return f.CheckRecipient(ctx, address)
}

func newTestServer(t *testing.T, handler Handler) *Server {
	t.Helper()
	server, err := NewServer(Config{
		Memory:           NewMemoryBudget(64 << 20),
		Hostname:         "mail.example.com",
		ListenAddress:    "127.0.0.1:0",
		MaxConnections:   10,
		MaxRecipients:    10,
		MaxMessageBytes:  1024,
		MaxCommandBytes:  512,
		MaxDataLineBytes: 1000,
		IdleTimeout:      5 * time.Second,
		CommandTimeout:   5 * time.Second,
		DataTimeout:      5 * time.Second,
	}, handler, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return server
}

func TestSMTPReceiveTransaction(t *testing.T) {
	t.Parallel()

	handler := &fakeHandler{}
	server := newTestServer(t, handler)
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		defer serverConn.Close()
		server.handleConnection(ctx, serverConn)
	}()

	reader := bufio.NewReader(clientConn)
	wantCode(t, reader, 220)

	writeLine(t, clientConn, "EHLO sender.example")
	wantMultilineCode(t, reader, 250)

	writeLine(t, clientConn, "MAIL FROM:<alice@example.net> SIZE=100")
	wantCode(t, reader, 250)

	writeLine(t, clientConn, "RCPT TO:<support@example.com>")
	wantCode(t, reader, 250)

	writeLine(t, clientConn, "DATA")
	wantCode(t, reader, 354)
	if _, err := io.WriteString(clientConn,
		"From: Alice <alice@example.net>\r\n"+
			"To: support@example.com\r\n"+
			"Subject: Hello\r\n"+
			"\r\n"+
			"hello\r\n"+
			"..leading-dot\r\n"+
			".\r\n"); err != nil {
		t.Fatal(err)
	}
	wantCode(t, reader, 250)

	accepted, ok := handler.firstAccepted()
	if !ok {
		t.Fatal("handler did not receive accepted message")
	}
	if accepted.Envelope.Sender != "alice@example.net" {
		t.Fatalf("sender = %q", accepted.Envelope.Sender)
	}
	if len(accepted.Envelope.Recipients) != 1 || accepted.Envelope.Recipients[0] != "support@example.com" {
		t.Fatalf("recipients = %#v", accepted.Envelope.Recipients)
	}
	if !strings.Contains(string(accepted.RawMessage), "\r\n.leading-dot\r\n") {
		t.Fatalf("DATA was not dot-unstuffed/canonicalized: %q", accepted.RawMessage)
	}

	writeLine(t, clientConn, "QUIT")
	wantCode(t, reader, 221)
}

func TestSMTPRejectsUnknownRecipientAndOversizedDeclaration(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &fakeHandler{})
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		defer serverConn.Close()
		server.handleConnection(ctx, serverConn)
	}()

	reader := bufio.NewReader(clientConn)
	wantCode(t, reader, 220)
	writeLine(t, clientConn, "EHLO sender.example")
	wantMultilineCode(t, reader, 250)

	writeLine(t, clientConn, "MAIL FROM:<alice@example.net> SIZE=2048")
	wantCode(t, reader, 552)

	writeLine(t, clientConn, "MAIL FROM:<alice@example.net>")
	wantCode(t, reader, 250)
	writeLine(t, clientConn, "RCPT TO:<unknown@example.com>")
	wantCode(t, reader, 550)

	writeLine(t, clientConn, "DATA")
	wantCode(t, reader, 503)
}

func TestSMTPRequiresGreetingAndTransactionOrder(t *testing.T) {
	t.Parallel()

	server := newTestServer(t, &fakeHandler{})
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		defer serverConn.Close()
		server.handleConnection(ctx, serverConn)
	}()

	reader := bufio.NewReader(clientConn)
	wantCode(t, reader, 220)
	writeLine(t, clientConn, "MAIL FROM:<alice@example.net>")
	wantCode(t, reader, 503)
	writeLine(t, clientConn, "EHLO sender.example")
	wantMultilineCode(t, reader, 250)
	writeLine(t, clientConn, "RCPT TO:<support@example.com>")
	wantCode(t, reader, 503)
}

func TestReadDataDrainsOversizedMessage(t *testing.T) {
	t.Parallel()

	reader := bufio.NewReader(strings.NewReader("12345\r\n67890\r\n.\r\nNEXT\r\n"))
	_, err := readData(reader, 8, 1000, nil)
	if !errors.Is(err, errDataTooLarge) {
		t.Fatalf("readData() error = %v", err)
	}
	cmd, err := readCommand(reader, 512)
	if err != nil {
		t.Fatalf("readCommand() after oversized DATA error = %v", err)
	}
	if cmd.verb != "NEXT" {
		t.Fatalf("next command = %#v", cmd)
	}
}

func writeLine(t *testing.T, conn net.Conn, line string) {
	t.Helper()
	if _, err := fmt.Fprintf(conn, "%s\r\n", line); err != nil {
		t.Fatal(err)
	}
}

func wantCode(t *testing.T, reader *bufio.Reader, code int) string {
	t.Helper()
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read SMTP reply: %v", err)
	}
	if !strings.HasPrefix(line, fmt.Sprintf("%d ", code)) {
		t.Fatalf("SMTP reply = %q, want %d", line, code)
	}
	return line
}

func wantMultilineCode(t *testing.T, reader *bufio.Reader, code int) []string {
	t.Helper()
	var lines []string
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read SMTP multiline reply: %v", err)
		}
		lines = append(lines, line)
		if strings.HasPrefix(line, fmt.Sprintf("%d ", code)) {
			return lines
		}
		if !strings.HasPrefix(line, fmt.Sprintf("%d-", code)) {
			t.Fatalf("SMTP multiline reply = %q, want %d", line, code)
		}
	}
}

func TestParseSMTPPathRequiresWhitespaceBeforeParameters(t *testing.T) {
	if _, err := parseSMTPPath("FROM:<me@example.com>SIZE=10", "FROM:", true); err == nil {
		t.Fatal("expected missing whitespace before ESMTP parameter to be rejected")
	}
	if _, err := parseSMTPPath("FROM:<me@example.com> SIZE=10", "FROM:", true); err != nil {
		t.Fatalf("valid parameter separation rejected: %v", err)
	}
}

func TestSMTPUsesDeclaredSizeForRecipientCapacityPreflight(t *testing.T) {
	t.Parallel()
	handler := &sizedFakeHandler{capacityErr: appstorage.ErrMailboxQuotaExceeded}
	server := newTestServer(t, handler)
	serverConn, clientConn := net.Pipe()
	defer clientConn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		defer serverConn.Close()
		server.handleConnection(ctx, serverConn)
	}()

	reader := bufio.NewReader(clientConn)
	wantCode(t, reader, 220)
	writeLine(t, clientConn, "EHLO sender.example")
	wantMultilineCode(t, reader, 250)
	writeLine(t, clientConn, "MAIL FROM:<alice@example.net> SIZE=100")
	wantCode(t, reader, 250)
	writeLine(t, clientConn, "RCPT TO:<support@example.com>")
	wantCode(t, reader, 552)
	if handler.declaredSize != 100 {
		t.Fatalf("declared size passed to preflight = %d, want 100", handler.declaredSize)
	}
}

func TestSMTPRejectsBareLFCommandFraming(t *testing.T) {
	t.Parallel()
	reader := bufio.NewReader(strings.NewReader("EHLO sender.example\n"))
	_, err := readCommand(reader, 512)
	if !errors.Is(err, errInvalidLineEnding) {
		t.Fatalf("readCommand() error = %v, want invalid line ending", err)
	}
}

func TestSMTPRejectsBareLFInsideData(t *testing.T) {
	t.Parallel()
	reader := bufio.NewReader(strings.NewReader("From: a@example.net\r\n\n.\r\n"))
	_, err := readData(reader, 1024, 1000, nil)
	if !errors.Is(err, errInvalidLineEnding) {
		t.Fatalf("readData() error = %v, want invalid line ending", err)
	}
}
