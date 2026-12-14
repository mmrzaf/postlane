package smtp

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"postlane/internal/application/abuse"
	appauth "postlane/internal/application/auth"
	"postlane/internal/application/routing"
	"postlane/internal/application/submission"
	domainidentity "postlane/internal/domain/identity"
	mailmime "postlane/internal/platform/mime"
)

type submissionPasswordVerifier struct{}

func (submissionPasswordVerifier) Hash(password string) (string, error) {
	return "hash:" + password, nil
}
func (submissionPasswordVerifier) Compare(password, encoded string) (bool, error) {
	return encoded == "hash:"+password, nil
}
func (submissionPasswordVerifier) NeedsRehash(string) bool { return false }

type submissionAuthRepo struct{ credentials domainidentity.Credentials }

func (r submissionAuthRepo) FindCredentialsByUsername(_ context.Context, username string) (domainidentity.Credentials, error) {
	if username != r.credentials.Account.Username {
		return domainidentity.Credentials{}, domainidentity.ErrAccountNotFound
	}
	return r.credentials, nil
}
func (submissionAuthRepo) UpdatePasswordHashIfCurrent(context.Context, string, string, string) error {
	return nil
}
func (submissionAuthRepo) CreateSession(context.Context, appauth.SessionRecord, string, bool) error {
	return nil
}
func (submissionAuthRepo) FindSessionByTokenHash(context.Context, []byte, time.Time) (appauth.SessionRecord, error) {
	return appauth.SessionRecord{}, appauth.ErrSessionNotFound
}
func (submissionAuthRepo) RevokeSessionByTokenHash(context.Context, []byte) error  { return nil }
func (submissionAuthRepo) RevokeSessionsByAccountID(context.Context, string) error { return nil }
func (submissionAuthRepo) ListSessionsByAccountID(context.Context, string, time.Time) ([]appauth.SessionRecord, error) {
	return nil, nil
}
func (submissionAuthRepo) RevokeSessionByIDAndAccountID(context.Context, string, string) error {
	return nil
}
func (submissionAuthRepo) DeleteExpiredSessions(context.Context, time.Time) error { return nil }

type submissionRecipientRouter struct{}

func (submissionRecipientRouter) ResolveRecipient(_ context.Context, address string) (routing.ResolvedRecipient, error) {
	return routing.ResolvedRecipient{}, routing.ErrRecipientNotFound
}

type submissionStore struct{ stored submission.StoredMessage }

func (s *submissionStore) ListSenders(context.Context, string) ([]submission.SenderIdentity, error) {
	return []submission.SenderIdentity{{Address: "support@example.com", LocalPart: "support", Default: true}}, nil
}
func (s *submissionStore) AuthorizeSender(_ context.Context, accountID, address string) (submission.SenderIdentity, error) {
	if accountID != "account-1" || !strings.EqualFold(address, "support@example.com") {
		return submission.SenderIdentity{}, submission.ErrUnauthorizedSender
	}
	return submission.SenderIdentity{ID: "address-1", Address: "support@example.com", LocalPart: "support", Name: "Support"}, nil
}
func (s *submissionStore) SetSenderName(context.Context, string, string, string) error { return nil }
func (s *submissionStore) StoreOutbound(_ context.Context, message submission.StoredMessage) (submission.SubmitResult, error) {
	s.stored = message
	return submission.SubmitResult{MessageID: "message-1", TraceID: message.TraceID, RecipientCount: len(message.EnvelopeRecipients)}, nil
}

// newTestSubmissionServer builds a submission listener for account alice
// (password "secret") who may send as support@example.com.
func newTestSubmissionServer(t *testing.T) (*SubmissionServer, *submissionStore) {
	t.Helper()
	certFile, keyFile := writeTestCertificate(t)
	account := domainidentity.Account{ID: "account-1", Username: "alice", DisplayName: "Alice", Role: domainidentity.RoleUser, Status: domainidentity.StatusActive}
	authRepo := submissionAuthRepo{credentials: domainidentity.Credentials{Account: account, PasswordHash: "hash:secret"}}
	authService, err := appauth.NewService(authRepo, authRepo, submissionPasswordVerifier{}, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	store := &submissionStore{}
	builder, err := mailmime.NewBuilder("example.com")
	if err != nil {
		t.Fatal(err)
	}
	parser, err := mailmime.NewParser(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	submitService, err := submission.NewService(store, store, submissionRecipientRouter{}, builder, parser, nil, submission.Options{Domain: "example.com", MaxBytes: 1 << 20, MaxRecipients: 20})
	if err != nil {
		t.Fatal(err)
	}
	credentialGate, err := abuse.NewCredentialGate(abuse.CredentialOptions{SourceAttemptRate: 1000, SourceAttemptWindow: time.Minute, AttemptRate: 100, AttemptWindow: time.Minute, FailureLimit: 10, FailureWindow: time.Minute, BlockDuration: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewSubmissionServer(SubmissionConfig{Hostname: "mail.example.com", ListenAddress: ":2587", MaxConnections: 2, MaxRecipients: 20, MaxMessageBytes: 1 << 20, MaxCommandBytes: 512, MaxDataLineBytes: 1000, MaxAuthAttempts: 3, IdleTimeout: 5 * time.Second, CommandTimeout: 5 * time.Second, DataTimeout: 5 * time.Second, TLSCertFile: certFile, TLSKeyFile: keyFile, Memory: NewMemoryBudget(64 << 20)}, authService, submitService, credentialGate, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return server, store
}

func TestSubmissionRequiresTLSThenAuthenticatesAndQueues(t *testing.T) {
	server, store := newTestSubmissionServer(t)
	serverConn, clientConn := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); server.handleConnection(ctx, serverConn); _ = serverConn.Close() }()
	defer func() { _ = clientConn.Close(); <-done }()

	r := bufio.NewReader(clientConn)
	w := bufio.NewWriter(clientConn)
	if code, _ := readSMTPTestResponse(t, r); code != 220 {
		t.Fatalf("banner=%d", code)
	}
	writeSMTPTestLine(t, w, "EHLO client.example")
	if code, lines := readSMTPTestResponse(t, r); code != 250 || !containsSMTPLine(lines, "STARTTLS") {
		t.Fatalf("ehlo code=%d lines=%v", code, lines)
	}
	writeSMTPTestLine(t, w, "AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00alice\x00secret")))
	if code, _ := readSMTPTestResponse(t, r); code != 538 {
		t.Fatalf("AUTH before TLS code=%d", code)
	}
	writeSMTPTestLine(t, w, "STARTTLS")
	if code, _ := readSMTPTestResponse(t, r); code != 220 {
		t.Fatalf("STARTTLS code=%d", code)
	}

	tlsConn := tls.Client(clientConn, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}) // test-only self-signed cert
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	r = bufio.NewReader(tlsConn)
	w = bufio.NewWriter(tlsConn)
	writeSMTPTestLine(t, w, "EHLO client.example")
	if code, lines := readSMTPTestResponse(t, r); code != 250 || !containsSMTPLine(lines, "AUTH PLAIN LOGIN") {
		t.Fatalf("post-TLS ehlo code=%d lines=%v", code, lines)
	}
	writeSMTPTestLine(t, w, "AUTH PLAIN "+base64.StdEncoding.EncodeToString([]byte("\x00alice\x00secret")))
	if code, _ := readSMTPTestResponse(t, r); code != 235 {
		t.Fatalf("AUTH code=%d", code)
	}
	writeSMTPTestLine(t, w, "MAIL FROM:<support@example.com> SIZE=150")
	if code, _ := readSMTPTestResponse(t, r); code != 250 {
		t.Fatalf("MAIL code=%d", code)
	}
	writeSMTPTestLine(t, w, "RCPT TO:<not-an-address>")
	if code, _ := readSMTPTestResponse(t, r); code != 501 {
		t.Fatalf("malformed RCPT code=%d", code)
	}
	writeSMTPTestLine(t, w, "RCPT TO:<missing@example.com>")
	if code, _ := readSMTPTestResponse(t, r); code != 550 {
		t.Fatalf("unknown local RCPT code=%d", code)
	}
	writeSMTPTestLine(t, w, "RCPT TO:<bob@example.net>")
	if code, _ := readSMTPTestResponse(t, r); code != 250 {
		t.Fatalf("RCPT code=%d", code)
	}
	writeSMTPTestLine(t, w, "DATA")
	if code, _ := readSMTPTestResponse(t, r); code != 354 {
		t.Fatalf("DATA code=%d", code)
	}
	_, _ = w.WriteString("From: support@example.com\r\nTo: bob@example.net\r\nSubject: hello\r\nMessage-ID: <m@example.com>\r\n\r\nhello\r\n.\r\n")
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if code, _ := readSMTPTestResponse(t, r); code != 250 {
		t.Fatalf("queue code=%d", code)
	}
	if store.stored.EnvelopeSender != "support@example.com" || len(store.stored.EnvelopeRecipients) != 1 || store.stored.EnvelopeRecipients[0] != "bob@example.net" {
		t.Fatalf("stored=%+v", store.stored)
	}

	// RFC submission permits a null reverse-path. The authenticated account
	// still controls the single From identity in the submitted message.
	writeSMTPTestLine(t, w, "MAIL FROM:<>")
	if code, _ := readSMTPTestResponse(t, r); code != 250 {
		t.Fatalf("null MAIL code=%d", code)
	}
	writeSMTPTestLine(t, w, "RCPT TO:<bob@example.net>")
	if code, _ := readSMTPTestResponse(t, r); code != 250 {
		t.Fatalf("null-path RCPT code=%d", code)
	}
	writeSMTPTestLine(t, w, "DATA")
	if code, _ := readSMTPTestResponse(t, r); code != 354 {
		t.Fatalf("null-path DATA code=%d", code)
	}
	_, _ = w.WriteString("From: support@example.com\r\nTo: bob@example.net\r\nSubject: notification\r\n\r\nbody\r\n.\r\n")
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if code, _ := readSMTPTestResponse(t, r); code != 250 {
		t.Fatalf("null-path queue code=%d", code)
	}
	if store.stored.EnvelopeSender != "" || store.stored.SenderAddressID != "address-1" {
		t.Fatalf("null-path stored=%+v", store.stored)
	}
	writeSMTPTestLine(t, w, "QUIT")
	if code, _ := readSMTPTestResponse(t, r); code != 221 {
		t.Fatalf("QUIT=%d", code)
	}
	_ = tlsConn.Close()
}

func readSMTPTestResponse(t *testing.T, r *bufio.Reader) (int, []string) {
	t.Helper()
	var code int
	var lines []string
	for i := 0; i < 20; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		line = strings.TrimRight(line, "\r\n")
		if len(line) < 3 {
			t.Fatalf("bad response %q", line)
		}
		var c int
		for _, ch := range line[:3] {
			c = c*10 + int(ch-'0')
		}
		if code == 0 {
			code = c
		}
		lines = append(lines, line)
		if len(line) == 3 || (len(line) > 3 && line[3] == ' ') {
			return code, lines
		}
	}
	t.Fatal("too many response lines")
	return 0, nil
}
func writeSMTPTestLine(t *testing.T, w *bufio.Writer, line string) {
	t.Helper()
	if _, err := w.WriteString(line + "\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
}
func containsSMTPLine(lines []string, needle string) bool {
	for _, line := range lines {
		if strings.Contains(line, needle) {
			return true
		}
	}
	return false
}

func writeTestCertificate(t *testing.T) (string, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mail.example.com"}, DNSNames: []string{"mail.example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}
