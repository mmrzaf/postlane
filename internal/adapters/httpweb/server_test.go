package httpweb

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	appdelivery "postlane/internal/application/delivery"
	"strings"
	"testing"
	"time"

	"postlane/internal/application/abuse"
	appauth "postlane/internal/application/auth"
	appdiag "postlane/internal/application/diagnostics"
	appidentity "postlane/internal/application/identity"
	"postlane/internal/application/mailbox"
	appmfa "postlane/internal/application/mfa"
	"postlane/internal/application/operations"
	"postlane/internal/application/routing"
	"postlane/internal/application/submission"
	domainidentity "postlane/internal/domain/identity"
	domainmail "postlane/internal/domain/mail"
	"postlane/internal/platform/observability"
)

type webMFAProtector struct{}

func (webMFAProtector) Seal(v []byte) ([]byte, error) { return append([]byte("sealed:"), v...), nil }
func (webMFAProtector) Open(v []byte) ([]byte, error) {
	if len(v) < 7 {
		return nil, errors.New("invalid sealed value")
	}
	return append([]byte(nil), v[7:]...), nil
}

type webMFARepo struct {
	record appmfa.Record
	codes  [][]byte
}

func (r *webMFARepo) Find(context.Context, string) (appmfa.Record, error) {
	if len(r.record.EncryptedSecret) == 0 {
		return appmfa.Record{}, appmfa.ErrNotEnabled
	}
	return r.record, nil
}
func (r *webMFARepo) SavePending(_ context.Context, _ string, secret []byte, now time.Time) error {
	if r.record.Enabled {
		return appmfa.ErrAlreadyEnabled
	}
	r.record = appmfa.Record{EncryptedSecret: append([]byte(nil), secret...), CreatedAt: now}
	r.codes = nil
	return nil
}
func (r *webMFARepo) Enable(_ context.Context, _, _ string, _ []byte, _ int64, hashes [][]byte, now time.Time) error {
	r.record.Enabled = true
	r.record.EnabledAt = &now
	r.record.RecoveryLeft = len(hashes)
	r.codes = hashes
	return nil
}
func (r *webMFARepo) Disable(context.Context, string, time.Time) error {
	r.record = appmfa.Record{}
	r.codes = nil
	return nil
}
func (r *webMFARepo) ReplaceRecoveryCodes(_ context.Context, _ string, hashes [][]byte, _ time.Time) error {
	r.codes = hashes
	r.record.RecoveryLeft = len(hashes)
	return nil
}
func (r *webMFARepo) AcceptTOTPStep(context.Context, string, int64) (bool, error) { return true, nil }
func (r *webMFARepo) ConsumeRecoveryCode(_ context.Context, _ string, hash []byte, _ time.Time) (bool, error) {
	for i, candidate := range r.codes {
		if string(candidate) == string(hash) {
			r.codes = append(r.codes[:i], r.codes[i+1:]...)
			r.record.RecoveryLeft = len(r.codes)
			return true, nil
		}
	}
	return false, nil
}

type webStatusRepo struct{}

func (webStatusRepo) MessageStatus(context.Context, string, string) (appdelivery.MessageStatus, error) {
	return appdelivery.MessageStatus{}, appdelivery.ErrMessageNotFound
}
func (webStatusRepo) MessageStatusByMessageID(context.Context, string, string) (appdelivery.MessageStatus, error) {
	return appdelivery.MessageStatus{}, appdelivery.ErrMessageNotFound
}

type webPasswordVerifier struct{}

func (webPasswordVerifier) Hash(password string) (string, error) { return "hash:" + password, nil }
func (webPasswordVerifier) Compare(password, encoded string) (bool, error) {
	return encoded == "hash:"+password, nil
}
func (webPasswordVerifier) NeedsRehash(string) bool { return false }

type webAuthRepo struct {
	credentials domainidentity.Credentials
	sessions    map[string]appauth.SessionRecord
}

func (r *webAuthRepo) FindCredentialsByUsername(_ context.Context, username string) (domainidentity.Credentials, error) {
	if username != r.credentials.Account.Username {
		return domainidentity.Credentials{}, domainidentity.ErrAccountNotFound
	}
	return r.credentials, nil
}
func (r *webAuthRepo) UpdatePasswordHashIfCurrent(context.Context, string, string, string) error {
	return nil
}
func (r *webAuthRepo) CreateSession(_ context.Context, s appauth.SessionRecord, _ string, _ bool) error {
	r.sessions[string(s.TokenHash)] = s
	return nil
}
func (r *webAuthRepo) FindSessionByTokenHash(_ context.Context, h []byte, now time.Time) (appauth.SessionRecord, error) {
	s, ok := r.sessions[string(h)]
	if !ok || !s.ExpiresAt.After(now) {
		return appauth.SessionRecord{}, appauth.ErrSessionNotFound
	}
	return s, nil
}
func (r *webAuthRepo) RevokeSessionByTokenHash(_ context.Context, h []byte) error {
	delete(r.sessions, string(h))
	return nil
}
func (r *webAuthRepo) RevokeSessionsByAccountID(_ context.Context, accountID string) error {
	for key, session := range r.sessions {
		if session.Account.ID == accountID {
			delete(r.sessions, key)
		}
	}
	return nil
}
func (r *webAuthRepo) ListSessionsByAccountID(_ context.Context, accountID string, now time.Time) ([]appauth.SessionRecord, error) {
	var out []appauth.SessionRecord
	for _, session := range r.sessions {
		if session.Account.ID == accountID && session.ExpiresAt.After(now) {
			out = append(out, session)
		}
	}
	return out, nil
}
func (r *webAuthRepo) RevokeSessionByIDAndAccountID(_ context.Context, accountID, sessionID string) error {
	for key, session := range r.sessions {
		if session.Account.ID == accountID && session.ID == sessionID {
			delete(r.sessions, key)
			return nil
		}
	}
	return appauth.ErrSessionNotFound
}
func (r *webAuthRepo) DeleteExpiredSessions(context.Context, time.Time) error { return nil }

type webRecipientRouter struct{}

func (webRecipientRouter) CheckRecipient(_ context.Context, address string) (string, error) {
	return address, nil
}

func (webRecipientRouter) ResolveRecipient(_ context.Context, address string) (routing.ResolvedRecipient, error) {
	return routing.ResolvedRecipient{}, routing.ErrRecipientNotFound
}

type webSubmissionRepo struct{}

func (webSubmissionRepo) ListSenders(context.Context, string) ([]submission.SenderIdentity, error) {
	return []submission.SenderIdentity{{Address: "alice@example.com", LocalPart: "alice", Default: true}}, nil
}
func (webSubmissionRepo) AuthorizeSender(_ context.Context, accountID, address string) (submission.SenderIdentity, error) {
	if accountID != "account-1" || address != "alice@example.com" {
		return submission.SenderIdentity{}, submission.ErrUnauthorizedSender
	}
	return submission.SenderIdentity{ID: "address-1", Address: address, LocalPart: "alice", Name: "Alice"}, nil
}
func (webSubmissionRepo) SetSenderName(context.Context, string, string, string) error { return nil }
func (webSubmissionRepo) StoreOutbound(context.Context, submission.StoredMessage) (submission.SubmitResult, error) {
	return submission.SubmitResult{MessageID: "message-out", SentCopyID: "44444444-4444-4444-8444-444444444444", TraceID: "trace-out", RecipientCount: 1}, nil
}

type webMessageBuilder struct{}

func (webMessageBuilder) Build(domainmail.BuildInput) ([]byte, error) {
	return []byte("From: alice@example.com\r\nTo: bob@example.net\r\nSubject: test\r\nMessage-ID: <test@example.com>\r\n\r\nbody\r\n"), nil
}

type webMessageParser struct{}

func (webMessageParser) Parse(raw []byte) (domainmail.Parsed, error) {
	return domainmail.Parsed{FromHeader: "alice@example.com", Recipients: []domainmail.Recipient{{Type: domainmail.RecipientTo, Address: "bob@example.net"}}, Subject: "test", InternetMessageID: "<test@example.com>", TextBody: "body"}, nil
}

type webMailboxRepo struct{}

func (webMailboxRepo) ListMessages(_ context.Context, accountID string, opts mailbox.ListOptions) (mailbox.Page, error) {
	if accountID != "account-1" {
		return mailbox.Page{}, mailbox.ErrMessageNotFound
	}
	return mailbox.Page{Messages: []mailbox.MessageSummary{{MailboxID: "11111111-1111-4111-8111-111111111111", MessageID: "message-1", Correspondent: "Alice <alice@example.net>", Subject: "Hello", Preview: "Test message", Folder: listedFolder(opts.View), ReceivedAt: time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)},
		{MailboxID: "22222222-2222-4222-8222-222222222222", MessageID: "message-2", Correspondent: "News <news@example.net>", Subject: strings.Repeat("A subject far too long for one line ", 6), Folder: listedFolder(opts.View), ReceivedAt: time.Date(2026, 8, 14, 11, 0, 0, 0, time.UTC), HasAttachment: true}}, Total: 2, Limit: opts.Limit, Offset: opts.Offset}, nil
}
func (webMailboxRepo) GetMessage(_ context.Context, accountID, mailboxID string) (mailbox.MessageDetail, error) {
	if accountID != "account-1" || mailboxID != "11111111-1111-4111-8111-111111111111" {
		return mailbox.MessageDetail{}, mailbox.ErrMessageNotFound
	}
	return mailbox.MessageDetail{MailboxID: "11111111-1111-4111-8111-111111111111", MessageID: "message-1", From: "Alice <alice@example.net>", Subject: "Hello", TextBody: "Plain body", HTMLBody: webMessageHTML, Folder: mailbox.FolderInbox, EnvelopeRecipient: "support@example.com", Check: &mailbox.SenderCheck{Domain: "example.net", SPF: "pass", DKIM: "pass", DMARC: "pass"}, Attachments: []mailbox.AttachmentMeta{{ID: "33333333-3333-4333-8333-333333333333", Filename: strings.Repeat("a long file name ", 8) + ".pdf", SizeBytes: 2048}}, ReceivedAt: time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC)}, nil
}
func listedFolder(view mailbox.View) mailbox.Folder {
	if folder := view.Folder(); folder != "" {
		return folder
	}
	return mailbox.FolderArchive
}
func (webMailboxRepo) Original(context.Context, string, string, int) ([]byte, error) {
	return []byte("Received: from mx.example.net\r\nFrom: Alice <alice@example.net>\r\nSubject: <b>Hello</b>\r\nList-Unsubscribe: <mailto:leave@example.net?subject=leave>\r\n\r\nPlain body\r\n"), nil
}
func (webMailboxRepo) Correspondents(context.Context, string, int) ([]string, error) {
	return []string{`"Doe, Jane" <jane@example.net>`}, nil
}
func (webMailboxRepo) GetAttachment(context.Context, string, string) (mailbox.Attachment, error) {
	return mailbox.Attachment{}, mailbox.ErrAttachmentNotFound
}
func (webMailboxRepo) FolderCounts(context.Context, string) (mailbox.FolderCounts, error) {
	return mailbox.FolderCounts{mailbox.FolderInbox: 1}, nil
}
func (webMailboxRepo) Conversation(context.Context, string, string, int) ([]mailbox.MessageSummary, error) {
	return nil, nil
}
func (webMailboxRepo) NewSince(_ context.Context, _ string, t time.Time) (int, error) {
	if t.IsZero() || t.After(time.Now()) {
		return 0, nil
	}
	return 2, nil
}
func (webMailboxRepo) SetRead(context.Context, string, []string, bool) error  { return nil }
func (webMailboxRepo) SetStarred(context.Context, string, string, bool) error { return nil }
func (webMailboxRepo) MoveMessages(_ context.Context, _ string, ids []string, folder mailbox.Folder) ([]mailbox.Moved, error) {
	return movedTo(ids, folder), nil
}
func (webMailboxRepo) RestoreMessages(_ context.Context, _ string, ids []string, _ mailbox.Folder) ([]mailbox.Moved, error) {
	return movedTo(ids, mailbox.FolderInbox), nil
}

func movedTo(ids []string, folder mailbox.Folder) []mailbox.Moved {
	moved := make([]mailbox.Moved, len(ids))
	for i, id := range ids {
		moved[i] = mailbox.Moved{ID: id, Folder: folder}
	}
	return moved
}
func (webMailboxRepo) DeleteForever(_ context.Context, _ string, ids []string) (int, error) {
	return len(ids), nil
}
func (webMailboxRepo) EmptyTrash(context.Context, string, int) (int, bool, error) {
	return 0, false, nil
}
func (webMailboxRepo) StorageUsage(context.Context, string) (int64, error) { return 1024, nil }

type webIdentityRepo struct{ account domainidentity.Account }

func (r *webIdentityRepo) BootstrapAccountWithAddress(context.Context, string, string, string, string) (domainidentity.Account, domainidentity.Address, error) {
	return domainidentity.Account{}, domainidentity.Address{}, nil
}
func (r *webIdentityRepo) CreateAccountWithAddress(context.Context, string, string, string, domainidentity.Role, domainidentity.Kind, time.Duration, string) (domainidentity.Account, domainidentity.Address, error) {
	return domainidentity.Account{}, domainidentity.Address{}, nil
}
func (r *webIdentityRepo) UpdatePreferences(context.Context, string, appidentity.Preferences) error {
	return nil
}
func (r *webIdentityRepo) ListAccounts(context.Context) ([]domainidentity.Account, error) {
	return []domainidentity.Account{r.account}, nil
}
func (r *webIdentityRepo) FindAccountByUsername(_ context.Context, username string) (domainidentity.Account, error) {
	if username != r.account.Username {
		return domainidentity.Account{}, domainidentity.ErrAccountNotFound
	}
	return r.account, nil
}
func (r *webIdentityRepo) SetAccountStatus(context.Context, string, domainidentity.Status) error {
	return nil
}
func (r *webIdentityRepo) UpdatePasswordHashAndRevokeSessions(context.Context, string, string) error {
	return nil
}
func (r *webIdentityRepo) CreateAddress(context.Context, string) (domainidentity.Address, error) {
	return domainidentity.Address{ID: "addr-1", LocalPart: "alice", Enabled: true}, nil
}
func (r *webIdentityRepo) SetAddressEnabled(context.Context, string, bool) error { return nil }
func (r *webIdentityRepo) DeleteAddress(context.Context, string, bool) error     { return nil }
func (r *webIdentityRepo) ListAddressBindings(context.Context) ([]domainidentity.AddressBinding, error) {
	return nil, nil
}
func (r *webIdentityRepo) AssignAddress(context.Context, string, string, bool, bool, bool) error {
	return nil
}
func (r *webIdentityRepo) UnassignAddress(context.Context, string, string) error { return nil }

type webOperationsRepo struct{}

func (webOperationsRepo) Summary(context.Context, time.Time) (operations.Summary, error) {
	return operations.Summary{}, nil
}
func (webOperationsRepo) ListQueue(context.Context, operations.QueueFilter) ([]operations.QueueJob, error) {
	return nil, nil
}
func (webOperationsRepo) QueueJob(context.Context, string) (operations.JobDetail, error) {
	return operations.JobDetail{}, operations.ErrJobNotFound
}
func (webOperationsRepo) RetryQueueJob(context.Context, string, time.Time) error { return nil }
func (webOperationsRepo) Ping(context.Context) error                             { return nil }

type webLogSource struct{}

func (webLogSource) Recent(int) []operations.LogEntry { return nil }

type webDiagResolver struct{}

func (webDiagResolver) LookupTXT(context.Context, string) ([]string, error) {
	return []string{"v=spf1 -all"}, nil
}
func (webDiagResolver) LookupMX(context.Context, string) ([]*net.MX, error) {
	return []*net.MX{{Host: "mail.example.com.", Pref: 10}}, nil
}
func (webDiagResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("203.0.113.10")}}, nil
}
func (webDiagResolver) LookupAddr(context.Context, string) ([]string, error) {
	return []string{"mail.example.com."}, nil
}

type webTLSProbe struct{}

func (webTLSProbe) ProbeSMTP(context.Context, string, int) (appdiag.TLSInfo, error) {
	return appdiag.TLSInfo{Version: "TLS 1.3"}, nil
}
func (webTLSProbe) ProbeHTTPS(context.Context, string, int) (appdiag.TLSInfo, error) {
	return appdiag.TLSInfo{Version: "TLS 1.3"}, nil
}

type webDKIMInspector struct{}

func (webDKIMInspector) Inspect(string) (appdiag.DKIMKeyInfo, error) {
	return appdiag.DKIMKeyInfo{Bits: 2048, PublicRecord: "v=DKIM1; k=rsa; p=test"}, nil
}

// webMessageHTML is the HTML body served by the fake mailbox. The browser test
// replaces it with hostile content.
var webMessageHTML = "<meta http-equiv=\"refresh\" content=\"0;url=https://tracker.invalid/redirect\"><base href=\"https://tracker.invalid/\"><p>Hello</p><img src=\"https://tracker.invalid/pixel\">"

var testBrand = Brand{Name: "Postlane", Accent: "#18181b", AccentForeground: "#ffffff", DarkAccent: "#e9ebef", DarkAccentForeground: "#000000"}

func newWebTestServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	return newWebTestServerBranded(t, testBrand)
}

func newWebTestServerBranded(t *testing.T, brand Brand) (*Server, http.Handler) {
	t.Helper()
	return newWebTestServerFor(t, brand, domainidentity.RoleUser)
}

// newWebTestServerFor serves one account, alice, in the given role.
func newWebTestServerFor(t *testing.T, brand Brand, role domainidentity.Role) (*Server, http.Handler) {
	t.Helper()
	account := domainidentity.Account{ID: "account-1", Username: "alice", DisplayName: "Alice", Role: role, Status: domainidentity.StatusActive}
	authRepo := &webAuthRepo{credentials: domainidentity.Credentials{Account: account, PasswordHash: "hash:secret-password"}, sessions: map[string]appauth.SessionRecord{}}
	authService, err := appauth.NewService(authRepo, authRepo, webPasswordVerifier{}, nil, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	mailboxService, err := mailbox.NewService(webMailboxRepo{})
	if err != nil {
		t.Fatal(err)
	}
	submissionService, err := submission.NewService(webSubmissionRepo{}, webSubmissionRepo{}, webRecipientRouter{}, webMessageBuilder{}, webMessageParser{}, nil, submission.Options{Domain: "example.com", MaxBytes: 25 << 20, MaxRecipients: 100})
	if err != nil {
		t.Fatal(err)
	}
	credentialGate, err := abuse.NewCredentialGate(abuse.CredentialOptions{SourceAttemptRate: 1000, SourceAttemptWindow: time.Minute, AttemptRate: 100, AttemptWindow: time.Minute, FailureLimit: 10, FailureWindow: time.Minute, BlockDuration: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	identityService, err := appidentity.NewService(&webIdentityRepo{account: account}, webPasswordVerifier{}, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	mfaService, err := appmfa.NewService(&webMFARepo{}, webMFAProtector{}, credentialGate, "Postlane")
	if err != nil {
		t.Fatal(err)
	}
	metrics := observability.NewMetrics()
	operationsService, err := operations.NewService(webOperationsRepo{}, metrics, webLogSource{}, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	diagnosticsService, err := appdiag.NewService(webDiagResolver{}, webTLSProbe{}, webDKIMInspector{}, webRecipientRouter{}, appdiag.Options{Domain: "example.com", Hostname: "mail.example.com", DKIMSelector: "mail", DKIMPrivateKeyFile: "/test/dkim.pem", SMTPPort: 25, HTTPSHost: "mail.example.com", HTTPSPort: 443, HTTPSIsTLS: true})
	if err != nil {
		t.Fatal(err)
	}
	statusService, err := appdelivery.NewStatusService(webStatusRepo{})
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(Config{ListenAddress: ":0", PublicOrigin: "https://mail.example.com", Domain: "example.com", MetricsToken: "0123456789abcdefghijklmnop", ReadHeaderTimeout: time.Second, ReadTimeout: time.Second, WriteTimeout: time.Second, IdleTimeout: time.Second, MaxMessageBytes: 25 << 20, Brand: brand, DefaultZone: time.UTC}, Dependencies{Auth: authService, Mailbox: mailboxService, Submission: submissionService, Identity: identityService, MFA: mfaService, Operations: operationsService, Diagnostics: diagnosticsService, Credentials: credentialGate, Statuses: statusService, Metrics: metrics, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return server, server.routes()
}

func TestClientIPTrustsOnlyConfiguredProxyAndWalksTrustedChain(t *testing.T) {
	server, _ := newWebTestServer(t)
	server.cfg.TrustedProxyCIDRs = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	req := httptest.NewRequest(http.MethodGet, "https://mail.example.com/login", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("X-Forwarded-For", "198.51.100.99, 203.0.113.7")
	if got := server.clientIP(req); got != "203.0.113.7" {
		t.Fatalf("clientIP=%q", got)
	}

	// When the XFF chain also contains another explicitly trusted proxy, walk
	// through it to the first untrusted client hop.
	req.Header.Set("X-Forwarded-For", "198.51.100.99, 127.0.0.2")
	if got := server.clientIP(req); got != "198.51.100.99" {
		t.Fatalf("multi-proxy clientIP=%q", got)
	}

	// A proxy that adds its own header line leaves the client's in front.
	req.Header["X-Forwarded-For"] = []string{"198.51.100.99", "203.0.113.7"}
	if got := server.clientIP(req); got != "203.0.113.7" {
		t.Fatalf("separate header lines: clientIP=%q", got)
	}
	// What the client wrote before an unreadable hop is not evidence.
	req.Header.Set("X-Forwarded-For", "198.51.100.99, unknown, 127.0.0.2")
	if got := server.clientIP(req); got != "127.0.0.2" {
		t.Fatalf("beyond an unreadable hop: clientIP=%q", got)
	}

	req.RemoteAddr = "198.51.100.10:12345"
	if got := server.clientIP(req); got != "198.51.100.10" {
		t.Fatalf("untrusted proxy header was accepted: %q", got)
	}
}

func TestLoginAndMailboxFlow(t *testing.T) {
	t.Parallel()
	_, handler := newWebTestServer(t)
	login := httptest.NewRecorder()
	handler.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "https://mail.example.com/login", nil))
	if login.Code != http.StatusOK {
		t.Fatalf("login status=%d", login.Code)
	}
	var csrf *http.Cookie
	for _, c := range login.Result().Cookies() {
		if c.Name == csrfCookieName {
			csrf = c
		}
	}
	if csrf == nil || csrf.Value == "" {
		t.Fatal("csrf cookie missing")
	}

	form := url.Values{"username": {"alice"}, "password": {"secret-password"}, "csrf_token": {csrf.Value}, "next": {"/mail/inbox"}}
	req := httptest.NewRequest(http.MethodPost, "https://mail.example.com/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://mail.example.com")
	req.AddCookie(csrf)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("login post status=%d body=%s", response.Code, response.Body.String())
	}
	var session *http.Cookie
	for _, c := range response.Result().Cookies() {
		if c.Name == sessionCookieName {
			session = c
		}
	}
	if session == nil || session.Value == "" {
		t.Fatal("session cookie missing")
	}

	inboxReq := httptest.NewRequest(http.MethodGet, "https://mail.example.com/mail/inbox", nil)
	inboxReq.AddCookie(session)
	inboxReq.AddCookie(csrf)
	inbox := httptest.NewRecorder()
	handler.ServeHTTP(inbox, inboxReq)
	if inbox.Code != http.StatusOK {
		t.Fatalf("inbox status=%d body=%s", inbox.Code, inbox.Body.String())
	}
	if !strings.Contains(inbox.Body.String(), "Hello") || !strings.Contains(inbox.Body.String(), "Alice") {
		t.Fatalf("unexpected inbox html: %s", inbox.Body.String())
	}
}

func TestLoginRejectsMissingCSRF(t *testing.T) {
	t.Parallel()
	_, handler := newWebTestServer(t)
	form := url.Values{"username": {"alice"}, "password": {"secret-password"}}
	req := httptest.NewRequest(http.MethodPost, "https://mail.example.com/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusForbidden {
		t.Fatalf("status=%d", response.Code)
	}
}

func TestHTMLMessageIsSandboxedAndBlocksRemoteResources(t *testing.T) {
	t.Parallel()
	server, handler := newWebTestServer(t)
	login, err := server.auth.Login(context.Background(), "alice", "secret-password", "", "test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://mail.example.com/messages/11111111-1111-4111-8111-111111111111/html", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: login.SessionToken})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d", response.Code)
	}
	policy := response.Header().Get("Content-Security-Policy")
	if !strings.Contains(policy, "sandbox") || !strings.Contains(policy, "img-src data:;") {
		t.Fatalf("unsafe CSP: %q", policy)
	}
	body := response.Body.String()
	if strings.Contains(strings.ToLower(body), "http-equiv") || strings.Contains(strings.ToLower(body), "<base") {
		t.Fatalf("navigation metadata was not removed: %s", body)
	}
	if !strings.Contains(body, "tracker.invalid/pixel") {
		t.Fatal("expected non-executing original HTML content to remain")
	}
	if !strings.HasPrefix(body, `<!doctype html><html dir="auto"><head><style>`+messageBaseCSS+`</style></head><body>`) || !strings.HasSuffix(body, "</body></html>") {
		t.Fatalf("message HTML is not a direction-neutral document: %s", body)
	}
}

func TestHTMLIsolationKeepsSenderDirection(t *testing.T) {
	cases := []struct{ in, want string }{
		{`<p>hi</p>`, `<!doctype html><html dir="auto"><body><p>hi</p></body></html>`},
		{`<html dir="rtl" lang="fa"><body><p>سلام</p></body></html>`, `<!doctype html><html dir="rtl" lang="fa"><body><p>سلام</p></body></html>`},
		{`<html dir="ltr"><body dir="RTL"><p>x</p>`, `<!doctype html><html dir="rtl"><body><p>x</p></body></html>`},
		{`<html dir="sideways" lang="x&quot;y"><p>x</p>`, `<!doctype html><html dir="auto"><body><p>x</p></body></html>`},
	}
	for _, tc := range cases {
		out := isolateMessageHTML(tc.in, nil).document("")
		if out != tc.want {
			t.Errorf("isolate(%q) = %q, want %q", tc.in, out, tc.want)
		}
		if again := isolateMessageHTML(out, nil).document(""); again != out {
			t.Errorf("not idempotent: %q then %q", out, again)
		}
	}
}

// Elements that hide their content must not hide the message: an empty one
// written the XML way ends at once, and embed and frame never have an end tag.
func TestHTMLIsolationKeepsTheMessageAfterEmptyElements(t *testing.T) {
	const message = `<p>Hello</p><img src="cid:logo@x">`
	for _, tc := range []struct{ before, want string }{
		{`<head><title/></head>`, ""},
		{`<head><style/></head>`, "<style></style>"},
		{`<head><script src="x"/></head>`, ""},
		{`<iframe src="x"/>`, ""},
		{`<textarea/>`, ""},
		{`<svg><title/><path/></svg>`, ""},
		{`<svg/>`, ""},
		{`<embed src="x">`, ""},
		{`<frame src="x">`, ""},
	} {
		in := tc.before + message
		resolve := func(string) (string, bool) { return "data:image/png;base64,AAAA", true }
		want := tc.want + `<p>Hello</p><img src="data:image/png;base64,AAAA">`
		if got := isolateMessageHTML(in, resolve).body; got != want {
			t.Errorf("isolate(%q) = %q, want %q", in, got, want)
		}
		if !inlineContentIDs(in)["logo@x"] {
			t.Errorf("inline image of %q was not found", in)
		}
	}
}

func TestHTMLIsolationEmbedsOnlyResolvedInlineImages(t *testing.T) {
	resolve := func(id string) (string, bool) {
		if id == "logo@x" {
			return "data:image/png;base64,AAAA", true
		}
		return "", false
	}
	out := isolateMessageHTML(`<img src="cid:logo%40x"><img src="cid:missing@x"><img src="data:image/svg+xml,<svg/>"><img src="data:image/gif;base64,R0lG"><img src="https://tracker.invalid/p.gif">`, resolve).document("")
	assertIsolated(t, out)
	for _, want := range []string{`<img src="data:image/png;base64,AAAA">`, `<img src="data:image/gif;base64,R0lG">`, `<img src="https://tracker.invalid/p.gif">`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	for _, banned := range []string{"cid:", "svg"} {
		if strings.Contains(out, banned) {
			t.Errorf("kept %q in %q", banned, out)
		}
	}
}

func TestReplyAddressPrefersReplyTo(t *testing.T) {
	t.Parallel()
	message := mailbox.MessageDetail{
		ReplyTo:        "Help Desk <replies@example.net>",
		From:           "Sender <sender@example.net>",
		EnvelopeSender: "bounce@example.net",
	}
	if got := replyAddress(message); got != "Help Desk <replies@example.net>" {
		t.Fatalf("replyAddress()=%q", got)
	}
}

func TestPopulateReplyAllUsesReplyToAndExcludesOwnAddresses(t *testing.T) {
	t.Parallel()
	data := composePageData{
		chrome: chrome{Zone: time.UTC},
		From:   "alice@example.com",
		Senders: []submission.SenderIdentity{
			{Address: "alice@example.com", Default: true},
			{Address: "support@example.com"},
		},
	}
	message := mailbox.MessageDetail{
		ReplyTo:           "Team <reply@example.net>",
		From:              "Sender <sender@example.net>",
		EnvelopeRecipient: "support+ticket@example.com",
		Subject:           "Question",
		InternetMessageID: "<question@example.net>",
		Recipients: []mailbox.Recipient{
			{Type: "to", Address: "support+ticket@example.com"},
			{Type: "to", Address: "other@example.net"},
			{Type: "cc", Address: "reply@example.net"},
			{Type: "cc", Address: "alice@example.com"},
		},
	}
	populateReplyAll(&data, message)
	if data.From != "support@example.com" {
		t.Fatalf("From=%q", data.From)
	}
	if data.To != "Team <reply@example.net>" {
		t.Fatalf("To=%q", data.To)
	}
	if data.CC != "other@example.net" {
		t.Fatalf("CC=%q", data.CC)
	}
}

func TestAdminRequiresAdministratorRole(t *testing.T) {
	t.Parallel()
	_, handler := newWebTestServer(t)
	// Login as the regular test account.
	login := httptest.NewRecorder()
	handler.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "https://mail.example.com/login", nil))
	var csrf *http.Cookie
	for _, c := range login.Result().Cookies() {
		if c.Name == csrfCookieName {
			csrf = c
		}
	}
	form := url.Values{"username": {"alice"}, "password": {"secret-password"}, "csrf_token": {csrf.Value}}
	req := httptest.NewRequest(http.MethodPost, "https://mail.example.com/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://mail.example.com")
	req.AddCookie(csrf)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	var session *http.Cookie
	for _, c := range response.Result().Cookies() {
		if c.Name == sessionCookieName {
			session = c
		}
	}
	adminReq := httptest.NewRequest(http.MethodGet, "https://mail.example.com/admin", nil)
	adminReq.AddCookie(session)
	admin := httptest.NewRecorder()
	handler.ServeHTTP(admin, adminReq)
	if admin.Code != http.StatusForbidden {
		t.Fatalf("status=%d body=%s", admin.Code, admin.Body.String())
	}
}

func TestMetricsRequiresBearerToken(t *testing.T) {
	t.Parallel()
	_, handler := newWebTestServer(t)
	unauthorized := httptest.NewRecorder()
	handler.ServeHTTP(unauthorized, httptest.NewRequest(http.MethodGet, "https://mail.example.com/metrics", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized status=%d", unauthorized.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "https://mail.example.com/metrics", nil)
	req.Header.Set("Authorization", "Bearer 0123456789abcdefghijklmnop")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("metrics status=%d body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), "postlane_http_requests_total") {
		t.Fatalf("metrics body=%s", response.Body.String())
	}
}

func TestHealthAndReadiness(t *testing.T) {
	t.Parallel()
	_, handler := newWebTestServer(t)
	for _, path := range []string{"/healthz", "/readyz"} {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://mail.example.com"+path, nil))
		if response.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", path, response.Code, response.Body.String())
		}
	}
}

func TestSecurityHeadersHardenDynamicResponses(t *testing.T) {
	t.Parallel()
	_, handler := newWebTestServer(t)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://mail.example.com/login", nil))
	if got := response.Header().Get("Strict-Transport-Security"); got == "" {
		t.Fatal("missing HSTS on HTTPS deployment")
	}
	if got := response.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options=%q", got)
	}
	if got := response.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Fatalf("Cache-Control=%q", got)
	}
	if got := response.Header().Get("Cross-Origin-Opener-Policy"); got != "same-origin" {
		t.Fatalf("COOP=%q", got)
	}
}

func TestHTMLIsolationDoesNotSynthesizeMetadataAcrossRemoval(t *testing.T) {
	out := isolateMessageHTML("<<metA>metA>", nil).document("")
	assertIsolated(t, out)
	if strings.Contains(out, "<metA>") {
		t.Fatalf("text re-formed a tag: %q", out)
	}
}

func TestHTMLIsolationRewritesLinksAndDropsActiveContent(t *testing.T) {
	out := isolateMessageHTML(`<p style="color:red" onclick="x()">Hi <a href="https://example.com/a?b=1&c=2" target="_top">link</a>`+
		`<a href="javascript:alert(1)">bad</a></p><script>alert(1)</script><iframe src="//evil"></iframe>`+
		`<style>td>p{margin:0}</style>`, nil).document("")
	assertIsolated(t, out)
	for _, want := range []string{`style="color:red"`, `href="https://example.com/a?b=1&amp;c=2"`, `target="_blank" rel="noopener noreferrer nofollow"`, "td>p{margin:0}", "Hi "} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lost %q: %q", want, out)
		}
	}
	for _, banned := range []string{"alert(1)", "evil", "onclick", "javascript:"} {
		if strings.Contains(out, banned) {
			t.Fatalf("output kept %q: %q", banned, out)
		}
	}
}

func TestHTMLMessageRemainsFrameableOnlySameOrigin(t *testing.T) {
	t.Parallel()
	server, handler := newWebTestServer(t)
	login, err := server.auth.Login(context.Background(), "alice", "secret-password", "", "test", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://mail.example.com/messages/11111111-1111-4111-8111-111111111111/html", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: login.SessionToken})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if got := response.Header().Get("X-Frame-Options"); got != "SAMEORIGIN" {
		t.Fatalf("X-Frame-Options=%q", got)
	}
}

func TestBrandAssetsAreServedAndVersioned(t *testing.T) {
	t.Parallel()
	brand := testBrand
	brand.Name = "Acme Mail"
	brand.Accent, brand.AccentForeground = "#2563eb", "#ffffff"
	brand.LoginNotice = "Call IT"
	brand.Logo = &BrandAsset{Data: []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`), ContentType: "image/svg+xml"}
	_, server := newWebTestServerBranded(t, brand)

	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		server.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://mail.example.com"+path, nil))
		return rec
	}
	login := get("/login")
	body := login.Body.String()
	for _, want := range []string{"Acme Mail", "Call IT", `href="/assets/brand/favicon?v=`, `src="/assets/brand/logo?v=`, `href="/assets/theme.css?v=`} {
		if !strings.Contains(body, want) {
			t.Errorf("login page missing %q", want)
		}
	}
	if css := get("/assets/theme.css"); css.Code != http.StatusOK || !strings.Contains(css.Body.String(), "--accent:#2563eb") || !strings.HasPrefix(css.Header().Get("Content-Type"), "text/css") {
		t.Errorf("theme.css = %d %q %q", css.Code, css.Header().Get("Content-Type"), css.Body.String())
	}
	logo := get("/assets/brand/logo")
	if logo.Code != http.StatusOK || logo.Header().Get("Content-Type") != "image/svg+xml" || !strings.Contains(logo.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("logo = %d %q csp=%q", logo.Code, logo.Header().Get("Content-Type"), logo.Header().Get("Content-Security-Policy"))
	}
	if ico := get("/favicon.ico"); ico.Code != http.StatusOK {
		t.Errorf("favicon.ico = %d", ico.Code)
	}
}

func TestBrandLogoRouteAbsentWithoutLogo(t *testing.T) {
	t.Parallel()
	rec := httptest.NewRecorder()
	_, handler := newWebTestServerBranded(t, testBrand)
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://mail.example.com/assets/brand/logo", nil))
	if rec.Code == http.StatusOK {
		t.Fatalf("logo served without configuration: %d", rec.Code)
	}
}

func TestListedAttachmentsOmitsInlineImagesShownInHTML(t *testing.T) {
	detail := mailbox.MessageDetail{
		HTMLBody: `<p><img src="CID:Logo@x"></p>`,
		Attachments: []mailbox.AttachmentMeta{
			{ID: "1", ContentID: "logo@x", ContentType: "image/png", SizeBytes: 10},
			{ID: "2", ContentID: "unused@x", ContentType: "image/png", SizeBytes: 10},
			{ID: "3", Filename: "report.pdf", ContentType: "application/pdf", SizeBytes: 10},
		},
	}
	listed := listedAttachments(detail)
	if len(listed) != 2 || listed[0].ID != "2" || listed[1].ID != "3" {
		t.Fatalf("listed = %#v", listed)
	}
}

func TestSafeRelativeRefusesEveryOffOriginForm(t *testing.T) {
	for _, value := range []string{
		"//evil.example", "/\t/evil.example", "/\n/evil.example", "/\\evil.example", "\\\\evil.example",
		"https://evil.example", "javascript:alert(1)", "/%09", "evil", "",
	} {
		want := "/mail/inbox"
		if value == "/%09" {
			want = "/%09" // percent-encoded bytes are path data, not URL syntax
		}
		if got := safeRelative(value, "/mail/inbox"); got != want {
			t.Errorf("safeRelative(%q) = %q", value, got)
		}
	}
	if got := safeRelative("/mail/archive?page=2", "/"); got != "/mail/archive?page=2" {
		t.Errorf("same-origin path refused: %q", got)
	}
}
