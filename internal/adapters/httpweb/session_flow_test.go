package httpweb

import (
	"bytes"
	"context"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	appauth "postlane/internal/application/auth"
	"postlane/internal/application/mailbox"
	appmfa "postlane/internal/application/mfa"
)

// outageAuthRepo is an auth repository whose database went away.
type outageAuthRepo struct{ webAuthRepo }

func (*outageAuthRepo) FindSessionByTokenHash(context.Context, []byte, time.Time) (appauth.SessionRecord, error) {
	return appauth.SessionRecord{}, errors.New("connection refused")
}

func TestDatabaseOutageDoesNotSignAnyoneOut(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	working := c.server.auth
	outage := &outageAuthRepo{}
	broken, err := appauth.NewService(outage, outage, webPasswordVerifier{}, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c.server.auth = broken
	for _, path := range []string{"/mail/inbox", "/login"} {
		if response := c.get(path); response.Code != http.StatusServiceUnavailable || response.Header().Get("Retry-After") == "" {
			t.Fatalf("%s during the outage: status=%d", path, response.Code)
		}
	}
	c.server.auth = working
	if response := c.get("/mail/inbox"); response.Code != http.StatusOK {
		t.Fatalf("after the outage: status=%d", response.Code)
	}
}

func TestExpiredSessionReturnsOnlyToPagesThatCanBeOpened(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	delete(c.cookies, sessionCookieName)
	if got := c.get("/mail/archive?page=2").Header().Get("Location"); got != "/login?next=%2Fmail%2Farchive%3Fpage%3D2" {
		t.Errorf("page: Location=%q", got)
	}
	if got := c.post("/mail/batch", url.Values{}).Header().Get("Location"); got != "/login?next=%2Fmail%2Finbox" {
		t.Errorf("form action: Location=%q", got)
	}
}

// A form opened long ago, or before a visit from another site, must still work:
// its token belongs to the session, not to a cookie with a life of its own.
func TestFormTokenBelongsToTheSession(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	delete(c.cookies, csrfCookieName)
	if again := formToken(t, c.get("/settings").Body.String()); again != c.csrf {
		t.Fatal("the form token changed within one session")
	}
	form := url.Values{"action": {"archive"}, "from": {"inbox"}, "id": {testMessageID}, "return_to": {"/mail/inbox"}}
	if response := c.post("/mail/batch", form); response.Code != http.StatusSeeOther {
		t.Fatalf("status=%d", response.Code)
	}
	if strings.Contains(c.csrf, c.cookies[sessionCookieName].Value) {
		t.Fatal("the form token reveals the session token")
	}
	other := signIn(t)
	if other.csrf == c.csrf {
		t.Fatal("two sessions share a form token")
	}
	c.csrf = other.csrf
	if response := c.post("/mail/batch", form); response.Code != http.StatusForbidden {
		t.Fatalf("another session's token: status=%d", response.Code)
	}
}

func TestComposeOpenedUnderAnEarlierSignInIsGivenBack(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	message := url.Values{"from": {"alice@example.com"}, "to": {"bob@example.net"}, "subject": {"Quarterly plan"}, "body": {"A long letter"}}
	c.csrf = "token-of-the-earlier-session"
	response := c.post("/compose", message)
	body := response.Body.String()
	if response.Code != http.StatusConflict || !strings.Contains(body, "nothing was sent") || !strings.Contains(body, "Quarterly plan") || !strings.Contains(body, "A long letter") {
		t.Fatalf("status=%d", response.Code)
	}
	c.csrf = formToken(t, body)
	if response := c.post("/compose", message); response.Code != http.StatusSeeOther {
		t.Fatalf("sending it again: status=%d", response.Code)
	}

	// Without proof of the origin a wrong token stays refused.
	message.Set("csrf_token", "wrong")
	req := httptest.NewRequest(http.MethodPost, "https://mail.example.com/compose", strings.NewReader(message.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if response := c.do(req); response.Code != http.StatusForbidden {
		t.Fatalf("no Origin: status=%d", response.Code)
	}
}

// emptyPageRepo holds 51 messages, so page 3 does not exist.
type emptyPageRepo struct{ webMailboxRepo }

func (emptyPageRepo) ListMessages(_ context.Context, _ string, opts mailbox.ListOptions) (mailbox.Page, error) {
	return mailbox.Page{Total: 51, Limit: opts.Limit, Offset: opts.Offset}, nil
}

func TestPagePastTheEndGoesToTheLastPage(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	service, err := mailbox.NewService(emptyPageRepo{})
	if err != nil {
		t.Fatal(err)
	}
	c.server.mailbox = service
	if got := c.get("/mail/inbox?q=plan&page=3").Header().Get("Location"); got != "/mail/inbox?page=2&q=plan" {
		t.Fatalf("Location=%q", got)
	}
}

func TestUnsearchableQueryIsABadRequest(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	for _, query := range []string{"%00", "%FF"} {
		if response := c.get("/mail/inbox?q=a" + query); response.Code != http.StatusBadRequest {
			t.Errorf("q=a%s: status=%d", query, response.Code)
		}
	}
}

func TestWrongSecondFactorCountsAsAFailedAttempt(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	repo := &webMFARepo{record: appmfa.Record{EncryptedSecret: []byte("sealed:0123456789abcdefghij"), Enabled: true}}
	service, err := appmfa.NewService(repo, webMFAProtector{}, c.server.credentials, "Postlane")
	if err != nil {
		t.Fatal(err)
	}
	c.server.mfa = service
	form := url.Values{"current_password": {"secret-password"}, "code": {"not-a-code"}}
	for attempt := 1; attempt < 10; attempt++ {
		if response := c.post("/settings/mfa/disable", form); response.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: status=%d", attempt, response.Code)
		}
	}
	// The limit of the test gate is ten failures.
	if response := c.post("/settings/mfa/disable", form); response.Code != http.StatusTooManyRequests {
		t.Fatalf("last attempt: status=%d", response.Code)
	}
	if !repo.record.Enabled {
		t.Fatal("two-factor authentication was disabled")
	}
}

func TestComposeReadsAttachments(t *testing.T) {
	t.Parallel()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	// A browser sends an untouched file field as a nameless empty file.
	if _, err := form.CreateFormFile("attachments", ""); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"empty.txt": "", "note.txt": "hi"} {
		part, err := form.CreateFormFile("attachments", name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = part.Write([]byte(content))
	}
	_ = form.Close()
	req := httptest.NewRequest(http.MethodPost, "/compose", &body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	if err := req.ParseMultipartForm(1 << 20); err != nil {
		t.Fatal(err)
	}
	attachments, err := readComposeAttachments(req, 2)
	if err != nil || len(attachments) != 2 {
		t.Fatalf("attachments=%+v err=%v", attachments, err)
	}
	if _, err := readComposeAttachments(req, 1); !errors.Is(err, errAttachmentsTooLarge) {
		t.Fatalf("over the limit: err=%v", err)
	}
}

func TestReplyGoesToTheAuthorNotTheBounceAddress(t *testing.T) {
	t.Parallel()
	for from, want := range map[string]string{
		"Doe, Jane <jane@example.net>":   `"Doe, Jane" <jane@example.net>`,
		`"Doe, Jane" <jane@example.net>`: `"Doe, Jane" <jane@example.net>`,
		"علی <ali@example.net>":          "علی <ali@example.net>",
		"unreadable":                     "",
		"":                               "bounce+123@lists.example.net",
	} {
		if got := replyAddress(mailbox.MessageDetail{From: from, EnvelopeSender: "bounce+123@lists.example.net"}); got != want {
			t.Errorf("From %q: reply goes to %q, want %q", from, got, want)
		}
	}
}

func TestAdminNoticeComesFromAFixedList(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	for query, want := range map[string]string{"done=address-saved": "Address saved.", "done=Call+0900+now": "", "ok=Call+0900+now": ""} {
		req := httptest.NewRequest(http.MethodGet, "/admin?"+query, nil)
		if got := c.server.adminBase(req, "Admin", "dashboard").Flash; got != want {
			t.Errorf("%s: notice %q, want %q", query, got, want)
		}
	}
}
