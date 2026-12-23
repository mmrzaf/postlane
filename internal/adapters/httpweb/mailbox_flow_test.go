package httpweb

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	domainidentity "postlane/internal/domain/identity"
)

const testMessageID = "11111111-1111-4111-8111-111111111111"

// webClient is a signed-in browser for one test: it carries the session
// cookie and the form token and keeps the cookies the server sets, as a browser would.
type webClient struct {
	t       *testing.T
	server  *Server
	handler http.Handler
	csrf    string
	cookies map[string]*http.Cookie
}

func signIn(t *testing.T) *webClient {
	t.Helper()
	return signInAs(t, domainidentity.RoleUser)
}

func signInAs(t *testing.T, role domainidentity.Role) *webClient {
	t.Helper()
	server, handler := newWebTestServerFor(t, testBrand, role)
	server.cfg.AdminMFAOptional = true
	c := &webClient{t: t, server: server, handler: handler, cookies: map[string]*http.Cookie{}}
	c.get("/login")
	c.csrf = c.cookies[csrfCookieName].Value
	if response := c.post("/login", url.Values{"username": {"alice"}, "password": {"secret-password"}}); response.Code != http.StatusSeeOther {
		t.Fatalf("login status=%d", response.Code)
	}
	c.csrf = formToken(t, c.get("/settings").Body.String())
	return c
}

var formTokenPattern = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

// formToken reads the token a page puts in its forms.
func formToken(t *testing.T, page string) string {
	t.Helper()
	match := formTokenPattern.FindStringSubmatch(page)
	if match == nil {
		t.Fatal("page has no form token")
	}
	return match[1]
}

func (c *webClient) do(req *http.Request) *httptest.ResponseRecorder {
	c.t.Helper()
	for _, cookie := range c.cookies {
		req.AddCookie(cookie)
	}
	response := httptest.NewRecorder()
	c.handler.ServeHTTP(response, req)
	for _, cookie := range response.Result().Cookies() {
		if cookie.MaxAge < 0 {
			delete(c.cookies, cookie.Name)
			continue
		}
		c.cookies[cookie.Name] = cookie
	}
	return response
}

func (c *webClient) get(path string) *httptest.ResponseRecorder {
	return c.do(httptest.NewRequest(http.MethodGet, "https://mail.example.com"+path, nil))
}

func (c *webClient) post(path string, form url.Values) *httptest.ResponseRecorder {
	form.Set("csrf_token", c.csrf)
	req := httptest.NewRequest(http.MethodPost, "https://mail.example.com"+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://mail.example.com")
	return c.do(req)
}

func TestBatchMoveOffersUndoOnce(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	moved := c.post("/mail/batch", url.Values{"action": {"archive"}, "from": {"inbox"}, "id": {testMessageID}, "return_to": {"/mail/inbox"}})
	if moved.Code != http.StatusSeeOther || moved.Header().Get("Location") != "/mail/inbox" {
		t.Fatalf("batch archive status=%d location=%q", moved.Code, moved.Header().Get("Location"))
	}
	flashCookie := c.cookies[flashCookieName]
	if flashCookie == nil || !flashCookie.HttpOnly || !flashCookie.Secure || flashCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("flash cookie = %+v", flashCookie)
	}

	page := c.get("/mail/inbox").Body.String()
	for _, want := range []string{"Moved 1 message to Archive.", `name="action" value="restore"`, `name="from" value="archive"`, `name="id" value="` + testMessageID + `"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("inbox after archive lacks %q", want)
		}
	}
	if again := c.get("/mail/inbox").Body.String(); strings.Contains(again, "Moved 1 message") {
		t.Fatal("the notice showed twice")
	}

	undone := c.post("/mail/batch", url.Values{"action": {"restore"}, "from": {"archive"}, "id": {testMessageID}, "return_to": {"/mail/inbox"}})
	if undone.Code != http.StatusSeeOther {
		t.Fatalf("undo status=%d", undone.Code)
	}
	if page := c.get("/mail/inbox").Body.String(); !strings.Contains(page, "Restored 1 message to Inbox.") {
		t.Fatal("undo did not report where the message went")
	}
}

func TestTamperedFlashIsIgnored(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		"moved:archive:1:not-a-uuid",
		"moved:drafts:1:" + testMessageID,
		"moved:archive:-4:",
		"moved:archive",
		"bogus:archive:1:",
		"moved::1:" + testMessageID,
	} {
		c := signIn(t)
		c.cookies[flashCookieName] = &http.Cookie{Name: flashCookieName, Value: value}
		page := c.get("/mail/inbox")
		if page.Code != http.StatusOK || strings.Contains(page.Body.String(), `class="flash`) {
			t.Fatalf("flash %q: status=%d, rendered a notice", value, page.Code)
		}
	}
}

func TestPermanentDeleteAsksFirst(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	form := url.Values{"action": {"delete"}, "from": {"trash"}, "id": {testMessageID}, "return_to": {"/mail/trash"}}
	confirm := c.post("/mail/batch", form)
	body := confirm.Body.String()
	if confirm.Code != http.StatusOK || !strings.Contains(body, "Delete forever?") || !strings.Contains(body, `name="confirm" value="yes"`) || !strings.Contains(body, testMessageID) {
		t.Fatalf("delete without confirmation: status=%d", confirm.Code)
	}
	form.Set("confirm", "yes")
	if deleted := c.post("/mail/batch", form); deleted.Code != http.StatusSeeOther {
		t.Fatalf("confirmed delete status=%d", deleted.Code)
	}
	if page := c.get("/mail/trash").Body.String(); !strings.Contains(page, "Permanently deleted 1 message.") || strings.Contains(page, "Undo") {
		t.Fatal("permanent delete notice missing or offered Undo")
	}
}

func TestBatchWithoutSelectionExplains(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	for _, action := range []string{"archive", "read", "delete"} {
		response := c.post("/mail/batch", url.Values{"action": {action}, "from": {"inbox"}, "return_to": {"/mail/inbox"}})
		if response.Code != http.StatusSeeOther {
			t.Fatalf("%s with nothing selected: status=%d", action, response.Code)
		}
		if page := c.get("/mail/inbox").Body.String(); !strings.Contains(page, "Select at least one message first.") {
			t.Fatalf("%s with nothing selected gave no explanation", action)
		}
	}
	if response := c.post("/mail/batch", url.Values{"action": {"explode"}, "id": {testMessageID}}); response.Code != http.StatusBadRequest {
		t.Fatalf("unknown action status=%d", response.Code)
	}
}

func TestProfileRefusalKeepsWhatWasTyped(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	refused := c.post("/settings/profile", url.Values{
		"display_name": {"Alice A."}, "time_zone": {"Mars/Olympus"}, "signature": {"Alice"},
		"sender_address": {"alice@example.com"}, "sender_name": {"Alice Desk"},
	})
	body := refused.Body.String()
	if refused.Code != http.StatusBadRequest || !strings.Contains(body, "Choose a time zone") || !strings.Contains(body, `value="Mars/Olympus"`) || !strings.Contains(body, `value="Alice Desk"`) {
		t.Fatalf("invalid zone: status=%d", refused.Code)
	}

	injected := c.post("/settings/profile", url.Values{
		"display_name": {"Alice"}, "time_zone": {"UTC"},
		"sender_address": {"alice@example.com"}, "sender_name": {"Alice\r\nBcc: everyone@example.net"},
	})
	if injected.Code != http.StatusBadRequest || !strings.Contains(injected.Body.String(), "one line") {
		t.Fatalf("header injection through a sender name: status=%d", injected.Code)
	}

	mismatched := c.post("/settings/profile", url.Values{"display_name": {"Alice"}, "sender_address": {"alice@example.com"}})
	if mismatched.Code != http.StatusBadRequest {
		t.Fatalf("sender names without values: status=%d", mismatched.Code)
	}

	saved := c.post("/settings/profile", url.Values{"display_name": {"Alice"}, "time_zone": {"Europe/Berlin"}, "sender_address": {"alice@example.com"}, "sender_name": {""}})
	if saved.Code != http.StatusSeeOther || saved.Header().Get("Location") != "/settings?saved=1" {
		t.Fatalf("valid profile: status=%d location=%q", saved.Code, saved.Header().Get("Location"))
	}
}
