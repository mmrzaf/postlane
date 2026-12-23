package httpweb

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	domainidentity "postlane/internal/domain/identity"
)

func TestFailedPagesAreStyledAndLeadBack(t *testing.T) {
	t.Parallel()
	c := signInAs(t, domainidentity.RoleAdmin)
	for path, back := range map[string]string{
		"/nowhere":                 "/mail/inbox",
		"/mail/nowhere":            "/mail/inbox",
		"/messages/not-an-id":      "/mail/inbox",
		"/admin/queue/not-a-job":   "/admin/queue",
		"/attachments/not-an-id":   "/mail/inbox",
		"/compose?reply=not-an-id": "/mail/inbox",
	} {
		response := c.get(path)
		body := response.Body.String()
		if response.Code != http.StatusNotFound || !strings.Contains(body, "<h1>Not found</h1>") || !strings.Contains(body, `href="`+back+`"`) {
			t.Errorf("%s: status=%d body=%.200s", path, response.Code, body)
		}
	}
}

func TestExpiredFormSaysWhatToDo(t *testing.T) {
	t.Parallel()
	c := signIn(t)
	c.csrf = "from-an-earlier-sign-in"
	response := c.post("/settings/profile", url.Values{})
	if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), expiredForm) {
		t.Fatalf("status=%d body=%s", response.Code, response.Body)
	}
}

// Probes and scrapers read these; a page would only be noise to them.
func TestMachineEndpointsStayPlain(t *testing.T) {
	t.Parallel()
	_, handler := newWebTestServer(t)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://mail.example.com/metrics", nil))
	if response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), "<html") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body)
	}
}

func TestAdministratorCannotSkipTheirCurrentPassword(t *testing.T) {
	t.Parallel()
	c := signInAs(t, domainidentity.RoleAdmin)
	response := c.post("/admin/accounts/ALICE/password", url.Values{"password": {"a brand new password"}})
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "Settings") {
		t.Fatalf("status=%d body=%s", response.Code, response.Body)
	}
	if page := c.get("/admin/accounts").Body.String(); strings.Contains(page, "/admin/accounts/alice/password") {
		t.Fatal("the accounts page offers a reset of the administrator's own password")
	}
}

func TestSentence(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]string{
		domainidentity.ErrAddressInUse: "Address is assigned to one or more accounts.",
		errors.New("done."):            "Done.",
	} {
		if got := sentence(err); got != want {
			t.Errorf("sentence = %q, want %q", got, want)
		}
	}
}
