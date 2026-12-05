package httpweb

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	appauth "postlane/internal/application/auth"
	appdelivery "postlane/internal/application/delivery"
)

const apiTestSecret = "s3cretvalue0123456789abcdefghijkl"
const apiTestToken = "plk_00112233445566ff_" + apiTestSecret

type apiAppCreds struct{}

func (apiAppCreds) Create(context.Context, string, string, string, []byte, time.Time) (appauth.AppCredential, error) {
	return appauth.AppCredential{}, nil
}
func (apiAppCreds) FindActive(_ context.Context, keyID string) (appauth.AppCredentialRecord, error) {
	if keyID != "00112233445566ff" {
		return appauth.AppCredentialRecord{}, appauth.ErrAppCredentialNotFound
	}
	digest := sha256.Sum256([]byte(apiTestSecret))
	return appauth.AppCredentialRecord{ID: "cred-1", AccountID: "app-1", Username: "billing", SecretHash: digest[:]}, nil
}
func (apiAppCreds) MarkUsed(context.Context, string, time.Time) error       { return nil }
func (apiAppCreds) Revoke(context.Context, string, string, time.Time) error { return nil }
func (apiAppCreds) List(context.Context, string) ([]appauth.AppCredential, error) {
	return nil, nil
}

type apiStatusRepo struct{}

func (apiStatusRepo) MessageStatus(_ context.Context, accountID, trace string) (appdelivery.MessageStatus, error) {
	if accountID != "app-1" || trace != "sub_known" {
		return appdelivery.MessageStatus{}, appdelivery.ErrMessageNotFound
	}
	next := time.Date(2026, 8, 14, 12, 1, 0, 0, time.UTC)
	return appdelivery.MessageStatus{
		TraceID: trace, SubmittedAt: time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC),
		Recipients: []appdelivery.RecipientStatus{
			{Address: "customer@example.net", State: appdelivery.StateDeferred, Attempts: 1, LastSMTPCode: 451, LastResponse: "try later", NextAttemptAt: &next},
			{Address: "ops@example.com", State: appdelivery.StateDeliveredLocally},
		},
	}, nil
}

func (r apiStatusRepo) MessageStatusByMessageID(ctx context.Context, accountID, messageID string) (appdelivery.MessageStatus, error) {
	if messageID != "<otp-7731@example.com>" {
		return appdelivery.MessageStatus{}, appdelivery.ErrMessageNotFound
	}
	return r.MessageStatus(ctx, accountID, "sub_known")
}

func apiRequest(handler http.Handler, path, authorization string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "https://mail.example.com"+path, nil)
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestMessageStatusAPI(t *testing.T) {
	server, handler := newWebTestServer(t)
	server.auth.WithAppCredentials(apiAppCreds{})
	statuses, err := appdelivery.NewStatusService(apiStatusRepo{})
	if err != nil {
		t.Fatal(err)
	}
	server.statuses = statuses

	t.Run("returns delivery state with honest names", func(t *testing.T) {
		rec := apiRequest(handler, "/api/v1/messages/sub_known", "Bearer "+apiTestToken)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Fatalf("Cache-Control = %q", got)
		}
		var body apiMessageStatus
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.TraceID != "sub_known" || len(body.Recipients) != 2 || body.Recipients[0].State != "deferred" || body.Recipients[0].LastSMTPCode != 451 || body.Recipients[1].State != "delivered_locally" {
			t.Fatalf("body = %+v", body)
		}
	})
	t.Run("looks a message up by the Message-ID the backend set", func(t *testing.T) {
		for _, id := range []string{"%3Cotp-7731%40example.com%3E", "otp-7731%40example.com"} {
			rec := apiRequest(handler, "/api/v1/messages?message_id="+id, "Bearer "+apiTestToken)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"trace_id":"sub_known"`) {
				t.Fatalf("message_id=%s: status=%d body=%s", id, rec.Code, rec.Body.String())
			}
		}
		if rec := apiRequest(handler, "/api/v1/messages?message_id=nope%40example.com", "Bearer "+apiTestToken); rec.Code != http.StatusNotFound {
			t.Fatalf("unknown message-id status = %d", rec.Code)
		}
		if rec := apiRequest(handler, "/api/v1/messages", "Bearer "+apiTestToken); rec.Code != http.StatusNotFound {
			t.Fatalf("missing message_id status = %d", rec.Code)
		}
	})
	t.Run("polling does not consume the sign-in budget", func(t *testing.T) {
		for i := 0; i < 300; i++ {
			if rec := apiRequest(handler, "/api/v1/messages/sub_known", "Bearer "+apiTestToken); rec.Code != http.StatusOK {
				t.Fatalf("poll %d: status = %d", i, rec.Code)
			}
		}
		req := httptest.NewRequest(http.MethodGet, "https://mail.example.com/login", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login page after polling: status = %d", rec.Code)
		}
		ip := server.clientIP(req)
		for i := 0; i < 5; i++ {
			if err := server.credentials.Allow(ip, ip+"|alice"); err != nil {
				t.Fatalf("sign-in budget was consumed by the API: %v", err)
			}
		}
	})
	t.Run("requires a valid application credential", func(t *testing.T) {
		for name, header := range map[string]string{
			"missing":      "",
			"wrong scheme": "Basic " + apiTestToken,
			"bad secret":   "Bearer " + apiTestToken + "x",
			"unknown key":  "Bearer plk_ffffffffffffffff_" + apiTestSecret,
			"not a token":  "Bearer hunter2",
		} {
			rec := apiRequest(handler, "/api/v1/messages/sub_known", header)
			if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") == "" {
				t.Fatalf("%s: status = %d", name, rec.Code)
			}
			if strings.Contains(rec.Body.String(), "customer@example.net") {
				t.Fatalf("%s: leaked message data", name)
			}
		}
	})
	t.Run("does not reveal other accounts' messages", func(t *testing.T) {
		rec := apiRequest(handler, "/api/v1/messages/sub_someone_elses", "Bearer "+apiTestToken)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d", rec.Code)
		}
	})
	t.Run("a webmail session cookie is not an API credential", func(t *testing.T) {
		login, err := server.auth.Login(context.Background(), "alice", "secret-password", "", "test", "127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "https://mail.example.com/api/v1/messages/sub_known", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: login.SessionToken})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d", rec.Code)
		}
	})
	t.Run("repeated bad tokens block that IP from the API only", func(t *testing.T) {
		var last int
		for i := 0; i < 25; i++ {
			last = apiRequest(handler, "/api/v1/messages/sub_known", "Bearer plk_ffffffffffffffff_"+apiTestSecret).Code
		}
		if last != http.StatusTooManyRequests {
			t.Fatalf("status after repeated failures = %d, want 429", last)
		}
		if rec := apiRequest(handler, "/api/v1/messages/sub_known", "Bearer "+apiTestToken); rec.Code != http.StatusTooManyRequests {
			t.Fatalf("blocked IP still served: %d", rec.Code)
		}
		req := httptest.NewRequest(http.MethodGet, "https://mail.example.com/login", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("login page for blocked API client: %d", rec.Code)
		}
	})
}
