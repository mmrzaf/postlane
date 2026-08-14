package httpweb

import (
	"errors"
	"net/http"
	"strings"
	"time"

	appauth "postlane/internal/application/auth"
)

type loginPageData struct {
	Title  string
	Domain string
	CSRF   string
	Next   string
	Error  string
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		if _, err := s.auth.Session(r.Context(), cookie.Value); err == nil {
			http.Redirect(w, r, "/mail/inbox", http.StatusSeeOther)
			return
		}
	}
	next := safeRelative(r.URL.Query().Get("next"), "/mail/inbox")
	s.render(w, http.StatusOK, "login", loginPageData{
		Title: "Sign in", Domain: s.cfg.Domain, CSRF: s.ensureCSRFCookie(w, r), Next: next,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.Form.Get("username"))
	password := r.Form.Get("password")
	next := safeRelative(r.Form.Get("next"), "/mail/inbox")

	clientIP := s.clientIP(r)
	credentialKey := clientIP + "|" + strings.ToLower(username)
	if err := s.credentials.Allow(credentialKey); err != nil {
		s.metric("login_rate_limited_total")
		s.render(w, http.StatusTooManyRequests, "login", loginPageData{
			Title: "Sign in", Domain: s.cfg.Domain, CSRF: s.ensureCSRFCookie(w, r), Next: next,
			Error: "Too many sign-in attempts. Try again later.",
		})
		return
	}

	result, err := s.auth.Login(r.Context(), username, password, r.UserAgent(), clientIP)
	if err != nil {
		if errors.Is(err, appauth.ErrInvalidCredentials) {
			s.metric("login_failure_total")
			blocked := s.credentials.RecordFailure(credentialKey)
			status := http.StatusUnauthorized
			message := "The username or password is incorrect."
			if blocked {
				status = http.StatusTooManyRequests
				message = "Too many sign-in attempts. Try again later."
			}
			s.render(w, status, "login", loginPageData{
				Title: "Sign in", Domain: s.cfg.Domain, CSRF: s.ensureCSRFCookie(w, r), Next: next, Error: message,
			})
			return
		}
		s.metric("login_error_total")
		s.logger.Error("login failed", "error", err, "username", username)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	s.credentials.RecordSuccess(credentialKey)
	s.metric("login_success_total")

	maxAge := int(time.Until(result.ExpiresAt).Seconds())
	if maxAge < 60 {
		maxAge = 60
	}
	s.setSessionCookie(w, result.SessionToken, maxAge)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		if err := s.auth.Logout(r.Context(), cookie.Value); err != nil {
			s.logger.Warn("session revoke failed", "error", err)
		}
	}
	s.clearSessionCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func safeRelative(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsAny(value, "\r\n") {
		return fallback
	}
	return value
}
