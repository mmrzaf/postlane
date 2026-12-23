package httpweb

import (
	"errors"
	"net/http"
	"strings"
	"time"

	appauth "postlane/internal/application/auth"
	appmfa "postlane/internal/application/mfa"
)

type loginPageData struct {
	Title  string
	Domain string
	CSRF   string
	Next   string
	Error  string
	Notice string
	// NeedCode asks for the authenticator code after the password was accepted.
	NeedCode bool
	Username string
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		_, err := s.auth.Session(r.Context(), cookie.Value)
		if err == nil {
			http.Redirect(w, r, safeRelative(r.URL.Query().Get("next"), "/mail/inbox"), http.StatusSeeOther)
			return
		}
		if !errors.Is(err, appauth.ErrInvalidSession) {
			s.sessionUnavailable(w, r, err)
			return
		}
	}
	next := safeRelative(r.URL.Query().Get("next"), "/mail/inbox")
	data := loginPageData{
		Title: "Sign in", Domain: s.cfg.Domain, CSRF: s.loginCSRF(w, r), Next: next,
	}
	if r.URL.Query().Get("password_changed") == "1" {
		data.Notice = "Password changed. Sign in again with your new password."
	}
	if r.URL.Query().Get("mfa_disabled") == "1" {
		data.Notice = "Two-factor authentication was disabled. Sign in again."
	}
	s.render(w, http.StatusOK, "login", data)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.Form.Get("username"))
	password := r.Form.Get("password")
	secondFactor := strings.TrimSpace(r.Form.Get("second_factor"))
	next := safeRelative(r.Form.Get("next"), "/mail/inbox")

	clientKey := s.clientKey(r)
	credentialKey := clientKey + "|" + strings.ToLower(username)
	if err := s.credentials.Allow(clientKey, credentialKey); err != nil {
		s.metric("login_rate_limited_total")
		s.render(w, http.StatusTooManyRequests, "login", loginPageData{
			Title: "Sign in", Domain: s.cfg.Domain, CSRF: s.loginCSRF(w, r), Next: next,
			Error: "Too many sign-in attempts. Try again later.",
		})
		return
	}

	result, err := s.auth.Login(r.Context(), username, password, secondFactor, r.UserAgent(), s.clientIP(r))
	if err != nil {
		if errors.Is(err, appauth.ErrAuthenticationBusy) {
			s.metric("login_password_capacity_total")
			w.Header().Set("Retry-After", "5")
			s.render(w, http.StatusServiceUnavailable, "login", loginPageData{
				Title: "Sign in", Domain: s.cfg.Domain, CSRF: s.loginCSRF(w, r), Next: next,
				Error: "Sign-in is temporarily busy. Try again in a few seconds.",
			})
			return
		}
		if errors.Is(err, appauth.ErrSecondFactorRequired) {
			s.render(w, http.StatusOK, "login", loginPageData{
				Title: "Sign in", Domain: s.cfg.Domain, CSRF: s.loginCSRF(w, r), Next: next,
				NeedCode: true, Username: username, Notice: "Enter the code from your authenticator app or a recovery code, and your password again.",
			})
			return
		}
		if errors.Is(err, appmfa.ErrTooManyCodes) {
			s.metric("login_failure_total")
			s.logger.Warn("sign-in blocked after wrong authenticator codes; whoever is trying has the password",
				"account", s.auth.AccountName(r.Context(), username), "remote_ip", s.clientIP(r))
			s.render(w, http.StatusTooManyRequests, "login", loginPageData{
				Title: "Sign in", Domain: s.cfg.Domain, CSRF: s.loginCSRF(w, r), Next: next,
				Error: "Too many wrong authenticator codes. Try again in an hour. If this was not you, someone knows your password: change it.",
			})
			return
		}
		if errors.Is(err, appauth.ErrInvalidCredentials) {
			s.metric("login_failure_total")
			s.logger.Warn("sign-in refused", "account", s.auth.AccountName(r.Context(), username), "remote_ip", s.clientIP(r))
			blocked := s.credentials.RecordFailure(credentialKey)
			status := http.StatusUnauthorized
			message := "The username, password, or authenticator code is incorrect."
			if blocked {
				status = http.StatusTooManyRequests
				message = "Too many sign-in attempts. Try again later."
			}
			s.render(w, status, "login", loginPageData{
				Title: "Sign in", Domain: s.cfg.Domain, CSRF: s.loginCSRF(w, r), Next: next, Error: message,
			})
			return
		}
		s.metric("login_error_total")
		s.logger.Error("login failed", "error", err, "account", s.auth.AccountName(r.Context(), username))
		s.errorPage(w, r, http.StatusInternalServerError, "")
		return
	}
	s.credentials.RecordSuccess(credentialKey)
	s.metric("login_success_total")
	s.logger.Info("signed in", "account", result.Account.Username, "remote_ip", s.clientIP(r))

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

// safeRelative accepts only a same-origin path. Browsers drop tab and newline
// characters from URLs and read a backslash as a slash, so "/\t/evil.example"
// or "/\\evil.example" would otherwise become a protocol-relative redirect.
func safeRelative(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" || !strings.HasPrefix(value, "/") {
		return fallback
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return fallback
		}
	}
	if strings.HasPrefix(value, "//") {
		return fallback
	}
	return value
}
