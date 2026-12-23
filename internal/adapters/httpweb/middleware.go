package httpweb

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime/debug"
	"strings"
	"time"

	"postlane/internal/application/abuse"
	appauth "postlane/internal/application/auth"
)

const (
	sessionCookieName = "__Host-postlane_session"
	// csrfCookieName protects only the login form; signed-in forms use a token
	// derived from the session.
	csrfCookieName = "__Host-postlane_csrf"
)

type (
	sessionContextKey   struct{}
	csrfContextKey      struct{}
	staleFormContextKey struct{}
)

func sessionFromContext(ctx context.Context) appauth.SessionRecord {
	value, _ := ctx.Value(sessionContextKey{}).(appauth.SessionRecord)
	return value
}

// csrfFromContext is the token every form of the signed-in request carries.
func csrfFromContext(ctx context.Context) string {
	value, _ := ctx.Value(csrfContextKey{}).(string)
	return value
}

// staleForm reports a form that was opened under an earlier sign-in. Its action
// must not run, but what the user typed can be shown again.
func staleForm(ctx context.Context) bool {
	value, _ := ctx.Value(staleFormContextKey{}).(bool)
	return value
}

// sessionCSRF derives the form token from the session, so it needs no cookie of
// its own that could expire or be replaced while a form is open. The session
// token cannot be recovered from it.
func sessionCSRF(sessionToken string) string {
	mac := hmac.New(sha256.New, []byte(sessionToken))
	mac.Write([]byte("postlane form token"))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookieName)
		if err != nil || cookie.Value == "" {
			s.redirectLogin(w, r)
			return
		}
		session, err := s.auth.Session(r.Context(), cookie.Value)
		if errors.Is(err, appauth.ErrInvalidSession) {
			s.clearSessionCookie(w)
			s.redirectLogin(w, r)
			return
		}
		if err != nil {
			// The session may well be valid: a database outage must not sign
			// everybody out.
			s.sessionUnavailable(w, r, err)
			return
		}
		ctx := context.WithValue(r.Context(), sessionContextKey{}, session)
		ctx = context.WithValue(ctx, csrfContextKey{}, sessionCSRF(cookie.Value))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) sessionUnavailable(w http.ResponseWriter, r *http.Request, err error) {
	s.logger.Error("look up session", "error", err)
	if r.URL.Path == pulsePath {
		// The notice keeps asking, so it recovers with the database.
		w.Header().Set("Refresh", pulseRefresh)
		s.render(w, http.StatusServiceUnavailable, "pulse", pulsePageData{Failed: true})
		return
	}
	w.Header().Set("Retry-After", "5")
	s.errorPage(w, r, http.StatusServiceUnavailable, "")
}

// csrf admits only requests from Postlane's own forms: the token of the session,
// or before sign-in the token in the login cookie.
func (s *Server) csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := int64(1 << 20)
		if r.URL.Path == "/compose" {
			limit = s.cfg.MaxMessageBytes + (2 << 20)
			s.extendTransfer(w, true)
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		if !s.sameOrigin(r) {
			s.errorPage(w, r, http.StatusForbidden, "The request came from another site, so nothing was done.")
			return
		}
		expected := csrfFromContext(r.Context())
		if expected == "" {
			if cookie, err := r.Cookie(csrfCookieName); err == nil {
				expected = cookie.Value
			}
		}
		if expected == "" {
			s.errorPage(w, r, http.StatusForbidden, expiredForm)
			return
		}
		var parseErr error
		if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
			parseErr = r.ParseMultipartForm(1 << 20)
		} else {
			parseErr = r.ParseForm()
		}
		if parseErr != nil {
			s.errorPage(w, r, http.StatusBadRequest, "The form could not be read, or it is larger than this server accepts.")
			return
		}
		token := r.Form.Get("csrf_token")
		if token == "" {
			token = r.Header.Get("X-CSRF-Token")
		}
		if subtle.ConstantTimeCompare([]byte(token), []byte(expected)) != 1 {
			if composes(r) && r.Header.Get("Origin") != "" {
				// Same origin, checked above: the user signed in again while
				// this message was open. Give it back instead of losing it.
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), staleFormContextKey{}, true)))
				return
			}
			s.errorPage(w, r, http.StatusForbidden, expiredForm)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// composes reports a request that carries a message somebody wrote.
func composes(r *http.Request) bool {
	return r.URL.Path == "/compose" || strings.HasPrefix(r.URL.Path, "/messages/") && strings.HasSuffix(r.URL.Path, "/reply")
}

func (s *Server) sameOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	expected, err := url.Parse(s.cfg.PublicOrigin)
	if err != nil {
		return false
	}
	actual, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return strings.EqualFold(actual.Scheme, expected.Scheme) && strings.EqualFold(actual.Host, expected.Host)
}

// loginCSRF returns the login form's token and sets its cookie when needed.
func (s *Server) loginCSRF(w http.ResponseWriter, r *http.Request) string {
	if cookie, err := r.Cookie(csrfCookieName); err == nil && validOpaqueToken(cookie.Value) {
		return cookie.Value
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return ""
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	http.SetCookie(w, &http.Cookie{
		Name: csrfCookieName, Value: token, Path: "/", Secure: true,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 7 * 24 * 60 * 60,
	})
	return token
}

func validOpaqueToken(value string) bool {
	if len(value) < 32 || len(value) > 256 {
		return false
	}
	_, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil
}

func (s *Server) redirectLogin(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == pulsePath {
		// The sign-in page refuses to be framed.
		s.render(w, http.StatusUnauthorized, "pulse", pulsePageData{SignedOut: true})
		return
	}
	next := "/mail/inbox"
	// Only a page can be returned to; the URL of a form action cannot be opened.
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		next = safeRelative(r.URL.RequestURI(), next)
	} else if r.URL.Path == "/compose" {
		next = "/compose"
	} else if composes(r) {
		next = strings.TrimSuffix(r.URL.Path, "/reply")
	}
	http.Redirect(w, r, "/login?next="+url.QueryEscape(next), http.StatusSeeOther)
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: token, Path: "/", Secure: true,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: maxAge,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	s.setSessionCookie(w, "", -1)
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; img-src 'self' data:; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-src 'self'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")

		// Two pages are framed by the webmail itself: message HTML, in a
		// deliberately sandboxed iframe, and the new-mail notice. Everything
		// else is denied framing, including admin pages.
		if r.URL.Path == pulsePath {
			w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'")
			w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		} else if strings.HasPrefix(r.URL.Path, "/messages/") && strings.HasSuffix(r.URL.Path, "/html") {
			w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		} else {
			w.Header().Set("X-Frame-Options", "DENY")
		}

		switch {
		case strings.HasPrefix(r.URL.Path, "/assets/") && (r.URL.Query().Has("v") || strings.HasPrefix(r.URL.Path, fontPath)):
			// The address names the content, so it never needs to be asked for again.
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		case strings.HasPrefix(r.URL.Path, "/assets/"):
			w.Header().Set("Cache-Control", "public, max-age=3600")
		default:
			// Mailbox/admin responses may contain private message or account data.
			// Keep them out of shared caches and browser back/forward disk caches.
			w.Header().Set("Cache-Control", "no-store")
		}

		if strings.HasPrefix(strings.ToLower(s.cfg.PublicOrigin), "https://") {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// extendTransfer gives a message-sized request body or response the transfer
// deadline instead of the server-wide one, which is sized for ordinary pages.
func (s *Server) extendTransfer(w http.ResponseWriter, reading bool) {
	if s.cfg.TransferTimeout <= 0 {
		return
	}
	controller := http.NewResponseController(w)
	deadline := time.Now().Add(s.cfg.TransferTimeout)
	var err error
	if reading {
		err = controller.SetReadDeadline(deadline)
	} else {
		err = controller.SetWriteDeadline(deadline)
	}
	if err != nil && !errors.Is(err, http.ErrNotSupported) {
		s.logger.Warn("extend HTTP transfer deadline", "error", err)
	}
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if recovered := recover(); recovered != nil {
				if recovered == http.ErrAbortHandler {
					panic(recovered)
				}
				s.logger.Error("http handler panic", "panic", recovered, "method", r.Method, "path", r.URL.Path, "stack", string(debug.Stack()))
				s.errorPage(w, r, http.StatusInternalServerError, "")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// clientKey identifies the client for rate limits; clientIP is what a session
// records and shows.
func (s *Server) clientKey(r *http.Request) string {
	client := s.clientIP(r)
	if key := abuse.SourceKey(net.ParseIP(client)); key != "" {
		return key
	}
	return client
}

func (s *Server) clientIP(r *http.Request) string {
	peer := remoteAddress(r.RemoteAddr)
	peerAddr, err := netip.ParseAddr(peer)
	if err != nil {
		return peer
	}
	client := peerAddr.Unmap()
	if !trustedByAnyPrefix(client, s.cfg.TrustedProxyCIDRs) {
		return client.String()
	}

	// Walk the proxy chain from the immediate peer toward the client. The first
	// hop that is not a trusted proxy is the client. A proxy may add its own
	// header line instead of extending the last one, so all lines count, and
	// whatever lies beyond an unreadable hop is the client's own claim.
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		client = addr.Unmap()
		if !trustedByAnyPrefix(client, s.cfg.TrustedProxyCIDRs) {
			break
		}
	}
	return client.String()
}

func trustedByAnyPrefix(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func remoteAddress(value string) string {
	host, _, err := net.SplitHostPort(value)
	if err == nil {
		return host
	}
	return strings.TrimSpace(value)
}

func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session := sessionFromContext(r.Context())
		if session.Account.Role != "admin" {
			s.errorPage(w, r, http.StatusForbidden, "Only administrators can open this page.")
			return
		}
		if s.cfg.AdminMFAOptional {
			next.ServeHTTP(w, r)
			return
		}
		enabled, err := s.mfa.Enabled(r.Context(), session.Account.ID)
		if err != nil {
			s.logger.Error("check administrator MFA", "error", err, "account_id", session.Account.ID)
			s.errorPage(w, r, http.StatusInternalServerError, "")
			return
		}
		if !enabled {
			http.Redirect(w, r, "/settings/security?mfa_required=1", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}
