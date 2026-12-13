package httpweb

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	appauth "postlane/internal/application/auth"
)

const (
	sessionCookieName = "__Host-postlane_session"
	csrfCookieName    = "__Host-postlane_csrf"
)

type sessionContextKey struct{}

func sessionFromContext(ctx context.Context) appauth.SessionRecord {
	value, _ := ctx.Value(sessionContextKey{}).(appauth.SessionRecord)
	return value
}

func (s *Server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookieName)
		if err != nil || cookie.Value == "" {
			s.redirectLogin(w, r)
			return
		}
		session, err := s.auth.Session(r.Context(), cookie.Value)
		if err != nil {
			s.clearSessionCookie(w)
			s.redirectLogin(w, r)
			return
		}
		s.ensureCSRFCookie(w, r)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionContextKey{}, session)))
	})
}

func (s *Server) csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := int64(1 << 20)
		if r.URL.Path == "/compose" {
			limit = s.cfg.MaxMessageBytes + (2 << 20)
			s.extendTransfer(w, true)
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		if !s.sameOrigin(r) {
			http.Error(w, "cross-site request rejected", http.StatusForbidden)
			return
		}
		cookie, err := r.Cookie(csrfCookieName)
		if err != nil || cookie.Value == "" {
			http.Error(w, "invalid csrf token", http.StatusForbidden)
			return
		}
		var parseErr error
		if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
			parseErr = r.ParseMultipartForm(1 << 20)
		} else {
			parseErr = r.ParseForm()
		}
		if parseErr != nil {
			http.Error(w, "invalid or oversized request", http.StatusBadRequest)
			return
		}
		token := r.Form.Get("csrf_token")
		if token == "" {
			token = r.Header.Get("X-CSRF-Token")
		}
		if len(token) != len(cookie.Value) || subtle.ConstantTimeCompare([]byte(token), []byte(cookie.Value)) != 1 {
			http.Error(w, "invalid csrf token", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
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

func (s *Server) ensureCSRFCookie(w http.ResponseWriter, r *http.Request) string {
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
	next := r.URL.RequestURI()
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		next = "/mail/inbox"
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
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; img-src 'self' data:; script-src 'none'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-src 'self'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")

		// Message HTML is rendered inside a deliberately sandboxed same-origin
		// iframe. Everything else is denied framing, including admin pages.
		if strings.HasPrefix(r.URL.Path, "/messages/") && strings.HasSuffix(r.URL.Path, "/html") {
			w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		} else {
			w.Header().Set("X-Frame-Options", "DENY")
		}

		if strings.HasPrefix(r.URL.Path, "/assets/") {
			w.Header().Set("Cache-Control", "public, max-age=3600")
		} else {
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
				s.logger.Error("http handler panic", "panic", recovered, "method", r.Method, "path", r.URL.Path)
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) clientIP(r *http.Request) string {
	peer := remoteAddress(r.RemoteAddr)
	peerAddr, err := netip.ParseAddr(peer)
	if err != nil {
		return peer
	}
	peerAddr = peerAddr.Unmap()
	trusted := false
	for _, prefix := range s.cfg.TrustedProxyCIDRs {
		if prefix.Contains(peerAddr) {
			trusted = true
			break
		}
	}
	if !trusted {
		return peerAddr.String()
	}

	// Walk the proxy chain from the immediate peer toward the client. Every
	// trusted proxy is skipped; the first untrusted valid hop is the client
	// identity we can safely use for authentication throttling. This supports
	// multiple explicitly trusted proxies without trusting a client-supplied
	// left-most value.
	parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		addr, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		if trustedByAnyPrefix(addr, s.cfg.TrustedProxyCIDRs) {
			continue
		}
		return addr.String()
	}
	return peerAddr.String()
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
	host, _, err := netSplitHostPort(value)
	if err == nil {
		return host
	}
	return strings.TrimSpace(value)
}

var netSplitHostPort = func(value string) (string, string, error) {
	host, port, err := net.SplitHostPort(value)
	return host, port, err
}

func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session := sessionFromContext(r.Context())
		if session.Account.Role != "admin" {
			http.Error(w, "administrator access required", http.StatusForbidden)
			return
		}
		if s.cfg.AdminMFAOptional {
			next.ServeHTTP(w, r)
			return
		}
		enabled, err := s.mfa.Enabled(r.Context(), session.Account.ID)
		if err != nil {
			s.logger.Error("check administrator MFA", "error", err, "account_id", session.Account.ID)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		if !enabled {
			http.Redirect(w, r, "/settings?mfa_required=1", http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}
