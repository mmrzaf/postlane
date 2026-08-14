package httpweb

import (
	"context"
	"crypto/subtle"
	"net/http"
	"strings"
	"time"

	"postlane/internal/platform/observability"
)

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.operations.Ready(ctx); err != nil {
		s.logger.Warn("readiness check failed", "component", "health", "error", err)
		http.Error(w, "not ready", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte("ready\n"))
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(s.cfg.MetricsToken) == "" {
		http.NotFound(w, r)
		return
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	provided := ""
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		provided = strings.TrimSpace(auth[7:])
	}
	if len(provided) != len(s.cfg.MetricsToken) || subtle.ConstantTimeCompare([]byte(provided), []byte(s.cfg.MetricsToken)) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="postlane metrics"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	summary, err := s.operations.Summary(ctx)
	if err != nil {
		http.Error(w, "metrics unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := observability.WritePrometheus(w, "postlane", s.operations.RuntimeCounters(), summary.GaugeMetrics()); err != nil {
		s.logger.Warn("write metrics response", "error", err)
	}
}

func (s *Server) metric(name string) {
	if s.metrics != nil {
		s.metrics.Inc(name)
	}
}

func (s *Server) instrument(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.metric("http_requests_total")
		next.ServeHTTP(w, r)
	})
}
