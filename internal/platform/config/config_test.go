package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func cleanConfigEnv(t *testing.T) {
	t.Helper()
	for _, entry := range os.Environ() {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if key == "DATABASE_URL" || strings.HasPrefix(key, "POSTLANE_") {
			t.Setenv(key, "")
		}
	}
}

func TestLoad(t *testing.T) {
	cleanConfigEnv(t)
	t.Setenv("POSTLANE_DOMAIN", "Example.COM")
	t.Setenv("POSTLANE_HOSTNAME", "mail.example.com")
	t.Setenv("DATABASE_URL", "postgres://example")
	t.Setenv("POSTLANE_LOG_FORMAT", "text")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if cfg.Mail.Domain != "example.com" {
		t.Fatalf("Domain = %q", cfg.Mail.Domain)
	}
	if cfg.Mail.MaxMessageBytes != 25*1024*1024 {
		t.Fatalf("MaxMessageBytes = %d", cfg.Mail.MaxMessageBytes)
	}
	if cfg.SMTP.Inbound.ListenAddress != ":2525" {
		t.Fatalf("SMTP listen address = %q", cfg.SMTP.Inbound.ListenAddress)
	}
	if cfg.SMTP.Inbound.MaxRecipients != 100 {
		t.Fatalf("SMTP max recipients = %d", cfg.SMTP.Inbound.MaxRecipients)
	}
	if cfg.Outbound.Mode != "direct" || cfg.Outbound.MaxAttempts != 30 || cfg.Outbound.MaxAge != 5*24*time.Hour {
		t.Fatalf("outbound defaults = mode=%q attempts=%d age=%s", cfg.Outbound.Mode, cfg.Outbound.MaxAttempts, cfg.Outbound.MaxAge)
	}
	if cfg.SMTP.Submission.Enabled {
		t.Fatal("submission should be disabled by default until TLS is configured")
	}
	if cfg.DKIM.Selector != "mail" {
		t.Fatalf("DKIM selector = %q", cfg.DKIM.Selector)
	}
	if cfg.HTTP.ListenAddress != ":8080" {
		t.Fatalf("HTTP listen address = %q", cfg.HTTP.ListenAddress)
	}
	if cfg.HTTP.PublicOrigin != "https://mail.example.com" {
		t.Fatalf("HTTP public origin = %q", cfg.HTTP.PublicOrigin)
	}
	if cfg.HTTP.MaxHeaderBytes != 64*1024 {
		t.Fatalf("HTTP MaxHeaderBytes = %d", cfg.HTTP.MaxHeaderBytes)
	}
	if cfg.Operations.RecentLogCapacity != 250 || cfg.Operations.DiagnosticTimeout != 5*time.Second || cfg.Operations.DiagnosticSMTPPort != 25 || cfg.Operations.DiagnosticSubmissionPort != 587 {
		t.Fatalf("operations defaults = %+v", cfg.Operations)
	}
	if !cfg.HTTP.SecureCookies {
		t.Fatal("secure cookies should default to true")
	}
	if cfg.Database.MaxConns != 10 {
		t.Fatalf("MaxConns = %d", cfg.Database.MaxConns)
	}
	if cfg.Password.MemoryKiB != 65536 {
		t.Fatalf("MemoryKiB = %d", cfg.Password.MemoryKiB)
	}
}

func TestLoadCatchAllRequiresAccount(t *testing.T) {
	cleanConfigEnv(t)
	t.Setenv("POSTLANE_DOMAIN", "example.com")
	t.Setenv("POSTLANE_HOSTNAME", "mail.example.com")
	t.Setenv("DATABASE_URL", "postgres://example")
	t.Setenv("POSTLANE_CATCH_ALL_ENABLED", "true")
	t.Setenv("POSTLANE_CATCH_ALL_ACCOUNT", "")

	if _, err := Load(); err == nil {
		t.Fatal("Load() expected catch-all configuration error")
	}
}

func TestLoadRelayRequiresHost(t *testing.T) {
	cleanConfigEnv(t)
	t.Setenv("POSTLANE_DOMAIN", "example.com")
	t.Setenv("POSTLANE_HOSTNAME", "mail.example.com")
	t.Setenv("DATABASE_URL", "postgres://example")
	t.Setenv("POSTLANE_OUTBOUND_MODE", "relay")
	if _, err := Load(); err == nil {
		t.Fatal("Load() expected relay host error")
	}
}

func TestLoadSubmissionRequiresTLS(t *testing.T) {
	cleanConfigEnv(t)
	t.Setenv("POSTLANE_DOMAIN", "example.com")
	t.Setenv("POSTLANE_HOSTNAME", "mail.example.com")
	t.Setenv("DATABASE_URL", "postgres://example")
	t.Setenv("POSTLANE_SUBMISSION_ENABLED", "true")
	if _, err := Load(); err == nil {
		t.Fatal("Load() expected submission TLS error")
	}
}

func TestLoadDKIMRequiresPrivateKeyWhenEnabled(t *testing.T) {
	cleanConfigEnv(t)
	t.Setenv("POSTLANE_DOMAIN", "example.com")
	t.Setenv("POSTLANE_HOSTNAME", "mail.example.com")
	t.Setenv("DATABASE_URL", "postgres://example")
	t.Setenv("POSTLANE_DKIM_ENABLED", "true")
	if _, err := Load(); err == nil {
		t.Fatal("Load() expected DKIM private-key error")
	}
}

func TestLoadDKIMIdentityDoesNotRequireRuntimeConfig(t *testing.T) {
	cleanConfigEnv(t)
	t.Setenv("POSTLANE_DOMAIN", "Example.COM")
	t.Setenv("POSTLANE_DKIM_SELECTOR", "Mail-2026")
	t.Setenv("DATABASE_URL", "")
	t.Setenv("POSTLANE_HOSTNAME", "")

	cfg, err := LoadDKIMIdentity()
	if err != nil {
		t.Fatalf("LoadDKIMIdentity() error = %v", err)
	}
	if cfg.Domain != "example.com" || cfg.Selector != "mail-2026" {
		t.Fatalf("LoadDKIMIdentity() = %+v", cfg)
	}
}

func TestLoadDKIMIdentityRejectsInvalidSelector(t *testing.T) {
	cleanConfigEnv(t)
	t.Setenv("POSTLANE_DOMAIN", "example.com")
	t.Setenv("POSTLANE_DKIM_SELECTOR", "bad_selector")

	if _, err := LoadDKIMIdentity(); err == nil {
		t.Fatal("LoadDKIMIdentity() expected selector validation error")
	}
}

func TestLoadRejectsShortMetricsToken(t *testing.T) {
	cleanConfigEnv(t)
	t.Setenv("POSTLANE_DOMAIN", "example.com")
	t.Setenv("POSTLANE_HOSTNAME", "mail.example.com")
	t.Setenv("DATABASE_URL", "postgres://example")
	t.Setenv("POSTLANE_METRICS_TOKEN", "too-short")
	if _, err := Load(); err == nil {
		t.Fatal("Load() expected metrics-token validation error")
	}
}

func TestLoadDatabaseURLDoesNotRequireRuntimeConfig(t *testing.T) {
	cleanConfigEnv(t)
	t.Setenv("DATABASE_URL", "postgres://postlane:secret@db/postlane")
	t.Setenv("POSTLANE_DOMAIN", "")
	t.Setenv("POSTLANE_HOSTNAME", "")
	got, err := LoadDatabaseURL()
	if err != nil {
		t.Fatal(err)
	}
	if got != "postgres://postlane:secret@db/postlane" {
		t.Fatalf("LoadDatabaseURL()=%q", got)
	}
}

func TestLoadRejectsExcessiveHTTPHeaderLimit(t *testing.T) {
	cleanConfigEnv(t)
	t.Setenv("POSTLANE_DOMAIN", "example.com")
	t.Setenv("POSTLANE_HOSTNAME", "mail.example.com")
	t.Setenv("DATABASE_URL", "postgres://example")
	t.Setenv("POSTLANE_HTTP_MAX_HEADER_BYTES", "2097152")
	if _, err := Load(); err == nil {
		t.Fatal("Load() expected max header bytes validation error")
	}
}
