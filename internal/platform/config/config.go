package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"postlane/internal/domain/addressing"
)

const defaultMaxMessageBytes int64 = 25 * 1024 * 1024

type Config struct {
	Server      ServerConfig
	Mail        MailConfig
	SMTP        SMTPConfig
	Outbound    OutboundConfig
	DKIM        DKIMConfig
	HTTP        HTTPConfig
	Database    DatabaseConfig
	Password    PasswordConfig
	Security    SecurityConfig
	Abuse       AbuseConfig
	Operations  OperationsConfig
	LogLevel    slog.Level
	LogFormat   string
	AutoMigrate bool
}

type SecurityConfig struct {
	SpamThreshold        int
	DeferOnAuthTempError bool
	EnforceDMARC         bool
	DNSBLZones           []string
	DNSBLScore           int
	SPFFailScore         int
	SPFSoftFailScore     int
	DKIMFailScore        int
	DMARCFailScore       int
}

type AbuseConfig struct {
	MaxConcurrentPerIP int
	ConnectionRate     int
	ConnectionWindow   time.Duration
	MessageRate        int
	MessageWindow      time.Duration
	BadRecipientLimit  int
	BadRecipientWindow time.Duration
	BlockDuration      time.Duration

	CredentialAttemptRate   int
	CredentialAttemptWindow time.Duration
	CredentialFailureLimit  int
	CredentialFailureWindow time.Duration
	CredentialBlockDuration time.Duration
}

type OperationsConfig struct {
	MetricsToken             string
	RecentLogCapacity        int
	DiagnosticTimeout        time.Duration
	DiagnosticSMTPPort       int
	DiagnosticSubmissionPort int
}

type ServerConfig struct {
	Hostname string
}

type MailConfig struct {
	Domain          string
	MaxMessageBytes int64
	CatchAll        CatchAllConfig
}

type CatchAllConfig struct {
	Enabled         bool
	AccountUsername string
}

type SMTPConfig struct {
	Inbound    SMTPInboundConfig
	Submission SMTPSubmissionConfig
}

type SMTPInboundConfig struct {
	ListenAddress    string
	MaxConnections   int
	MaxRecipients    int
	IdleTimeout      time.Duration
	CommandTimeout   time.Duration
	DataTimeout      time.Duration
	MaxCommandBytes  int
	MaxDataLineBytes int
	TLS              SMTPTLSConfig
}

type SMTPTLSConfig struct {
	CertFile string
	KeyFile  string
}

type SMTPSubmissionConfig struct {
	Enabled          bool
	ListenAddress    string
	MaxConnections   int
	MaxRecipients    int
	MaxAuthAttempts  int
	IdleTimeout      time.Duration
	CommandTimeout   time.Duration
	DataTimeout      time.Duration
	MaxCommandBytes  int
	MaxDataLineBytes int
	TLS              SMTPTLSConfig
}

type OutboundConfig struct {
	Mode           string
	Concurrency    int
	BatchSize      int
	PollInterval   time.Duration
	Lease          time.Duration
	MaxAttempts    int
	MaxAge         time.Duration
	ConnectTimeout time.Duration
	CommandTimeout time.Duration
	DataTimeout    time.Duration
	Relay          RelayConfig
}

type RelayConfig struct {
	Host       string
	Port       int
	Username   string
	Password   string
	RequireTLS bool
}

type DKIMConfig struct {
	Enabled        bool
	Selector       string
	PrivateKeyFile string
}

// DKIMIdentityConfig is the minimal configuration required for offline key
// generation. Keeping this separate from Config lets operator tooling generate
// keys without requiring PostgreSQL, SMTP, or HTTP configuration.
type DKIMIdentityConfig struct {
	Domain   string
	Selector string
}

// LoadDKIMIdentity reads and validates only the domain identity needed to
// generate a DKIM key and DNS record. It deliberately has no database or
// runtime-service dependencies.
// LoadDatabaseURL reads only the PostgreSQL connection URL for offline
// maintenance commands such as backup/restore. It deliberately avoids
// requiring SMTP, HTTP, or mail-domain configuration.
func LoadDatabaseURL() (string, error) {
	value := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if value == "" {
		return "", errors.New("DATABASE_URL is required")
	}
	return value, nil
}

func LoadDKIMIdentity() (DKIMIdentityConfig, error) {
	domain, err := addressing.NormalizeDomain(os.Getenv("POSTLANE_DOMAIN"))
	if err != nil {
		return DKIMIdentityConfig{}, fmt.Errorf("POSTLANE_DOMAIN: %w", err)
	}
	selector, err := addressing.NormalizeDomain(envOrDefault("POSTLANE_DKIM_SELECTOR", "mail"))
	if err != nil {
		return DKIMIdentityConfig{}, fmt.Errorf("POSTLANE_DKIM_SELECTOR: %w", err)
	}
	return DKIMIdentityConfig{Domain: domain, Selector: selector}, nil
}

type HTTPConfig struct {
	ListenAddress     string
	PublicOrigin      string
	SecureCookies     bool
	TrustedProxyCIDRs []netip.Prefix
	SessionTTL        time.Duration
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
	MaxHeaderBytes    int
}

type DatabaseConfig struct {
	URL               string
	MaxConns          int32
	MinIdleConns      int32
	MaxConnLifetime   time.Duration
	MaxConnIdleTime   time.Duration
	HealthCheckPeriod time.Duration
}

type PasswordConfig struct {
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint8
}

func Load() (Config, error) {
	var cfg Config
	var err error

	cfg.Mail.Domain, err = addressing.NormalizeDomain(os.Getenv("POSTLANE_DOMAIN"))
	if err != nil {
		return Config{}, fmt.Errorf("POSTLANE_DOMAIN: %w", err)
	}

	cfg.Server.Hostname, err = addressing.NormalizeDomain(os.Getenv("POSTLANE_HOSTNAME"))
	if err != nil {
		return Config{}, fmt.Errorf("POSTLANE_HOSTNAME: %w", err)
	}

	cfg.Database.URL = strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if cfg.Database.URL == "" {
		return Config{}, errors.New("DATABASE_URL is required")
	}

	cfg.LogLevel, err = parseLogLevel(envOrDefault("POSTLANE_LOG_LEVEL", "info"))
	if err != nil {
		return Config{}, err
	}

	cfg.LogFormat = strings.ToLower(envOrDefault("POSTLANE_LOG_FORMAT", "json"))
	switch cfg.LogFormat {
	case "json", "text":
	default:
		return Config{}, fmt.Errorf("POSTLANE_LOG_FORMAT must be json or text")
	}

	cfg.AutoMigrate, err = envBool("POSTLANE_AUTO_MIGRATE", true)
	if err != nil {
		return Config{}, err
	}

	cfg.Mail.MaxMessageBytes, err = envInt64(
		"POSTLANE_MAX_MESSAGE_BYTES",
		defaultMaxMessageBytes,
		1024,
		1024*1024*1024,
	)
	if err != nil {
		return Config{}, err
	}

	cfg.Mail.CatchAll.Enabled, err = envBool("POSTLANE_CATCH_ALL_ENABLED", false)
	if err != nil {
		return Config{}, err
	}
	cfg.Mail.CatchAll.AccountUsername = strings.TrimSpace(os.Getenv("POSTLANE_CATCH_ALL_ACCOUNT"))
	if cfg.Mail.CatchAll.Enabled {
		if cfg.Mail.CatchAll.AccountUsername == "" {
			return Config{}, errors.New("POSTLANE_CATCH_ALL_ACCOUNT is required when catch-all is enabled")
		}
		cfg.Mail.CatchAll.AccountUsername, err = addressing.NormalizeUsername(cfg.Mail.CatchAll.AccountUsername)
		if err != nil {
			return Config{}, fmt.Errorf("POSTLANE_CATCH_ALL_ACCOUNT: %w", err)
		}
	}

	cfg.Security.SpamThreshold, err = envInt("POSTLANE_SPAM_THRESHOLD", 6, 1, 1000)
	if err != nil {
		return Config{}, err
	}
	cfg.Security.DeferOnAuthTempError, err = envBool("POSTLANE_AUTH_DEFER_TEMPERROR", true)
	if err != nil {
		return Config{}, err
	}
	cfg.Security.EnforceDMARC, err = envBool("POSTLANE_DMARC_ENFORCE", false)
	if err != nil {
		return Config{}, err
	}
	cfg.Security.DNSBLZones = envCSV("POSTLANE_DNSBL_ZONES")
	cfg.Security.DNSBLScore, err = envInt("POSTLANE_DNSBL_SCORE", 5, 0, 1000)
	if err != nil {
		return Config{}, err
	}
	cfg.Security.SPFFailScore, err = envInt("POSTLANE_SPF_FAIL_SCORE", 2, 0, 1000)
	if err != nil {
		return Config{}, err
	}
	cfg.Security.SPFSoftFailScore, err = envInt("POSTLANE_SPF_SOFTFAIL_SCORE", 1, 0, 1000)
	if err != nil {
		return Config{}, err
	}
	cfg.Security.DKIMFailScore, err = envInt("POSTLANE_DKIM_FAIL_SCORE", 1, 0, 1000)
	if err != nil {
		return Config{}, err
	}
	cfg.Security.DMARCFailScore, err = envInt("POSTLANE_DMARC_FAIL_SCORE", 4, 0, 1000)
	if err != nil {
		return Config{}, err
	}

	cfg.Abuse.MaxConcurrentPerIP, err = envInt("POSTLANE_SMTP_IP_MAX_CONCURRENT", 8, 1, 10000)
	if err != nil {
		return Config{}, err
	}
	cfg.Abuse.ConnectionRate, err = envInt("POSTLANE_SMTP_IP_CONNECTION_RATE", 30, 1, 1000000)
	if err != nil {
		return Config{}, err
	}
	cfg.Abuse.ConnectionWindow, err = envDuration("POSTLANE_SMTP_IP_CONNECTION_WINDOW", time.Minute)
	if err != nil {
		return Config{}, err
	}
	cfg.Abuse.MessageRate, err = envInt("POSTLANE_SMTP_IP_MESSAGE_RATE", 120, 1, 1000000)
	if err != nil {
		return Config{}, err
	}
	cfg.Abuse.MessageWindow, err = envDuration("POSTLANE_SMTP_IP_MESSAGE_WINDOW", time.Hour)
	if err != nil {
		return Config{}, err
	}
	cfg.Abuse.BadRecipientLimit, err = envInt("POSTLANE_SMTP_BAD_RCPT_LIMIT", 20, 1, 1000000)
	if err != nil {
		return Config{}, err
	}
	cfg.Abuse.BadRecipientWindow, err = envDuration("POSTLANE_SMTP_BAD_RCPT_WINDOW", 10*time.Minute)
	if err != nil {
		return Config{}, err
	}
	cfg.Abuse.BlockDuration, err = envDuration("POSTLANE_SMTP_BLOCK_DURATION", 30*time.Minute)
	if err != nil {
		return Config{}, err
	}

	cfg.Abuse.CredentialAttemptRate, err = envInt("POSTLANE_AUTH_ATTEMPT_RATE", 10, 1, 1000000)
	if err != nil {
		return Config{}, err
	}
	cfg.Abuse.CredentialAttemptWindow, err = envDuration("POSTLANE_AUTH_ATTEMPT_WINDOW", time.Minute)
	if err != nil {
		return Config{}, err
	}
	cfg.Abuse.CredentialFailureLimit, err = envInt("POSTLANE_AUTH_FAILURE_LIMIT", 5, 1, 1000000)
	if err != nil {
		return Config{}, err
	}
	cfg.Abuse.CredentialFailureWindow, err = envDuration("POSTLANE_AUTH_FAILURE_WINDOW", 15*time.Minute)
	if err != nil {
		return Config{}, err
	}
	cfg.Abuse.CredentialBlockDuration, err = envDuration("POSTLANE_AUTH_BLOCK_DURATION", 30*time.Minute)
	if err != nil {
		return Config{}, err
	}

	cfg.SMTP.Inbound.ListenAddress = envOrDefault("POSTLANE_SMTP_LISTEN", ":2525")
	cfg.SMTP.Inbound.MaxConnections, err = envInt("POSTLANE_SMTP_MAX_CONNECTIONS", 64, 1, 100_000)
	if err != nil {
		return Config{}, err
	}
	cfg.SMTP.Inbound.MaxRecipients, err = envInt("POSTLANE_SMTP_MAX_RECIPIENTS", 100, 1, 10_000)
	if err != nil {
		return Config{}, err
	}
	cfg.SMTP.Inbound.IdleTimeout, err = envDuration("POSTLANE_SMTP_IDLE_TIMEOUT", 5*time.Minute)
	if err != nil {
		return Config{}, err
	}
	cfg.SMTP.Inbound.CommandTimeout, err = envDuration("POSTLANE_SMTP_COMMAND_TIMEOUT", 2*time.Minute)
	if err != nil {
		return Config{}, err
	}
	cfg.SMTP.Inbound.DataTimeout, err = envDuration("POSTLANE_SMTP_DATA_TIMEOUT", 10*time.Minute)
	if err != nil {
		return Config{}, err
	}
	// RFC 5321 limits the complete command line to 512 octets including CRLF,
	// while readLine counts only the bytes preceding CRLF.
	cfg.SMTP.Inbound.MaxCommandBytes, err = envInt("POSTLANE_SMTP_MAX_COMMAND_BYTES", 510, 64, 64*1024)
	if err != nil {
		return Config{}, err
	}
	// RFC 5321 limits a text line to 1000 octets including CRLF.
	cfg.SMTP.Inbound.MaxDataLineBytes, err = envInt("POSTLANE_SMTP_MAX_DATA_LINE_BYTES", 998, 128, 1024*1024)
	if err != nil {
		return Config{}, err
	}
	cfg.SMTP.Inbound.TLS.CertFile = strings.TrimSpace(os.Getenv("POSTLANE_SMTP_TLS_CERT"))
	cfg.SMTP.Inbound.TLS.KeyFile = strings.TrimSpace(os.Getenv("POSTLANE_SMTP_TLS_KEY"))
	if (cfg.SMTP.Inbound.TLS.CertFile == "") != (cfg.SMTP.Inbound.TLS.KeyFile == "") {
		return Config{}, errors.New("POSTLANE_SMTP_TLS_CERT and POSTLANE_SMTP_TLS_KEY must be configured together")
	}

	cfg.SMTP.Submission.Enabled, err = envBool("POSTLANE_SUBMISSION_ENABLED", false)
	if err != nil {
		return Config{}, err
	}
	cfg.SMTP.Submission.ListenAddress = envOrDefault("POSTLANE_SUBMISSION_LISTEN", ":2587")
	cfg.SMTP.Submission.MaxConnections, err = envInt("POSTLANE_SUBMISSION_MAX_CONNECTIONS", 32, 1, 100_000)
	if err != nil {
		return Config{}, err
	}
	cfg.SMTP.Submission.MaxRecipients, err = envInt("POSTLANE_SUBMISSION_MAX_RECIPIENTS", 100, 1, 10_000)
	if err != nil {
		return Config{}, err
	}
	cfg.SMTP.Submission.MaxAuthAttempts, err = envInt("POSTLANE_SUBMISSION_MAX_AUTH_ATTEMPTS", 5, 1, 100)
	if err != nil {
		return Config{}, err
	}
	cfg.SMTP.Submission.IdleTimeout, err = envDuration("POSTLANE_SUBMISSION_IDLE_TIMEOUT", 5*time.Minute)
	if err != nil {
		return Config{}, err
	}
	cfg.SMTP.Submission.CommandTimeout, err = envDuration("POSTLANE_SUBMISSION_COMMAND_TIMEOUT", 2*time.Minute)
	if err != nil {
		return Config{}, err
	}
	cfg.SMTP.Submission.DataTimeout, err = envDuration("POSTLANE_SUBMISSION_DATA_TIMEOUT", 10*time.Minute)
	if err != nil {
		return Config{}, err
	}
	cfg.SMTP.Submission.MaxCommandBytes, err = envInt("POSTLANE_SUBMISSION_MAX_COMMAND_BYTES", 510, 64, 64*1024)
	if err != nil {
		return Config{}, err
	}
	cfg.SMTP.Submission.MaxDataLineBytes, err = envInt("POSTLANE_SUBMISSION_MAX_DATA_LINE_BYTES", 998, 128, 1024*1024)
	if err != nil {
		return Config{}, err
	}
	cfg.SMTP.Submission.TLS.CertFile = strings.TrimSpace(os.Getenv("POSTLANE_SUBMISSION_TLS_CERT"))
	cfg.SMTP.Submission.TLS.KeyFile = strings.TrimSpace(os.Getenv("POSTLANE_SUBMISSION_TLS_KEY"))
	if cfg.SMTP.Submission.TLS.CertFile == "" && cfg.SMTP.Submission.TLS.KeyFile == "" {
		cfg.SMTP.Submission.TLS = cfg.SMTP.Inbound.TLS
	}
	if (cfg.SMTP.Submission.TLS.CertFile == "") != (cfg.SMTP.Submission.TLS.KeyFile == "") {
		return Config{}, errors.New("POSTLANE_SUBMISSION_TLS_CERT and POSTLANE_SUBMISSION_TLS_KEY must be configured together")
	}
	if cfg.SMTP.Submission.Enabled && cfg.SMTP.Submission.TLS.CertFile == "" {
		return Config{}, errors.New("SMTP submission requires TLS; configure POSTLANE_SUBMISSION_TLS_CERT/KEY or POSTLANE_SMTP_TLS_CERT/KEY")
	}

	cfg.Outbound.Mode = strings.ToLower(envOrDefault("POSTLANE_OUTBOUND_MODE", "direct"))
	if cfg.Outbound.Mode != "direct" && cfg.Outbound.Mode != "relay" {
		return Config{}, errors.New("POSTLANE_OUTBOUND_MODE must be direct or relay")
	}
	cfg.Outbound.Concurrency, err = envInt("POSTLANE_DELIVERY_CONCURRENCY", 5, 1, 256)
	if err != nil {
		return Config{}, err
	}
	cfg.Outbound.BatchSize, err = envInt("POSTLANE_DELIVERY_BATCH_SIZE", 20, 1, 1000)
	if err != nil {
		return Config{}, err
	}
	cfg.Outbound.PollInterval, err = envDuration("POSTLANE_DELIVERY_POLL_INTERVAL", time.Second)
	if err != nil {
		return Config{}, err
	}
	cfg.Outbound.Lease, err = envDuration("POSTLANE_DELIVERY_LEASE", 10*time.Minute)
	if err != nil {
		return Config{}, err
	}
	cfg.Outbound.MaxAttempts, err = envInt("POSTLANE_DELIVERY_MAX_ATTEMPTS", 30, 1, 1000)
	if err != nil {
		return Config{}, err
	}
	cfg.Outbound.MaxAge, err = envDuration("POSTLANE_DELIVERY_MAX_AGE", 5*24*time.Hour)
	if err != nil {
		return Config{}, err
	}
	if cfg.Outbound.MaxAge < 24*time.Hour || cfg.Outbound.MaxAge > 14*24*time.Hour {
		return Config{}, errors.New("POSTLANE_DELIVERY_MAX_AGE must be between 24h and 336h")
	}
	cfg.Outbound.ConnectTimeout, err = envDuration("POSTLANE_OUTBOUND_CONNECT_TIMEOUT", 20*time.Second)
	if err != nil {
		return Config{}, err
	}
	cfg.Outbound.CommandTimeout, err = envDuration("POSTLANE_OUTBOUND_COMMAND_TIMEOUT", 60*time.Second)
	if err != nil {
		return Config{}, err
	}
	cfg.Outbound.DataTimeout, err = envDuration("POSTLANE_OUTBOUND_DATA_TIMEOUT", 5*time.Minute)
	if err != nil {
		return Config{}, err
	}
	cfg.Outbound.Relay.Host = strings.TrimSpace(os.Getenv("POSTLANE_RELAY_HOST"))
	cfg.Outbound.Relay.Port, err = envInt("POSTLANE_RELAY_PORT", 587, 1, 65535)
	if err != nil {
		return Config{}, err
	}
	cfg.Outbound.Relay.Username = strings.TrimSpace(os.Getenv("POSTLANE_RELAY_USERNAME"))
	cfg.Outbound.Relay.Password = os.Getenv("POSTLANE_RELAY_PASSWORD")
	cfg.Outbound.Relay.RequireTLS, err = envBool("POSTLANE_RELAY_REQUIRE_TLS", true)
	if err != nil {
		return Config{}, err
	}
	if cfg.Outbound.Mode == "relay" && cfg.Outbound.Relay.Host == "" {
		return Config{}, errors.New("POSTLANE_RELAY_HOST is required in relay mode")
	}
	if (cfg.Outbound.Relay.Username == "") != (cfg.Outbound.Relay.Password == "") {
		return Config{}, errors.New("POSTLANE_RELAY_USERNAME and POSTLANE_RELAY_PASSWORD must be configured together")
	}
	if cfg.Outbound.Relay.Username != "" && !cfg.Outbound.Relay.RequireTLS {
		return Config{}, errors.New("authenticated SMTP relay requires POSTLANE_RELAY_REQUIRE_TLS=true")
	}

	cfg.DKIM.Enabled, err = envBool("POSTLANE_DKIM_ENABLED", false)
	if err != nil {
		return Config{}, err
	}
	dkimIdentity, err := LoadDKIMIdentity()
	if err != nil {
		return Config{}, err
	}
	cfg.DKIM.Selector = dkimIdentity.Selector
	cfg.DKIM.PrivateKeyFile = strings.TrimSpace(os.Getenv("POSTLANE_DKIM_PRIVATE_KEY"))
	if cfg.DKIM.Enabled && cfg.DKIM.PrivateKeyFile == "" {
		return Config{}, errors.New("POSTLANE_DKIM_PRIVATE_KEY is required when DKIM is enabled")
	}

	cfg.HTTP.ListenAddress = envOrDefault("POSTLANE_HTTP_LISTEN", ":8080")
	cfg.HTTP.PublicOrigin = strings.TrimRight(envOrDefault("POSTLANE_PUBLIC_ORIGIN", "https://"+cfg.Server.Hostname), "/")
	if !strings.HasPrefix(cfg.HTTP.PublicOrigin, "https://") && !strings.HasPrefix(cfg.HTTP.PublicOrigin, "http://") {
		return Config{}, errors.New("POSTLANE_PUBLIC_ORIGIN must start with http:// or https://")
	}
	cfg.HTTP.SecureCookies, err = envBool("POSTLANE_HTTP_SECURE_COOKIES", true)
	if err != nil {
		return Config{}, err
	}
	cfg.HTTP.TrustedProxyCIDRs, err = envPrefixes("POSTLANE_HTTP_TRUSTED_PROXY_CIDRS")
	if err != nil {
		return Config{}, err
	}
	cfg.HTTP.SessionTTL, err = envDuration("POSTLANE_HTTP_SESSION_TTL", 7*24*time.Hour)
	if err != nil {
		return Config{}, err
	}
	cfg.HTTP.ReadHeaderTimeout, err = envDuration("POSTLANE_HTTP_READ_HEADER_TIMEOUT", 10*time.Second)
	if err != nil {
		return Config{}, err
	}
	cfg.HTTP.ReadTimeout, err = envDuration("POSTLANE_HTTP_READ_TIMEOUT", 30*time.Second)
	if err != nil {
		return Config{}, err
	}
	cfg.HTTP.WriteTimeout, err = envDuration("POSTLANE_HTTP_WRITE_TIMEOUT", 30*time.Second)
	if err != nil {
		return Config{}, err
	}
	cfg.HTTP.IdleTimeout, err = envDuration("POSTLANE_HTTP_IDLE_TIMEOUT", 2*time.Minute)
	if err != nil {
		return Config{}, err
	}
	cfg.HTTP.MaxHeaderBytes, err = envInt("POSTLANE_HTTP_MAX_HEADER_BYTES", 64*1024, 8*1024, 1024*1024)
	if err != nil {
		return Config{}, err
	}

	cfg.Operations.MetricsToken = strings.TrimSpace(os.Getenv("POSTLANE_METRICS_TOKEN"))
	if cfg.Operations.MetricsToken != "" && len(cfg.Operations.MetricsToken) < 24 {
		return Config{}, errors.New("POSTLANE_METRICS_TOKEN must be at least 24 characters when configured")
	}
	cfg.Operations.RecentLogCapacity, err = envInt("POSTLANE_RECENT_LOG_CAPACITY", 250, 32, 10000)
	if err != nil {
		return Config{}, err
	}
	cfg.Operations.DiagnosticTimeout, err = envDuration("POSTLANE_DIAGNOSTIC_TIMEOUT", 5*time.Second)
	if err != nil {
		return Config{}, err
	}
	cfg.Operations.DiagnosticSMTPPort, err = envInt("POSTLANE_DIAGNOSTIC_SMTP_PORT", 25, 1, 65535)
	if err != nil {
		return Config{}, err
	}
	cfg.Operations.DiagnosticSubmissionPort, err = envInt("POSTLANE_DIAGNOSTIC_SUBMISSION_PORT", 587, 1, 65535)
	if err != nil {
		return Config{}, err
	}

	cfg.Database.MaxConns, err = envInt32("POSTLANE_DB_MAX_CONNS", 10, 1, 1000)
	if err != nil {
		return Config{}, err
	}
	cfg.Database.MinIdleConns, err = envInt32("POSTLANE_DB_MIN_IDLE_CONNS", 2, 0, cfg.Database.MaxConns)
	if err != nil {
		return Config{}, err
	}
	cfg.Database.MaxConnLifetime, err = envDuration("POSTLANE_DB_MAX_CONN_LIFETIME", time.Hour)
	if err != nil {
		return Config{}, err
	}
	cfg.Database.MaxConnIdleTime, err = envDuration("POSTLANE_DB_MAX_CONN_IDLE_TIME", 30*time.Minute)
	if err != nil {
		return Config{}, err
	}
	cfg.Database.HealthCheckPeriod, err = envDuration("POSTLANE_DB_HEALTH_CHECK_PERIOD", time.Minute)
	if err != nil {
		return Config{}, err
	}

	memory, err := envUint64("POSTLANE_PASSWORD_MEMORY_KIB", 64*1024, 64*1024, 2*1024*1024)
	if err != nil {
		return Config{}, err
	}
	iterations, err := envUint64("POSTLANE_PASSWORD_ITERATIONS", 3, 1, 10)
	if err != nil {
		return Config{}, err
	}
	parallelism, err := envUint64("POSTLANE_PASSWORD_PARALLELISM", 4, 1, 64)
	if err != nil {
		return Config{}, err
	}

	cfg.Password.MemoryKiB = uint32(memory)
	cfg.Password.Iterations = uint32(iterations)
	cfg.Password.Parallelism = uint8(parallelism)

	return cfg, nil
}

func envOrDefault(key, fallback string) string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	return value
}

func envBool(key string, fallback bool) (bool, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("%s must be a boolean: %w", key, err)
	}
	return value, nil
}

func envInt(key string, fallback, min, max int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer: %w", key, err)
	}
	if value < min || value > max {
		return 0, fmt.Errorf("%s must be between %d and %d", key, min, max)
	}
	return value, nil
}

func envInt32(key string, fallback, min, max int32) (int32, error) {
	value, err := envInt64(key, int64(fallback), int64(min), int64(max))
	return int32(value), err
}

func envInt64(key string, fallback, min, max int64) (int64, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer: %w", key, err)
	}
	if value < min || value > max {
		return 0, fmt.Errorf("%s must be between %d and %d", key, min, max)
	}
	return value, nil
}

func envUint64(key string, fallback, min, max uint64) (uint64, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s must be an unsigned integer: %w", key, err)
	}
	if value < min || value > max {
		return 0, fmt.Errorf("%s must be between %d and %d", key, min, max)
	}
	return value, nil
}

func envDuration(key string, fallback time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	value, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be a duration: %w", key, err)
	}
	if value <= 0 {
		return 0, fmt.Errorf("%s must be positive", key)
	}
	return value, nil
}

func envCSV(key string) []string {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	var out []string
	seen := map[string]struct{}{}
	for _, item := range strings.Split(raw, ",") {
		item = strings.ToLower(strings.TrimSpace(item))
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

func envPrefixes(key string) ([]netip.Prefix, error) {
	values := envCSV(key)
	out := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("%s contains invalid CIDR %q: %w", key, value, err)
		}
		out = append(out, prefix.Masked())
	}
	return out, nil
}

func parseLogLevel(raw string) (slog.Level, error) {
	var level slog.Level
	if err := level.UnmarshalText([]byte(strings.ToUpper(strings.TrimSpace(raw)))); err != nil {
		return 0, fmt.Errorf("POSTLANE_LOG_LEVEL: %w", err)
	}
	return level, nil
}
