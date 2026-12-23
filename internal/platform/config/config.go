package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"postlane/internal/domain/addressing"
	domainidentity "postlane/internal/domain/identity"
)

const defaultMaxMessageBytes int64 = 25 * 1024 * 1024

type Config struct {
	Server      ServerConfig
	Mail        MailConfig
	SMTP        SMTPConfig
	Outbound    OutboundConfig
	DKIM        DKIMConfig
	HTTP        HTTPConfig
	Brand       BrandConfig
	Database    DatabaseConfig
	Password    PasswordConfig
	Security    SecurityConfig
	Abuse       AbuseConfig
	Operations  OperationsConfig
	Storage     StorageConfig
	LogLevel    slog.Level
	LogFormat   string
	AutoMigrate bool
}

type SecurityConfig struct {
	MFAMasterKey         string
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

	CredentialSourceAttemptRate   int
	CredentialSourceAttemptWindow time.Duration
	CredentialAttemptRate         int
	CredentialAttemptWindow       time.Duration
	CredentialFailureLimit        int
	CredentialFailureWindow       time.Duration
	CredentialBlockDuration       time.Duration
}

type StorageConfig struct {
	MailboxQuotaBytes         int64
	MailboxSystemReserveBytes int64
	SystemMaxBytes            int64
	TrashRetention            time.Duration
	DeliveryHistoryRetention  time.Duration
	JanitorInterval           time.Duration
	JanitorBatchSize          int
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
	// DataMemoryBytes bounds the memory pinned by all in-flight SMTP messages
	// across both listeners.
	DataMemoryBytes int64
	Inbound         SMTPInboundConfig
	Submission      SMTPSubmissionConfig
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
	Concurrency            int
	BatchSize              int
	PollInterval           time.Duration
	Lease                  time.Duration
	MaxAttempts            int
	MaxAge                 time.Duration
	ConnectTimeout         time.Duration
	CommandTimeout         time.Duration
	DataTimeout            time.Duration
	MTASTSTimeout          time.Duration
	MTASTSCacheEntries     int
	AccountMessageRate     int
	AccountMessageWindow   time.Duration
	AccountRecipientRate   int
	AccountRecipientWindow time.Duration
	// Budgets for application accounts, over the same windows.
	ApplicationMessageRate   int
	ApplicationRecipientRate int
}

type DKIMConfig struct {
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

// LoadDatabaseURL reads only the PostgreSQL connection URL for offline
// maintenance commands such as backup/restore. It deliberately avoids
// requiring SMTP, HTTP, or mail-domain configuration.
func LoadDatabaseURL() (string, error) {
	value := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if value == "" {
		return "", errors.New("DATABASE_URL is required")
	}
	if err := validateDatabaseURL(value); err != nil {
		return "", fmt.Errorf("DATABASE_URL: %w", err)
	}
	return value, nil
}

// LoadDKIMIdentity reads and validates only the domain identity needed to
// generate a DKIM key and DNS record. It deliberately has no database or
// runtime-service dependencies.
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
	TrustedProxyCIDRs []netip.Prefix
	SessionTTL        time.Duration
	AdminRequireMFA   bool
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	// TransferTimeout replaces the read or write deadline on the routes that
	// move message-sized bodies: compose uploads and attachment downloads.
	TransferTimeout time.Duration
	IdleTimeout     time.Duration
	MaxHeaderBytes  int
	// DefaultTimeZone shows webmail times to accounts that have not chosen a
	// zone of their own.
	DefaultTimeZone *time.Location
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
	MemoryKiB     uint32
	Iterations    uint32
	Parallelism   uint8
	MaxConcurrent int
}

// Load reads the complete daemon configuration. It reports the first setting
// that is missing or invalid.
func Load() (Config, error) {
	var env environment
	var cfg Config
	loadGeneral(&env, &cfg)
	loadStorage(&env, &cfg)
	loadCatchAll(&env, &cfg)
	loadSecurity(&env, &cfg)
	loadAbuse(&env, &cfg)
	loadInbound(&env, &cfg)
	loadSubmission(&env, &cfg)
	loadOutbound(&env, &cfg)
	loadDKIM(&env, &cfg)
	loadHTTP(&env, &cfg)
	loadOperations(&env, &cfg)
	loadDatabase(&env, &cfg)
	loadPassword(&env, &cfg)
	if env.err != nil {
		return Config{}, env.err
	}
	return cfg, nil
}

func loadGeneral(env *environment, cfg *Config) {
	var err error
	cfg.Mail.Domain, err = addressing.NormalizeDomain(os.Getenv("POSTLANE_DOMAIN"))
	if err != nil {
		env.fail(fmt.Errorf("POSTLANE_DOMAIN: %w", err))
	}

	cfg.Server.Hostname, err = addressing.NormalizeDomain(os.Getenv("POSTLANE_HOSTNAME"))
	if err != nil {
		env.fail(fmt.Errorf("POSTLANE_HOSTNAME: %w", err))
	}

	cfg.Database.URL, err = LoadDatabaseURL()
	env.fail(err)

	cfg.LogLevel, err = parseLogLevel(envOrDefault("POSTLANE_LOG_LEVEL", "info"))
	env.fail(err)

	cfg.LogFormat = strings.ToLower(envOrDefault("POSTLANE_LOG_FORMAT", "json"))
	switch cfg.LogFormat {
	case "json", "text":
	default:
		env.fail(fmt.Errorf("POSTLANE_LOG_FORMAT must be json or text"))
	}

	cfg.AutoMigrate = env.boolean("POSTLANE_AUTO_MIGRATE", false)

	cfg.Mail.MaxMessageBytes = env.integer64("POSTLANE_MAX_MESSAGE_BYTES", defaultMaxMessageBytes, 1024, 1024*1024*1024)

	cfg.SMTP.DataMemoryBytes = env.integer64("POSTLANE_SMTP_DATA_MEMORY_BYTES", 256*1024*1024, 1024*1024, 1<<40)
	// Each message pins roughly three times its size while processed, so a
	// budget below that could never accept a maximum-size message.
	if minimum := 3 * cfg.Mail.MaxMessageBytes; cfg.SMTP.DataMemoryBytes < minimum {
		env.fail(fmt.Errorf("POSTLANE_SMTP_DATA_MEMORY_BYTES must be at least 3 x POSTLANE_MAX_MESSAGE_BYTES (%d)", minimum))
	}
}

func loadStorage(env *environment, cfg *Config) {
	cfg.Storage.MailboxQuotaBytes = env.integer64("POSTLANE_MAILBOX_QUOTA_BYTES", 5*1024*1024*1024, 128*1024*1024, 1<<60)
	cfg.Storage.MailboxSystemReserveBytes = env.integer64("POSTLANE_MAILBOX_SYSTEM_RESERVE_BYTES", 128*1024*1024, 0, 1<<50)
	cfg.Storage.SystemMaxBytes = env.integer64("POSTLANE_SYSTEM_MAIL_STORAGE_MAX_BYTES", 20*1024*1024*1024, 128*1024*1024, 1<<62)
	cfg.Storage.TrashRetention = env.duration("POSTLANE_TRASH_RETENTION", 30*24*time.Hour)
	cfg.Storage.DeliveryHistoryRetention = env.duration("POSTLANE_DELIVERY_HISTORY_RETENTION", 30*24*time.Hour)
	cfg.Storage.JanitorInterval = env.duration("POSTLANE_STORAGE_JANITOR_INTERVAL", 10*time.Minute)
	cfg.Storage.JanitorBatchSize = env.integer("POSTLANE_STORAGE_JANITOR_BATCH_SIZE", 500, 1, 10000)
	if cfg.Storage.SystemMaxBytes < cfg.Storage.MailboxQuotaBytes+cfg.Storage.MailboxSystemReserveBytes {
		env.fail(errors.New("POSTLANE_SYSTEM_MAIL_STORAGE_MAX_BYTES must be at least POSTLANE_MAILBOX_QUOTA_BYTES + POSTLANE_MAILBOX_SYSTEM_RESERVE_BYTES"))
	}
}

func loadCatchAll(env *environment, cfg *Config) {
	cfg.Mail.CatchAll.Enabled = env.boolean("POSTLANE_CATCH_ALL_ENABLED", false)
	cfg.Mail.CatchAll.AccountUsername = strings.TrimSpace(os.Getenv("POSTLANE_CATCH_ALL_ACCOUNT"))
	if cfg.Mail.CatchAll.Enabled {
		if cfg.Mail.CatchAll.AccountUsername == "" {
			env.fail(errors.New("POSTLANE_CATCH_ALL_ACCOUNT is required when catch-all is enabled"))
		}
		username, err := addressing.NormalizeUsername(cfg.Mail.CatchAll.AccountUsername)
		if err != nil {
			env.fail(fmt.Errorf("POSTLANE_CATCH_ALL_ACCOUNT: %w", err))
		}
		cfg.Mail.CatchAll.AccountUsername = username
	}
}

func loadSecurity(env *environment, cfg *Config) {
	cfg.Security.MFAMasterKey = strings.TrimSpace(os.Getenv("POSTLANE_MFA_MASTER_KEY"))
	cfg.Security.SpamThreshold = env.integer("POSTLANE_SPAM_THRESHOLD", 6, 1, 1000)
	cfg.Security.DeferOnAuthTempError = env.boolean("POSTLANE_AUTH_DEFER_TEMPERROR", true)
	cfg.Security.EnforceDMARC = env.boolean("POSTLANE_DMARC_ENFORCE", true)
	cfg.Security.DNSBLZones = envCSV("POSTLANE_DNSBL_ZONES")
	cfg.Security.DNSBLScore = env.integer("POSTLANE_DNSBL_SCORE", 5, 0, 1000)
	cfg.Security.SPFFailScore = env.integer("POSTLANE_SPF_FAIL_SCORE", 2, 0, 1000)
	cfg.Security.SPFSoftFailScore = env.integer("POSTLANE_SPF_SOFTFAIL_SCORE", 1, 0, 1000)
	cfg.Security.DKIMFailScore = env.integer("POSTLANE_DKIM_FAIL_SCORE", 1, 0, 1000)
	cfg.Security.DMARCFailScore = env.integer("POSTLANE_DMARC_FAIL_SCORE", 4, 0, 1000)
}

func loadAbuse(env *environment, cfg *Config) {
	cfg.Abuse.MaxConcurrentPerIP = env.integer("POSTLANE_SMTP_IP_MAX_CONCURRENT", 8, 1, 10000)
	cfg.Abuse.ConnectionRate = env.integer("POSTLANE_SMTP_IP_CONNECTION_RATE", 30, 1, 1000000)
	cfg.Abuse.ConnectionWindow = env.duration("POSTLANE_SMTP_IP_CONNECTION_WINDOW", time.Minute)
	cfg.Abuse.MessageRate = env.integer("POSTLANE_SMTP_IP_MESSAGE_RATE", 120, 1, 1000000)
	cfg.Abuse.MessageWindow = env.duration("POSTLANE_SMTP_IP_MESSAGE_WINDOW", time.Hour)
	cfg.Abuse.BadRecipientLimit = env.integer("POSTLANE_SMTP_BAD_RCPT_LIMIT", 20, 1, 1000000)
	cfg.Abuse.BadRecipientWindow = env.duration("POSTLANE_SMTP_BAD_RCPT_WINDOW", 10*time.Minute)
	cfg.Abuse.BlockDuration = env.duration("POSTLANE_SMTP_BLOCK_DURATION", 30*time.Minute)

	cfg.Abuse.CredentialSourceAttemptRate = env.integer("POSTLANE_AUTH_SOURCE_ATTEMPT_RATE", 30, 1, 1000000)
	cfg.Abuse.CredentialSourceAttemptWindow = env.duration("POSTLANE_AUTH_SOURCE_ATTEMPT_WINDOW", time.Minute)

	cfg.Abuse.CredentialAttemptRate = env.integer("POSTLANE_AUTH_ATTEMPT_RATE", 10, 1, 1000000)
	cfg.Abuse.CredentialAttemptWindow = env.duration("POSTLANE_AUTH_ATTEMPT_WINDOW", time.Minute)
	cfg.Abuse.CredentialFailureLimit = env.integer("POSTLANE_AUTH_FAILURE_LIMIT", 5, 1, 1000000)
	cfg.Abuse.CredentialFailureWindow = env.duration("POSTLANE_AUTH_FAILURE_WINDOW", 15*time.Minute)
	cfg.Abuse.CredentialBlockDuration = env.duration("POSTLANE_AUTH_BLOCK_DURATION", 30*time.Minute)
}

func loadInbound(env *environment, cfg *Config) {
	cfg.SMTP.Inbound.ListenAddress = envOrDefault("POSTLANE_SMTP_LISTEN", ":2525")
	cfg.SMTP.Inbound.MaxConnections = env.integer("POSTLANE_SMTP_MAX_CONNECTIONS", 64, 1, 100_000)
	cfg.SMTP.Inbound.MaxRecipients = env.integer("POSTLANE_SMTP_MAX_RECIPIENTS", 100, 1, 10_000)
	cfg.SMTP.Inbound.IdleTimeout = env.duration("POSTLANE_SMTP_IDLE_TIMEOUT", 5*time.Minute)
	cfg.SMTP.Inbound.CommandTimeout = env.duration("POSTLANE_SMTP_COMMAND_TIMEOUT", 2*time.Minute)
	cfg.SMTP.Inbound.DataTimeout = env.duration("POSTLANE_SMTP_DATA_TIMEOUT", 10*time.Minute)
	// RFC 5321 limits the complete command line to 512 octets including CRLF,
	// while readLine counts only the bytes preceding CRLF.
	cfg.SMTP.Inbound.MaxCommandBytes = env.integer("POSTLANE_SMTP_MAX_COMMAND_BYTES", 510, 64, 64*1024)
	// RFC 5321 limits a text line to 1000 octets including CRLF, but real
	// newsletters and scripts exceed it, and refusing them loses mail. Accounts
	// here are held to the limit, because what they send goes on to others.
	cfg.SMTP.Inbound.MaxDataLineBytes = env.integer("POSTLANE_SMTP_MAX_DATA_LINE_BYTES", 64*1024, 128, 1024*1024)
	cfg.SMTP.Inbound.TLS.CertFile = strings.TrimSpace(os.Getenv("POSTLANE_SMTP_TLS_CERT"))
	cfg.SMTP.Inbound.TLS.KeyFile = strings.TrimSpace(os.Getenv("POSTLANE_SMTP_TLS_KEY"))
	if cfg.SMTP.Inbound.TLS.CertFile == "" || cfg.SMTP.Inbound.TLS.KeyFile == "" {
		env.fail(errors.New("POSTLANE_SMTP_TLS_CERT and POSTLANE_SMTP_TLS_KEY are required"))
	}
}

func loadSubmission(env *environment, cfg *Config) {
	cfg.SMTP.Submission.Enabled = env.boolean("POSTLANE_SUBMISSION_ENABLED", false)
	cfg.SMTP.Submission.ListenAddress = envOrDefault("POSTLANE_SUBMISSION_LISTEN", ":2587")
	cfg.SMTP.Submission.MaxConnections = env.integer("POSTLANE_SUBMISSION_MAX_CONNECTIONS", 32, 1, 100_000)
	cfg.SMTP.Submission.MaxRecipients = env.integer("POSTLANE_SUBMISSION_MAX_RECIPIENTS", 50, 1, 10_000)
	cfg.SMTP.Submission.MaxAuthAttempts = env.integer("POSTLANE_SUBMISSION_MAX_AUTH_ATTEMPTS", 5, 1, 100)
	cfg.SMTP.Submission.IdleTimeout = env.duration("POSTLANE_SUBMISSION_IDLE_TIMEOUT", 5*time.Minute)
	cfg.SMTP.Submission.CommandTimeout = env.duration("POSTLANE_SUBMISSION_COMMAND_TIMEOUT", 2*time.Minute)
	cfg.SMTP.Submission.DataTimeout = env.duration("POSTLANE_SUBMISSION_DATA_TIMEOUT", 10*time.Minute)
	cfg.SMTP.Submission.MaxCommandBytes = env.integer("POSTLANE_SUBMISSION_MAX_COMMAND_BYTES", 510, 64, 64*1024)
	cfg.SMTP.Submission.MaxDataLineBytes = env.integer("POSTLANE_SUBMISSION_MAX_DATA_LINE_BYTES", 998, 128, 1024*1024)
	cfg.SMTP.Submission.TLS.CertFile = strings.TrimSpace(os.Getenv("POSTLANE_SUBMISSION_TLS_CERT"))
	cfg.SMTP.Submission.TLS.KeyFile = strings.TrimSpace(os.Getenv("POSTLANE_SUBMISSION_TLS_KEY"))
	if cfg.SMTP.Submission.TLS.CertFile == "" && cfg.SMTP.Submission.TLS.KeyFile == "" {
		cfg.SMTP.Submission.TLS = cfg.SMTP.Inbound.TLS
	}
	if (cfg.SMTP.Submission.TLS.CertFile == "") != (cfg.SMTP.Submission.TLS.KeyFile == "") {
		env.fail(errors.New("POSTLANE_SUBMISSION_TLS_CERT and POSTLANE_SUBMISSION_TLS_KEY must be configured together"))
	}
	if cfg.SMTP.Submission.Enabled && cfg.SMTP.Submission.TLS.CertFile == "" {
		env.fail(errors.New("SMTP submission requires TLS; configure POSTLANE_SUBMISSION_TLS_CERT/KEY or POSTLANE_SMTP_TLS_CERT/KEY"))
	}
}

func loadOutbound(env *environment, cfg *Config) {
	cfg.Outbound.Concurrency = env.integer("POSTLANE_DELIVERY_CONCURRENCY", 5, 1, 256)
	cfg.Outbound.BatchSize = env.integer("POSTLANE_DELIVERY_BATCH_SIZE", 20, 1, 1000)
	cfg.Outbound.PollInterval = env.duration("POSTLANE_DELIVERY_POLL_INTERVAL", time.Second)
	cfg.Outbound.Lease = env.duration("POSTLANE_DELIVERY_LEASE", 10*time.Minute)
	cfg.Outbound.MaxAttempts = env.integer("POSTLANE_DELIVERY_MAX_ATTEMPTS", 30, 1, 1000)
	cfg.Outbound.MaxAge = env.duration("POSTLANE_DELIVERY_MAX_AGE", 5*24*time.Hour)
	if cfg.Outbound.MaxAge < 24*time.Hour || cfg.Outbound.MaxAge > 14*24*time.Hour {
		env.fail(errors.New("POSTLANE_DELIVERY_MAX_AGE must be between 24h and 336h"))
	}
	cfg.Outbound.ConnectTimeout = env.duration("POSTLANE_OUTBOUND_CONNECT_TIMEOUT", 20*time.Second)
	cfg.Outbound.CommandTimeout = env.duration("POSTLANE_OUTBOUND_COMMAND_TIMEOUT", 60*time.Second)
	cfg.Outbound.DataTimeout = env.duration("POSTLANE_OUTBOUND_DATA_TIMEOUT", 5*time.Minute)
	cfg.Outbound.MTASTSTimeout = env.duration("POSTLANE_MTA_STS_TIMEOUT", 15*time.Second)
	if cfg.Outbound.MTASTSTimeout < time.Second || cfg.Outbound.MTASTSTimeout > time.Minute {
		env.fail(errors.New("POSTLANE_MTA_STS_TIMEOUT must be between 1s and 1m"))
	}
	cfg.Outbound.MTASTSCacheEntries = env.integer("POSTLANE_MTA_STS_CACHE_ENTRIES", 4096, 1, 100000)
	cfg.Outbound.AccountMessageRate = env.integer("POSTLANE_OUTBOUND_ACCOUNT_MESSAGE_RATE", 200, 1, 1_000_000)
	cfg.Outbound.AccountMessageWindow = env.duration("POSTLANE_OUTBOUND_ACCOUNT_MESSAGE_WINDOW", time.Hour)
	cfg.Outbound.ApplicationMessageRate = env.integer("POSTLANE_OUTBOUND_APP_MESSAGE_RATE", 6000, 1, 10_000_000)
	cfg.Outbound.ApplicationRecipientRate = env.integer("POSTLANE_OUTBOUND_APP_RECIPIENT_RATE", 12000, 1, 50_000_000)
	cfg.Outbound.AccountRecipientRate = env.integer("POSTLANE_OUTBOUND_ACCOUNT_RECIPIENT_RATE", 500, 1, 5_000_000)
	cfg.Outbound.AccountRecipientWindow = env.duration("POSTLANE_OUTBOUND_ACCOUNT_RECIPIENT_WINDOW", time.Hour)
}

func loadDKIM(env *environment, cfg *Config) {
	dkimIdentity, err := LoadDKIMIdentity()
	env.fail(err)
	cfg.DKIM.Selector = dkimIdentity.Selector
	cfg.DKIM.PrivateKeyFile = strings.TrimSpace(os.Getenv("POSTLANE_DKIM_PRIVATE_KEY"))
	if cfg.DKIM.PrivateKeyFile == "" {
		env.fail(errors.New("POSTLANE_DKIM_PRIVATE_KEY is required"))
	}
}

func loadHTTP(env *environment, cfg *Config) {
	cfg.HTTP.ListenAddress = envOrDefault("POSTLANE_HTTP_LISTEN", ":8080")
	cfg.HTTP.AdminRequireMFA = env.boolean("POSTLANE_ADMIN_REQUIRE_MFA", true)
	cfg.HTTP.PublicOrigin = strings.TrimRight(envOrDefault("POSTLANE_PUBLIC_ORIGIN", "https://"+cfg.Server.Hostname), "/")
	if !strings.HasPrefix(cfg.HTTP.PublicOrigin, "https://") {
		env.fail(errors.New("POSTLANE_PUBLIC_ORIGIN must use https://"))
	}
	cfg.HTTP.TrustedProxyCIDRs = env.prefixes("POSTLANE_HTTP_TRUSTED_PROXY_CIDRS")
	brand, err := loadBrand()
	env.fail(err)
	cfg.Brand = brand
	cfg.HTTP.SessionTTL = env.duration("POSTLANE_HTTP_SESSION_TTL", 7*24*time.Hour)
	cfg.HTTP.ReadHeaderTimeout = env.duration("POSTLANE_HTTP_READ_HEADER_TIMEOUT", 10*time.Second)
	cfg.HTTP.ReadTimeout = env.duration("POSTLANE_HTTP_READ_TIMEOUT", 30*time.Second)
	cfg.HTTP.WriteTimeout = env.duration("POSTLANE_HTTP_WRITE_TIMEOUT", 30*time.Second)
	cfg.HTTP.TransferTimeout = env.duration("POSTLANE_HTTP_TRANSFER_TIMEOUT", 10*time.Minute)
	cfg.HTTP.IdleTimeout = env.duration("POSTLANE_HTTP_IDLE_TIMEOUT", 2*time.Minute)
	cfg.HTTP.MaxHeaderBytes = env.integer("POSTLANE_HTTP_MAX_HEADER_BYTES", 64*1024, 8*1024, 1024*1024)
	zoneName, err := domainidentity.NormalizeTimeZone(envOrDefault("POSTLANE_DEFAULT_TIMEZONE", "UTC"))
	if err != nil || zoneName == "" {
		env.fail(errors.New("POSTLANE_DEFAULT_TIMEZONE must be an IANA time zone such as Europe/Berlin"))
	}
	cfg.HTTP.DefaultTimeZone, _ = time.LoadLocation(zoneName)
}

func loadOperations(env *environment, cfg *Config) {
	cfg.Operations.MetricsToken = strings.TrimSpace(os.Getenv("POSTLANE_METRICS_TOKEN"))
	if cfg.Operations.MetricsToken != "" && len(cfg.Operations.MetricsToken) < 24 {
		env.fail(errors.New("POSTLANE_METRICS_TOKEN must be at least 24 characters when configured"))
	}
	cfg.Operations.RecentLogCapacity = env.integer("POSTLANE_RECENT_LOG_CAPACITY", 250, 32, 10000)
	cfg.Operations.DiagnosticTimeout = env.duration("POSTLANE_DIAGNOSTIC_TIMEOUT", 5*time.Second)
	cfg.Operations.DiagnosticSMTPPort = env.integer("POSTLANE_DIAGNOSTIC_SMTP_PORT", 25, 1, 65535)
	cfg.Operations.DiagnosticSubmissionPort = env.integer("POSTLANE_DIAGNOSTIC_SUBMISSION_PORT", 587, 1, 65535)
}

func loadDatabase(env *environment, cfg *Config) {
	cfg.Database.MaxConns = env.integer32("POSTLANE_DB_MAX_CONNS", 10, 1, 1000)
	cfg.Database.MinIdleConns = env.integer32("POSTLANE_DB_MIN_IDLE_CONNS", 2, 0, cfg.Database.MaxConns)
	cfg.Database.MaxConnLifetime = env.duration("POSTLANE_DB_MAX_CONN_LIFETIME", time.Hour)
	cfg.Database.MaxConnIdleTime = env.duration("POSTLANE_DB_MAX_CONN_IDLE_TIME", 30*time.Minute)
	cfg.Database.HealthCheckPeriod = env.duration("POSTLANE_DB_HEALTH_CHECK_PERIOD", time.Minute)
}

func loadPassword(env *environment, cfg *Config) {
	cfg.Password.MemoryKiB = uint32(env.unsigned("POSTLANE_PASSWORD_MEMORY_KIB", 64*1024, 64*1024, 2*1024*1024))
	cfg.Password.Iterations = uint32(env.unsigned("POSTLANE_PASSWORD_ITERATIONS", 3, 1, 10))
	cfg.Password.Parallelism = uint8(env.unsigned("POSTLANE_PASSWORD_PARALLELISM", 4, 1, 64))
	cfg.Password.MaxConcurrent = env.integer("POSTLANE_PASSWORD_MAX_CONCURRENT", 4, 1, 128)
}

func validateDatabaseURL(value string) error {
	parsed, err := url.Parse(value)
	if err != nil {
		return errors.New("DATABASE_URL must be a valid postgres:// or postgresql:// URL")
	}

	if parsed.Scheme != "postgres" && parsed.Scheme != "postgresql" {
		return errors.New("DATABASE_URL must be a postgres:// or postgresql:// URL")
	}

	return nil
}
