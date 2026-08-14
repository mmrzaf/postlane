package bootstrap

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	diagnosticsadapter "postlane/internal/adapters/diagnostics"
	"postlane/internal/adapters/dnsresolver"
	"postlane/internal/adapters/emailauth"
	"postlane/internal/adapters/operationsruntime"
	"postlane/internal/adapters/postgres"
	"postlane/internal/adapters/smtpclient"
	"postlane/internal/application/abuse"
	appauth "postlane/internal/application/auth"
	appdelivery "postlane/internal/application/delivery"
	appdiagnostics "postlane/internal/application/diagnostics"
	appidentity "postlane/internal/application/identity"
	"postlane/internal/application/inbound"
	"postlane/internal/application/inboundpolicy"
	"postlane/internal/application/mailbox"
	"postlane/internal/application/operations"
	"postlane/internal/application/routing"
	"postlane/internal/application/submission"
	"postlane/internal/platform/config"
	"postlane/internal/platform/database"
	"postlane/internal/platform/dkim"
	mailmime "postlane/internal/platform/mime"
	"postlane/internal/platform/observability"
	"postlane/internal/platform/password"
)

// App is the single composition root. Domain/application packages never open
// infrastructure themselves; adapters receive explicit application services.
type App struct {
	Config          config.Config
	Logger          *slog.Logger
	DB              *pgxpool.Pool
	Identity        *appidentity.Service
	Auth            *appauth.Service
	Inbound         *inbound.Service
	Mailbox         *mailbox.Service
	Submission      *submission.Service
	Delivery        *appdelivery.Worker
	Abuse           *abuse.Gate
	CredentialAbuse *abuse.CredentialGate
	Operations      *operations.Service
	Diagnostics     *appdiagnostics.Service
	Metrics         *observability.Metrics
	Logs            *observability.LogStore
}

func Open(ctx context.Context, cfg config.Config, logger *slog.Logger) (*App, error) {
	if logger == nil {
		return nil, fmt.Errorf("logger is required")
	}
	startedAt := time.Now().UTC()
	metrics := observability.NewMetrics()
	logs := observability.NewLogStore(cfg.Operations.RecentLogCapacity)
	logger = slog.New(observability.NewTeeHandler(logger.Handler(), logs))

	pool, err := database.Open(ctx, cfg.Database, logger)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*App, error) { pool.Close(); return nil, err }

	migrator := database.NewMigrator(logger)
	if cfg.AutoMigrate {
		if err := migrator.Apply(ctx, pool); err != nil {
			return fail(err)
		}
	} else if err := migrator.Verify(ctx, pool); err != nil {
		return fail(err)
	}

	passwordParams := password.DefaultPasswordParams()
	passwordParams.MemoryKiB = cfg.Password.MemoryKiB
	passwordParams.Iterations = cfg.Password.Iterations
	passwordParams.Parallelism = cfg.Password.Parallelism
	hasher, err := password.NewPasswordHasher(passwordParams)
	if err != nil {
		return fail(fmt.Errorf("create password hasher: %w", err))
	}

	identityRepo := postgres.NewIdentityRepository(pool)
	identityService, err := appidentity.NewService(identityRepo, hasher, cfg.Mail.Domain)
	if err != nil {
		return fail(err)
	}

	sessionRepo := postgres.NewSessionRepository(pool)
	authService, err := appauth.NewService(identityRepo, sessionRepo, hasher, cfg.HTTP.SessionTTL)
	if err != nil {
		return fail(fmt.Errorf("create authentication service: %w", err))
	}

	parser, err := mailmime.NewParser(cfg.Mail.MaxMessageBytes)
	if err != nil {
		return fail(fmt.Errorf("create message parser: %w", err))
	}
	builder, err := mailmime.NewBuilder(cfg.Mail.Domain)
	if err != nil {
		return fail(fmt.Errorf("create message builder: %w", err))
	}

	inboundRepo := postgres.NewInboundRepository(pool)
	recipientRouter, err := routing.NewService(inboundRepo, routing.Options{
		Domain:          cfg.Mail.Domain,
		CatchAllEnabled: cfg.Mail.CatchAll.Enabled,
		CatchAllAccount: cfg.Mail.CatchAll.AccountUsername,
	})
	if err != nil {
		return fail(fmt.Errorf("create recipient router: %w", err))
	}
	inboundResolver, err := dnsresolver.New(net.DefaultResolver)
	if err != nil {
		return fail(fmt.Errorf("create inbound DNS resolver: %w", err))
	}
	authEngine, err := emailauth.NewEngine(inboundResolver, cfg.Server.Hostname)
	if err != nil {
		return fail(fmt.Errorf("create inbound authentication engine: %w", err))
	}
	reputation, err := emailauth.NewReputationChecker(inboundResolver, cfg.Security.DNSBLZones)
	if err != nil {
		return fail(fmt.Errorf("create reputation checker: %w", err))
	}
	inboundPolicy, err := inboundpolicy.NewService(authEngine, reputation, inboundpolicy.Options{
		SpamThreshold: cfg.Security.SpamThreshold, DeferOnAuthTempError: cfg.Security.DeferOnAuthTempError,
		EnforceDMARC: cfg.Security.EnforceDMARC, DNSBLScore: cfg.Security.DNSBLScore,
		SPFFailScore: cfg.Security.SPFFailScore, SPFSoftFailScore: cfg.Security.SPFSoftFailScore,
		DKIMFailScore: cfg.Security.DKIMFailScore, DMARCFailScore: cfg.Security.DMARCFailScore,
	})
	if err != nil {
		return fail(fmt.Errorf("create inbound policy service: %w", err))
	}
	inboundService, err := inbound.NewService(recipientRouter, inboundRepo, parser, inboundPolicy, logger, inbound.Options{
		MaxMessageBytes: cfg.Mail.MaxMessageBytes,
	})
	if err != nil {
		return fail(fmt.Errorf("create inbound mail service: %w", err))
	}

	abuseGate, err := abuse.NewGate(abuse.Options{
		MaxConcurrentPerIP: cfg.Abuse.MaxConcurrentPerIP, ConnectionRate: cfg.Abuse.ConnectionRate, ConnectionWindow: cfg.Abuse.ConnectionWindow,
		MessageRate: cfg.Abuse.MessageRate, MessageWindow: cfg.Abuse.MessageWindow, BadRecipientLimit: cfg.Abuse.BadRecipientLimit,
		BadRecipientWindow: cfg.Abuse.BadRecipientWindow, BlockDuration: cfg.Abuse.BlockDuration,
	})
	if err != nil {
		return fail(fmt.Errorf("create SMTP abuse gate: %w", err))
	}

	credentialGate, err := abuse.NewCredentialGate(abuse.CredentialOptions{
		AttemptRate: cfg.Abuse.CredentialAttemptRate, AttemptWindow: cfg.Abuse.CredentialAttemptWindow,
		FailureLimit: cfg.Abuse.CredentialFailureLimit, FailureWindow: cfg.Abuse.CredentialFailureWindow,
		BlockDuration: cfg.Abuse.CredentialBlockDuration,
	})
	if err != nil {
		return fail(fmt.Errorf("create credential abuse gate: %w", err))
	}

	mailboxService, err := mailbox.NewService(postgres.NewMailboxRepository(pool))
	if err != nil {
		return fail(fmt.Errorf("create mailbox service: %w", err))
	}

	var signer submission.MessageSigner
	if cfg.DKIM.Enabled {
		signer, err = dkim.NewSigner(dkim.Config{Domain: cfg.Mail.Domain, Selector: cfg.DKIM.Selector, PrivateKeyFile: cfg.DKIM.PrivateKeyFile})
		if err != nil {
			return fail(fmt.Errorf("create DKIM signer: %w", err))
		}
	} else {
		logger.Warn("DKIM signing is disabled; direct internet delivery will have poor deliverability", "component", "submission")
	}

	submissionRepo := postgres.NewSubmissionRepository(pool, cfg.Mail.Domain)
	submissionService, err := submission.NewService(submissionRepo, submissionRepo, recipientRouter, builder, parser, signer, submission.Options{
		Domain: cfg.Mail.Domain, MaxBytes: cfg.Mail.MaxMessageBytes, MaxRecipients: cfg.SMTP.Submission.MaxRecipients,
	})
	if err != nil {
		return fail(fmt.Errorf("create submission service: %w", err))
	}

	clientCfg := smtpclient.Config{
		HeloName:       cfg.Server.Hostname,
		ConnectTimeout: cfg.Outbound.ConnectTimeout,
		CommandTimeout: cfg.Outbound.CommandTimeout,
		DataTimeout:    cfg.Outbound.DataTimeout,
	}
	var transport appdelivery.Transport
	switch cfg.Outbound.Mode {
	case "relay":
		transport, err = smtpclient.NewRelayTransport(smtpclient.RelayConfig{
			Config:     clientCfg,
			Host:       cfg.Outbound.Relay.Host,
			Port:       cfg.Outbound.Relay.Port,
			Username:   cfg.Outbound.Relay.Username,
			Password:   cfg.Outbound.Relay.Password,
			RequireTLS: cfg.Outbound.Relay.RequireTLS,
		})
	case "direct":
		transport, err = smtpclient.NewDirectTransport(clientCfg, net.DefaultResolver)
	default:
		err = fmt.Errorf("unsupported outbound mode %q", cfg.Outbound.Mode)
	}
	if err != nil {
		return fail(fmt.Errorf("create outbound transport: %w", err))
	}

	deliveryWorker, err := appdelivery.NewWorker(appdelivery.WorkerConfig{
		Domain:       cfg.Mail.Domain,
		Concurrency:  cfg.Outbound.Concurrency,
		BatchSize:    cfg.Outbound.BatchSize,
		PollInterval: cfg.Outbound.PollInterval,
		Lease:        cfg.Outbound.Lease,
		MaxAttempts:  cfg.Outbound.MaxAttempts,
		MaxAge:       cfg.Outbound.MaxAge,
	}, postgres.NewDeliveryRepository(pool), transport, builder, logger)
	if err != nil {
		return fail(fmt.Errorf("create delivery worker: %w", err))
	}

	operationsService, err := operations.NewService(postgres.NewOperationsRepository(pool), metrics, operationsruntime.NewLogSource(logs), startedAt)
	if err != nil {
		return fail(fmt.Errorf("create operations service: %w", err))
	}

	publicURL, err := url.Parse(cfg.HTTP.PublicOrigin)
	if err != nil {
		return fail(fmt.Errorf("parse public origin for diagnostics: %w", err))
	}
	httpsPort := 443
	httpsIsTLS := publicURL.Scheme == "https"
	if publicURL.Port() != "" {
		if value, parseErr := strconv.Atoi(publicURL.Port()); parseErr == nil {
			httpsPort = value
		}
	} else if !httpsIsTLS {
		httpsPort = 80
	}
	diagnosticProbe := diagnosticsadapter.NewProbe(cfg.Operations.DiagnosticTimeout)
	diagnosticsService, err := appdiagnostics.NewService(inboundResolver, diagnosticProbe, diagnosticsadapter.DKIMInspector{}, appdiagnostics.Options{
		Domain: cfg.Mail.Domain, Hostname: cfg.Server.Hostname,
		DKIMEnabled: cfg.DKIM.Enabled, DKIMSelector: cfg.DKIM.Selector, DKIMPrivateKeyFile: cfg.DKIM.PrivateKeyFile,
		SMTPPort: cfg.Operations.DiagnosticSMTPPort, SubmissionEnabled: cfg.SMTP.Submission.Enabled,
		SubmissionPort: cfg.Operations.DiagnosticSubmissionPort, HTTPSHost: publicURL.Hostname(), HTTPSPort: httpsPort,
		HTTPSIsTLS: httpsIsTLS, Timeout: cfg.Operations.DiagnosticTimeout,
	})
	if err != nil {
		return fail(fmt.Errorf("create diagnostics service: %w", err))
	}

	return &App{
		Config: cfg, Logger: logger, DB: pool, Identity: identityService,
		Auth: authService, Inbound: inboundService, Mailbox: mailboxService,
		Submission: submissionService, Delivery: deliveryWorker, Abuse: abuseGate, CredentialAbuse: credentialGate,
		Operations: operationsService, Diagnostics: diagnosticsService, Metrics: metrics, Logs: logs,
	}, nil
}

func (a *App) Close() {
	if a != nil && a.DB != nil {
		a.DB.Close()
	}
}
