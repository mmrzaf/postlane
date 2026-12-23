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
	"postlane/internal/application/housekeeping"
	appidentity "postlane/internal/application/identity"
	"postlane/internal/application/inbound"
	"postlane/internal/application/inboundpolicy"
	"postlane/internal/application/mailbox"
	"postlane/internal/application/mfa"
	"postlane/internal/application/operations"
	"postlane/internal/application/routing"
	appstorage "postlane/internal/application/storage"
	"postlane/internal/application/submission"
	"postlane/internal/platform/config"
	"postlane/internal/platform/database"
	"postlane/internal/platform/dkim"
	mailmime "postlane/internal/platform/mime"
	"postlane/internal/platform/observability"
	"postlane/internal/platform/password"
	"postlane/internal/platform/secretbox"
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
	MFA             *mfa.Service
	Submission      *submission.Service
	Delivery        *appdelivery.Worker
	Statuses        *appdelivery.StatusService
	Housekeeping    *housekeeping.Service
	Abuse           *abuse.Gate
	CredentialAbuse *abuse.CredentialGate
	Operations      *operations.Service
	Diagnostics     *appdiagnostics.Service
	Metrics         *observability.Metrics
	Logs            *observability.LogStore
}

// secondFactorLimits bounds wrong authenticator and recovery codes for one
// account. Ten guesses an hour leave a six-digit code far out of reach, and
// nobody mistypes that often.
var secondFactorLimits = abuse.CredentialOptions{
	SourceAttemptRate: 10, SourceAttemptWindow: time.Minute,
	AttemptRate: 10, AttemptWindow: time.Minute,
	FailureLimit: 10, FailureWindow: time.Hour,
	BlockDuration: time.Hour,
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
	passwordParams.MaxConcurrent = cfg.Password.MaxConcurrent
	hasher, err := password.NewPasswordHasher(passwordParams)
	if err != nil {
		return fail(fmt.Errorf("create password hasher: %w", err))
	}

	identityRepo := postgres.NewIdentityRepository(pool)
	identityService, err := appidentity.NewService(identityRepo, hasher, cfg.Mail.Domain)
	if err != nil {
		return fail(err)
	}

	mfaBox, err := secretbox.New(cfg.Security.MFAMasterKey)
	if err != nil {
		return fail(fmt.Errorf("configure MFA secret encryption: %w", err))
	}
	codeGate, err := abuse.NewCredentialGate(secondFactorLimits)
	if err != nil {
		return fail(fmt.Errorf("create second-factor abuse gate: %w", err))
	}
	mfaService, err := mfa.NewService(postgres.NewMFARepository(pool), mfaBox, codeGate, cfg.Brand.Name)
	if err != nil {
		return fail(fmt.Errorf("create MFA service: %w", err))
	}

	sessionRepo := postgres.NewSessionRepository(pool)
	authService, err := appauth.NewService(identityRepo, sessionRepo, hasher, mfaService, cfg.HTTP.SessionTTL)
	if err != nil {
		return fail(fmt.Errorf("create authentication service: %w", err))
	}
	authService.WithAppCredentials(postgres.NewAppCredentialRepository(pool))

	parser, err := mailmime.NewParser(cfg.Mail.MaxMessageBytes)
	if err != nil {
		return fail(fmt.Errorf("create message parser: %w", err))
	}
	builder, err := mailmime.NewBuilder(cfg.Mail.Domain)
	if err != nil {
		return fail(fmt.Errorf("create message builder: %w", err))
	}

	storageLimits := appstorage.Limits{
		MailboxQuotaBytes:         cfg.Storage.MailboxQuotaBytes,
		MailboxSystemReserveBytes: cfg.Storage.MailboxSystemReserveBytes,
		SystemMaxBytes:            cfg.Storage.SystemMaxBytes,
	}
	inboundRepo := postgres.NewInboundRepository(pool, storageLimits)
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
		LocalDomain: cfg.Mail.Domain, SpamThreshold: cfg.Security.SpamThreshold, DeferOnAuthTempError: cfg.Security.DeferOnAuthTempError,
		EnforceDMARC: cfg.Security.EnforceDMARC, DNSBLScore: cfg.Security.DNSBLScore,
		SPFFailScore: cfg.Security.SPFFailScore, SPFSoftFailScore: cfg.Security.SPFSoftFailScore,
		DKIMFailScore: cfg.Security.DKIMFailScore, DMARCFailScore: cfg.Security.DMARCFailScore,
	})
	if err != nil {
		return fail(fmt.Errorf("create inbound policy service: %w", err))
	}
	inboundService, err := inbound.NewService(recipientRouter, inboundRepo, parser, inboundPolicy, logger, inbound.Options{
		MaxMessageBytes: cfg.Mail.MaxMessageBytes, Hostname: cfg.Server.Hostname,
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
		SourceAttemptRate: cfg.Abuse.CredentialSourceAttemptRate, SourceAttemptWindow: cfg.Abuse.CredentialSourceAttemptWindow,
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

	signer, err := dkim.NewSigner(dkim.Config{Domain: cfg.Mail.Domain, Selector: cfg.DKIM.Selector, PrivateKeyFile: cfg.DKIM.PrivateKeyFile})
	if err != nil {
		return fail(fmt.Errorf("create DKIM signer: %w", err))
	}

	submissionRepo := postgres.NewSubmissionRepository(pool, cfg.Mail.Domain, storageLimits)
	submissionService, err := submission.NewService(submissionRepo, submissionRepo, recipientRouter, builder, parser, signer, submission.Options{
		Domain: cfg.Mail.Domain, MaxBytes: cfg.Mail.MaxMessageBytes, MaxRecipients: cfg.SMTP.Submission.MaxRecipients,
		AccountMessageRate: cfg.Outbound.AccountMessageRate, AccountMessageWindow: cfg.Outbound.AccountMessageWindow,
		AccountRecipientRate: cfg.Outbound.AccountRecipientRate, AccountRecipientWindow: cfg.Outbound.AccountRecipientWindow,
		ApplicationMessageRate: cfg.Outbound.ApplicationMessageRate, ApplicationRecipientRate: cfg.Outbound.ApplicationRecipientRate,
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
	transport, err := smtpclient.NewDirectTransport(smtpclient.DirectConfig{
		Config:             clientCfg,
		MTASTSTimeout:      cfg.Outbound.MTASTSTimeout,
		MTASTSCacheEntries: cfg.Outbound.MTASTSCacheEntries,
	}, net.DefaultResolver, postgres.NewTransportSecurityRepository(pool))
	if err != nil {
		return fail(fmt.Errorf("create direct outbound transport: %w", err))
	}

	deliveryRepo := postgres.NewDeliveryRepository(pool, storageLimits)
	statusService, err := appdelivery.NewStatusService(deliveryRepo)
	if err != nil {
		return fail(fmt.Errorf("create delivery status service: %w", err))
	}
	deliveryWorker, err := appdelivery.NewWorker(appdelivery.WorkerConfig{
		Domain:       cfg.Mail.Domain,
		Concurrency:  cfg.Outbound.Concurrency,
		BatchSize:    cfg.Outbound.BatchSize,
		PollInterval: cfg.Outbound.PollInterval,
		Lease:        cfg.Outbound.Lease,
		MaxAttempts:  cfg.Outbound.MaxAttempts,
		MaxAge:       cfg.Outbound.MaxAge,
	}, deliveryRepo, transport, builder, logger)
	if err != nil {
		return fail(fmt.Errorf("create delivery worker: %w", err))
	}

	housekeepingService, err := housekeeping.NewService(postgres.NewHousekeepingRepository(pool), housekeeping.Config{
		TrashRetention: cfg.Storage.TrashRetention, DeliveryHistoryRetention: cfg.Storage.DeliveryHistoryRetention,
		Interval: cfg.Storage.JanitorInterval, BatchSize: cfg.Storage.JanitorBatchSize, MaxBatchesPerRun: 10,
	}, logger)
	if err != nil {
		return fail(fmt.Errorf("create storage housekeeping service: %w", err))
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
	diagnosticsService, err := appdiagnostics.NewService(inboundResolver, diagnosticProbe, diagnosticsadapter.DKIMInspector{}, recipientRouter, appdiagnostics.Options{
		Domain: cfg.Mail.Domain, Hostname: cfg.Server.Hostname,
		DKIMSelector: cfg.DKIM.Selector, DKIMPrivateKeyFile: cfg.DKIM.PrivateKeyFile,
		SMTPPort: cfg.Operations.DiagnosticSMTPPort, SubmissionEnabled: cfg.SMTP.Submission.Enabled,
		SubmissionPort: cfg.Operations.DiagnosticSubmissionPort, HTTPSHost: publicURL.Hostname(), HTTPSPort: httpsPort,
		HTTPSIsTLS: httpsIsTLS, Timeout: cfg.Operations.DiagnosticTimeout,
	})
	if err != nil {
		return fail(fmt.Errorf("create diagnostics service: %w", err))
	}

	return &App{
		Config: cfg, Logger: logger, DB: pool, Identity: identityService,
		Auth: authService, Inbound: inboundService, Mailbox: mailboxService, MFA: mfaService,
		Submission: submissionService, Delivery: deliveryWorker, Statuses: statusService, Housekeeping: housekeepingService, Abuse: abuseGate, CredentialAbuse: credentialGate,
		Operations: operationsService, Diagnostics: diagnosticsService, Metrics: metrics, Logs: logs,
	}, nil
}

func (a *App) Close() {
	if a != nil && a.DB != nil {
		a.DB.Close()
	}
}
