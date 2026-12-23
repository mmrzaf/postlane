package bootstrap

import (
	"context"
	"fmt"
	"sync"

	"postlane/internal/adapters/httpweb"
	"postlane/internal/adapters/smtp"
	"postlane/internal/platform/config"
)

type Daemon struct {
	app        *App
	inbound    *smtp.Server
	submission *smtp.SubmissionServer
	web        *httpweb.Server
}

func NewDaemon(app *App) (*Daemon, error) {
	if app == nil {
		return nil, fmt.Errorf("application runtime is required")
	}
	cfg := app.Config

	dataMemory := smtp.NewMemoryBudget(cfg.SMTP.DataMemoryBytes)

	inboundServer, err := smtp.NewServer(smtp.Config{
		Hostname:         cfg.Server.Hostname,
		ListenAddress:    cfg.SMTP.Inbound.ListenAddress,
		MaxConnections:   cfg.SMTP.Inbound.MaxConnections,
		MaxRecipients:    cfg.SMTP.Inbound.MaxRecipients,
		MaxMessageBytes:  cfg.Mail.MaxMessageBytes,
		MaxCommandBytes:  cfg.SMTP.Inbound.MaxCommandBytes,
		MaxDataLineBytes: cfg.SMTP.Inbound.MaxDataLineBytes,
		IdleTimeout:      cfg.SMTP.Inbound.IdleTimeout,
		CommandTimeout:   cfg.SMTP.Inbound.CommandTimeout,
		DataTimeout:      cfg.SMTP.Inbound.DataTimeout,
		TLSCertFile:      cfg.SMTP.Inbound.TLS.CertFile,
		TLSKeyFile:       cfg.SMTP.Inbound.TLS.KeyFile,
		TrafficGate:      app.Abuse,
		Metrics:          app.Metrics,
		Memory:           dataMemory,
	}, app.Inbound, app.Logger)
	if err != nil {
		return nil, fmt.Errorf("create SMTP receiver: %w", err)
	}

	var submissionServer *smtp.SubmissionServer
	if cfg.SMTP.Submission.Enabled {
		submissionServer, err = smtp.NewSubmissionServer(smtp.SubmissionConfig{
			Hostname:         cfg.Server.Hostname,
			ListenAddress:    cfg.SMTP.Submission.ListenAddress,
			MaxConnections:   cfg.SMTP.Submission.MaxConnections,
			MaxRecipients:    cfg.SMTP.Submission.MaxRecipients,
			MaxMessageBytes:  cfg.Mail.MaxMessageBytes,
			MaxCommandBytes:  cfg.SMTP.Submission.MaxCommandBytes,
			MaxDataLineBytes: cfg.SMTP.Submission.MaxDataLineBytes,
			MaxAuthAttempts:  cfg.SMTP.Submission.MaxAuthAttempts,
			IdleTimeout:      cfg.SMTP.Submission.IdleTimeout,
			CommandTimeout:   cfg.SMTP.Submission.CommandTimeout,
			DataTimeout:      cfg.SMTP.Submission.DataTimeout,
			TLSCertFile:      cfg.SMTP.Submission.TLS.CertFile,
			TLSKeyFile:       cfg.SMTP.Submission.TLS.KeyFile,
			TrafficGate:      app.Abuse,
			Metrics:          app.Metrics,
			Memory:           dataMemory,
		}, app.Auth, app.Submission, app.CredentialAbuse, app.Logger)
		if err != nil {
			return nil, fmt.Errorf("create SMTP submission server: %w", err)
		}
	}

	webServer, err := httpweb.NewServer(httpweb.Config{
		ListenAddress: cfg.HTTP.ListenAddress, PublicOrigin: cfg.HTTP.PublicOrigin, Domain: cfg.Mail.Domain, AdminMFAOptional: !cfg.HTTP.AdminRequireMFA,
		TrustedProxyCIDRs: cfg.HTTP.TrustedProxyCIDRs,
		ReadHeaderTimeout: cfg.HTTP.ReadHeaderTimeout, ReadTimeout: cfg.HTTP.ReadTimeout,
		WriteTimeout: cfg.HTTP.WriteTimeout, TransferTimeout: cfg.HTTP.TransferTimeout, IdleTimeout: cfg.HTTP.IdleTimeout, MaxMessageBytes: cfg.Mail.MaxMessageBytes, MaxHeaderBytes: cfg.HTTP.MaxHeaderBytes,
		MetricsToken: cfg.Operations.MetricsToken, Hostname: cfg.Server.Hostname,
		DKIMSelector: cfg.DKIM.Selector, CatchAllEnabled: cfg.Mail.CatchAll.Enabled,
		CatchAllAccount: cfg.Mail.CatchAll.AccountUsername, MailboxQuotaBytes: cfg.Storage.MailboxQuotaBytes, SystemStorageBytes: cfg.Storage.SystemMaxBytes, Brand: webBrand(cfg.Brand),
		DefaultZone: cfg.HTTP.DefaultTimeZone,
	}, httpweb.Dependencies{
		Auth: app.Auth, Mailbox: app.Mailbox, Submission: app.Submission, Identity: app.Identity, MFA: app.MFA,
		Operations: app.Operations, Diagnostics: app.Diagnostics, Credentials: app.CredentialAbuse, Statuses: app.Statuses, Metrics: app.Metrics, Logger: app.Logger,
	})
	if err != nil {
		return nil, fmt.Errorf("create webmail server: %w", err)
	}

	return &Daemon{app: app, inbound: inboundServer, submission: submissionServer, web: webServer}, nil
}

func (d *Daemon) Run(ctx context.Context) error {
	if err := d.app.Inbound.Preflight(ctx); err != nil {
		return fmt.Errorf("inbound mail preflight: %w", err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	runners := []func(context.Context) error{
		d.inbound.ListenAndServe,
		d.web.Run,
		d.app.Delivery.Run,
		d.app.Housekeeping.Run,
	}
	if d.submission != nil {
		runners = append(runners, d.submission.ListenAndServe)
	}

	results := make(chan error, len(runners))
	var wg sync.WaitGroup
	for _, runner := range runners {
		runner := runner
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- runner(runCtx)
		}()
	}

	first := <-results
	cancel()
	wg.Wait()
	if ctx.Err() != nil {
		return nil
	}
	if first != nil {
		return first
	}
	return nil
}

func webBrand(brand config.BrandConfig) httpweb.Brand {
	asset := func(a *config.BrandAsset) *httpweb.BrandAsset {
		if a == nil {
			return nil
		}
		return &httpweb.BrandAsset{Data: a.Data, ContentType: a.ContentType}
	}
	return httpweb.Brand{
		Name: brand.Name, Named: brand.Named, LoginNotice: brand.LoginNotice, Accent: brand.Accent, AccentForeground: brand.AccentForeground,
		DarkAccent: brand.DarkAccent, DarkAccentForeground: brand.DarkAccentForeground,
		Logo: asset(brand.Logo), Favicon: asset(brand.Favicon),
	}
}
