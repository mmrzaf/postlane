package bootstrap

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"

	"postlane/internal/adapters/cli"
	"postlane/internal/adapters/pgbackup"
	"postlane/internal/application/maintenance"
	"postlane/internal/platform/config"
	"postlane/internal/platform/database"
	"postlane/internal/platform/dkim"
)

// RunCLI is the process-level composition root for operator commands. The CLI
// adapter only knows the application surface it consumes; configuration,
// database ownership, logging, and daemon construction stay here.
func RunCLI(ctx context.Context, args []string, stdin *os.File, stdout, stderr io.Writer) int {
	deps := cli.Dependencies{
		OpenMaintenance: func(ctx context.Context) (*maintenance.Service, error) {
			databaseURL, err := config.LoadDatabaseURL()
			if err != nil {
				return nil, err
			}
			backend, err := pgbackup.New(pgbackup.Config{DatabaseURL: databaseURL})
			if err != nil {
				return nil, err
			}
			return maintenance.NewService(backend)
		},
		OpenRuntime: func(ctx context.Context) (*cli.Runtime, error) {
			cfg, logger, err := loadEnvironment(stderr)
			if err != nil {
				return nil, err
			}
			app, err := Open(ctx, cfg, logger)
			if err != nil {
				return nil, err
			}
			return &cli.Runtime{
				Domain: app.Config.Mail.Domain, Identity: app.Identity, Auth: app.Auth, MFA: app.MFA, Operations: app.Operations, Diagnostics: app.Diagnostics, Close: app.Close,
			}, nil
		},
		Migrate: func(ctx context.Context) error {
			cfg, logger, err := loadEnvironment(stderr)
			if err != nil {
				return err
			}
			pool, err := database.Open(ctx, cfg.Database, logger)
			if err != nil {
				return err
			}
			defer pool.Close()
			return database.NewMigrator(logger).Apply(ctx, pool)
		},
		GenerateDKIM: func(ctx context.Context, path string, bits int, force bool) (cli.DKIMResult, error) {
			identity, err := config.LoadDKIMIdentity()
			if err != nil {
				return cli.DKIMResult{}, err
			}
			privatePEM, publicKey, err := dkim.GenerateRSA(bits)
			if err != nil {
				return cli.DKIMResult{}, err
			}
			flags := os.O_WRONLY | os.O_CREATE
			if force {
				flags |= os.O_TRUNC
			} else {
				flags |= os.O_EXCL
			}
			file, err := os.OpenFile(path, flags, 0o600)
			if err != nil {
				return cli.DKIMResult{}, fmt.Errorf("create DKIM private key: %w", err)
			}
			// Replacing a key keeps the old file's mode, which may be wider.
			if err := file.Chmod(0o600); err != nil {
				_ = file.Close()
				return cli.DKIMResult{}, fmt.Errorf("restrict DKIM private key: %w", err)
			}
			if _, err := file.Write(privatePEM); err != nil {
				_ = file.Close()
				return cli.DKIMResult{}, fmt.Errorf("write DKIM private key: %w", err)
			}
			if err := file.Close(); err != nil {
				return cli.DKIMResult{}, fmt.Errorf("close DKIM private key: %w", err)
			}
			return cli.DKIMResult{
				DNSName:        identity.Selector + "._domainkey." + identity.Domain,
				TXTRecord:      dkim.PublicRecord(publicKey),
				PrivateKeyFile: path,
			}, nil
		},
		Serve: func(ctx context.Context) error {
			cfg, logger, err := loadEnvironment(stderr)
			if err != nil {
				return err
			}
			app, err := Open(ctx, cfg, logger)
			if err != nil {
				return err
			}
			defer app.Close()
			daemon, err := NewDaemon(app)
			if err != nil {
				return err
			}
			return daemon.Run(ctx)
		},
	}
	return cli.Run(ctx, args, stdin, stdout, stderr, deps)
}

func loadEnvironment(logWriter io.Writer) (config.Config, *slog.Logger, error) {
	cfg, err := config.Load()
	if err != nil {
		return config.Config{}, nil, err
	}
	return cfg, newLogger(logWriter, cfg), nil
}

func newLogger(w io.Writer, cfg config.Config) *slog.Logger {
	opts := &slog.HandlerOptions{Level: cfg.LogLevel}
	if cfg.LogFormat == "text" {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}
