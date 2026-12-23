package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"postlane/internal/application/maintenance"
	"postlane/internal/application/operations"
)

func runQueue(ctx context.Context, args []string, stdout, stderr io.Writer, deps Dependencies) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: postlane queue <list|show|retry>")
		return 2
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("queue list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		status := fs.String("status", "", "filter by pending|processing|deferred|delivered|failed|expired")
		limit := fs.Int("limit", 100, "maximum rows")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 0 {
			return 2
		}
		return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
			jobs, err := rt.Operations.ListQueue(ctx, operations.QueueFilter{Status: *status, Limit: *limit})
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "ID\tSTATUS\tRECIPIENT\tATTEMPTS\tUPDATED")
			for _, job := range jobs {
				fmt.Fprintf(w, "%s\t%s\t%s\t%d/g%d\t%s\n", job.ID, job.Status, job.Recipient, job.AttemptCount, job.RetryGeneration, job.UpdatedAt.UTC().Format(time.RFC3339))
			}
			return w.Flush()
		})
	case "show":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "usage: postlane queue show JOB_ID")
			return 2
		}
		return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
			detail, err := rt.Operations.QueueJob(ctx, args[1])
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "job: %s\nstatus: %s\nsender: %s\nrecipient: %s\nsubject: %s\nattempts: %d\nretry generation: %d\nlast error: %s\n", detail.Job.ID, detail.Job.Status, detail.Job.Sender, detail.Job.Recipient, detail.Job.Subject, detail.Job.AttemptCount, detail.Job.RetryGeneration, detail.Job.LastError)
			if len(detail.Attempts) > 0 {
				w := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
				fmt.Fprintln(w, "GEN\tATTEMPT\tOUTCOME\tREMOTE\tSMTP\tFINISHED")
				for _, a := range detail.Attempts {
					fmt.Fprintf(w, "%d\t%d\t%s\t%s\t%d\t%s\n", a.Generation, a.AttemptNumber, a.Outcome, a.RemoteHost, a.SMTPCode, a.FinishedAt.UTC().Format(time.RFC3339))
				}
				return w.Flush()
			}
			return nil
		})
	case "retry":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "usage: postlane queue retry JOB_ID")
			return 2
		}
		return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
			if err := rt.Operations.RetryQueueJob(ctx, args[1]); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "queued retry for %s\n", args[1])
			return nil
		})
	default:
		fmt.Fprintf(stderr, "unknown queue command %q\n", args[0])
		return 2
	}
}

func runDiagnostics(ctx context.Context, args []string, stdout, stderr io.Writer, deps Dependencies) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: postlane diagnostics")
		return 2
	}
	return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
		report := rt.Diagnostics.Run(ctx)
		w := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintf(w, "CHECK\tSTATUS\tSUMMARY\n")
		for _, check := range report.Checks {
			fmt.Fprintf(w, "%s\t%s\t%s\n", check.Name, check.Status, check.Summary)
		}
		if err := w.Flush(); err != nil {
			return err
		}
		_, _, fail := report.Counts()
		if fail > 0 {
			return fmt.Errorf("%d diagnostic checks failed", fail)
		}
		return nil
	})
}

func runStatus(ctx context.Context, args []string, stdout, stderr io.Writer, deps Dependencies) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: postlane status")
		return 2
	}
	return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
		summary, err := rt.Operations.Summary(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "accounts: %d active / %d total\naddresses: %d enabled / %d total\nmessages: %d\nqueue: %d pending, %d processing, %d deferred, %d failed, %d expired\ndatabase: %s\n", summary.AccountsActive, summary.AccountsTotal, summary.AddressesEnabled, summary.AddressesTotal, summary.MessagesTotal, summary.QueuePending, summary.QueueProcessing, summary.QueueDeferred, summary.QueueFailed, summary.QueueExpired, humanBytes(summary.DatabaseBytes))
		return nil
	})
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for value := n / unit; value >= unit && exp < 3; value /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGT"[exp])
}

func runBackup(ctx context.Context, args []string, stdout, stderr io.Writer, deps Dependencies) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: postlane backup <create|verify|restore>")
		return 2
	}
	svc, err := deps.OpenMaintenance(ctx)
	if err != nil {
		printError(stderr, err)
		return 1
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("backup create", flag.ContinueOnError)
		fs.SetOutput(stderr)
		out := fs.String("out", "", "backup archive output path")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if strings.TrimSpace(*out) == "" || fs.NArg() != 0 {
			fmt.Fprintln(stderr, "usage: postlane backup create --out PATH")
			return 2
		}
		result, err := svc.Create(ctx, *out)
		if err != nil {
			printError(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "backup: %s\nmanifest: %s\nsha256: %s\nbytes: %d\npg_dump: %s\n", result.ArchivePath, result.ManifestPath, result.SHA256, result.Bytes, result.PGDumpVersion)
		return 0

	case "verify":
		fs := flag.NewFlagSet("backup verify", flag.ContinueOnError)
		fs.SetOutput(stderr)
		in := fs.String("in", "", "backup archive path")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if strings.TrimSpace(*in) == "" || fs.NArg() != 0 {
			fmt.Fprintln(stderr, "usage: postlane backup verify --in PATH")
			return 2
		}
		result, err := svc.Verify(ctx, *in)
		if err != nil {
			printError(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "archive: %s\nsha256: %s\nbytes: %d\nentries: %d\nmanifest: %t\nmanifest_match: %t\npg_restore: %s\n", result.ArchivePath, result.SHA256, result.Bytes, result.Entries, result.ManifestPresent, result.ManifestMatched, result.PGRestoreVersion)
		return 0

	case "restore":
		fs := flag.NewFlagSet("backup restore", flag.ContinueOnError)
		fs.SetOutput(stderr)
		in := fs.String("in", "", "backup archive path")
		target := fs.String("target-url", "", "target PostgreSQL URL; avoid embedding passwords in this argument")
		targetEnv := fs.String("target-url-env", "", "environment variable containing target PostgreSQL URL")
		yes := fs.Bool("yes", false, "confirm destructive restore")
		allowLive := fs.Bool("allow-configured-target", false, "allow restoring over DATABASE_URL during a controlled outage")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if strings.TrimSpace(*target) != "" && strings.TrimSpace(*targetEnv) != "" {
			fmt.Fprintln(stderr, "choose exactly one of --target-url or --target-url-env")
			return 2
		}
		targetURL := strings.TrimSpace(*target)
		if name := strings.TrimSpace(*targetEnv); name != "" {
			targetURL = strings.TrimSpace(os.Getenv(name))
			if targetURL == "" {
				fmt.Fprintf(stderr, "environment variable %s is empty or unset\n", name)
				return 2
			}
		}
		if strings.TrimSpace(*in) == "" || targetURL == "" || fs.NArg() != 0 {
			fmt.Fprintln(stderr, "usage: postlane backup restore --in PATH (--target-url URL | --target-url-env ENV) --yes [--allow-configured-target]")
			return 2
		}
		result, err := svc.Restore(ctx, maintenance.RestoreInput{ArchivePath: *in, TargetDatabaseURL: targetURL, Confirmed: *yes, AllowConfiguredTarget: *allowLive})
		if err != nil {
			printError(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "restored: %s\ntarget: %s\nat: %s\n", result.ArchivePath, result.Target, result.RestoredAt.UTC().Format(time.RFC3339))
		return 0
	default:
		fmt.Fprintf(stderr, "unknown backup command %q\n", args[0])
		return 2
	}
}

func runDKIM(ctx context.Context, args []string, stdout, stderr io.Writer, deps Dependencies) int {
	if len(args) == 0 || args[0] != "generate" {
		fmt.Fprintln(stderr, "usage: postlane dkim generate --out PATH [--bits 2048] [--force]")
		return 2
	}
	fs := flag.NewFlagSet("dkim generate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "private-key output path")
	bits := fs.Int("bits", 2048, "RSA key size")
	force := fs.Bool("force", false, "replace an existing private-key file")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if strings.TrimSpace(*out) == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "--out is required")
		return 2
	}
	result, err := deps.GenerateDKIM(ctx, *out, *bits, *force)
	if err != nil {
		printError(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "wrote DKIM private key: %s\n", result.PrivateKeyFile)
	fmt.Fprintf(stdout, "publish TXT %s\n%s\n", result.DNSName, result.TXTRecord)
	return 0
}
