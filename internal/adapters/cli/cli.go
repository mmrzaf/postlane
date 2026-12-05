package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	appauth "postlane/internal/application/auth"
	appdiagnostics "postlane/internal/application/diagnostics"
	appidentity "postlane/internal/application/identity"
	"postlane/internal/application/maintenance"
	"postlane/internal/application/mfa"
	"postlane/internal/application/operations"
	domainidentity "postlane/internal/domain/identity"
	"postlane/internal/platform/buildinfo"
)

// Runtime is the narrow application surface required by operator commands.
// Composition and infrastructure ownership remain outside the CLI adapter.
type Runtime struct {
	Domain      string
	Identity    *appidentity.Service
	Auth        *appauth.Service
	MFA         *mfa.Service
	Operations  *operations.Service
	Diagnostics *appdiagnostics.Service
	Close       func()
}

type DKIMResult struct {
	DNSName        string
	TXTRecord      string
	PrivateKeyFile string
}

type Dependencies struct {
	OpenRuntime     func(context.Context) (*Runtime, error)
	OpenMaintenance func(context.Context) (*maintenance.Service, error)
	Migrate         func(context.Context) error
	Serve           func(context.Context) error
	GenerateDKIM    func(context.Context, string, int, bool) (DKIMResult, error)
}

func (d Dependencies) validate(command string) error {
	var ok bool
	switch command {
	case "migrate":
		ok = d.Migrate != nil
	case "serve":
		ok = d.Serve != nil
	case "dkim":
		ok = d.GenerateDKIM != nil
	case "backup":
		ok = d.OpenMaintenance != nil
	default:
		ok = d.OpenRuntime != nil
	}
	if !ok {
		return fmt.Errorf("CLI dependency for %s is unavailable", command)
	}
	return nil
}

func Run(ctx context.Context, args []string, stdin *os.File, stdout, stderr io.Writer, deps Dependencies) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	case "version":
		fmt.Fprintln(stdout, buildinfo.String())
		return 0
	case "migrate", "serve", "init", "admin", "account", "app", "address", "queue", "diagnostics", "status", "dkim", "backup":
		if err := deps.validate(args[0]); err != nil {
			printError(stderr, err)
			return 1
		}
	}

	switch args[0] {
	case "migrate":
		return runMigrate(ctx, stderr, deps)
	case "serve":
		return runServe(ctx, stderr, deps)
	case "init":
		return runInit(ctx, args[1:], stdin, stdout, stderr, deps)
	case "admin":
		return runAdmin(ctx, args[1:], stdin, stdout, stderr, deps)
	case "account":
		return runAccount(ctx, args[1:], stdin, stdout, stderr, deps)
	case "app":
		return runApp(ctx, args[1:], stdout, stderr, deps)
	case "address":
		return runAddress(ctx, args[1:], stdout, stderr, deps)
	case "queue":
		return runQueue(ctx, args[1:], stdout, stderr, deps)
	case "diagnostics":
		return runDiagnostics(ctx, args[1:], stdout, stderr, deps)
	case "status":
		return runStatus(ctx, args[1:], stdout, stderr, deps)
	case "dkim":
		return runDKIM(ctx, args[1:], stdout, stderr, deps)
	case "backup":
		return runBackup(ctx, args[1:], stdout, stderr, deps)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func runInit(ctx context.Context, args []string, stdin *os.File, stdout, stderr io.Writer, deps Dependencies) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)

	username := fs.String("username", "admin", "administrator username")
	address := fs.String("address", "", "administrator email address; defaults to admin@configured-domain")
	name := fs.String("name", "Administrator", "display name")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "init does not accept positional arguments")
		return 2
	}

	return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
		if *address == "" {
			*address = "admin@" + rt.Domain
		}

		password, err := readPassword(stdin, stderr, true)
		if err != nil {
			return err
		}

		account, addr, err := rt.Identity.BootstrapAdmin(ctx, appidentity.CreateAccountInput{
			Username:    *username,
			DisplayName: *name,
			Address:     *address,
			Password:    password,
			Role:        domainidentity.RoleAdmin,
		})
		if err != nil {
			return err
		}

		fmt.Fprintf(stdout, "created administrator %s <%s>\n", account.Username, rt.Identity.FullAddress(addr.LocalPart))
		return nil
	})
}

func runAdmin(ctx context.Context, args []string, stdin *os.File, stdout, stderr io.Writer, deps Dependencies) int {
	if len(args) == 0 || args[0] != "create" {
		fmt.Fprintln(stderr, "usage: postlane admin create --username USER --address ADDRESS [--name NAME]")
		return 2
	}

	fs := flag.NewFlagSet("admin create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	username := fs.String("username", "", "administrator username")
	address := fs.String("address", "", "administrator email address")
	name := fs.String("name", "Administrator", "display name")

	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *username == "" || *address == "" || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "--username and --address are required")
		return 2
	}

	return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
		password, err := readPassword(stdin, stderr, true)
		if err != nil {
			return err
		}
		account, addr, err := rt.Identity.CreateAccount(ctx, appidentity.CreateAccountInput{
			Username:    *username,
			DisplayName: *name,
			Address:     *address,
			Password:    password,
			Role:        domainidentity.RoleAdmin,
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "created administrator %s <%s>\n", account.Username, rt.Identity.FullAddress(addr.LocalPart))
		return nil
	})
}

func runAccount(ctx context.Context, args []string, stdin *os.File, stdout, stderr io.Writer, deps Dependencies) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: postlane account <add|list|enable|disable|password|mfa-reset>")
		return 2
	}

	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("account add", flag.ContinueOnError)
		fs.SetOutput(stderr)
		username := fs.String("username", "", "account username")
		address := fs.String("address", "", "initial email address")
		name := fs.String("name", "", "display name")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *username == "" || *address == "" || *name == "" || fs.NArg() != 0 {
			fmt.Fprintln(stderr, "--username, --address, and --name are required")
			return 2
		}
		return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
			password, err := readPassword(stdin, stderr, true)
			if err != nil {
				return err
			}
			account, addr, err := rt.Identity.CreateAccount(ctx, appidentity.CreateAccountInput{
				Username:    *username,
				DisplayName: *name,
				Address:     *address,
				Password:    password,
				Role:        domainidentity.RoleUser,
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "created account %s <%s>\n", account.Username, rt.Identity.FullAddress(addr.LocalPart))
			return nil
		})

	case "list":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "usage: postlane account list")
			return 2
		}
		return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
			accounts, err := rt.Identity.ListAccounts(ctx)
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "USERNAME\tNAME\tROLE\tKIND\tSTATUS")
			for _, account := range accounts {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", account.Username, account.DisplayName, account.Role, account.Kind, account.Status)
			}
			return w.Flush()
		})

	case "enable", "disable":
		if len(args) != 2 {
			fmt.Fprintf(stderr, "usage: postlane account %s USERNAME\n", args[0])
			return 2
		}
		status := domainidentity.StatusActive
		if args[0] == "disable" {
			status = domainidentity.StatusDisabled
		}
		return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
			if err := rt.Identity.SetAccountStatus(ctx, args[1], status); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "%sd account %s\n", args[0], args[1])
			return nil
		})

	case "password":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "usage: postlane account password USERNAME")
			return 2
		}
		return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
			password, err := readPassword(stdin, stderr, true)
			if err != nil {
				return err
			}
			if err := rt.Identity.SetPassword(ctx, args[1], password); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "updated password for %s\n", args[1])
			return nil
		})

	case "mfa-reset":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "usage: postlane account mfa-reset USERNAME")
			return 2
		}
		return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
			if rt.MFA == nil {
				return errors.New("MFA service is unavailable")
			}
			account, err := rt.Identity.FindAccount(ctx, args[1])
			if err != nil {
				return err
			}
			if err := rt.MFA.Disable(ctx, account.ID); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "reset two-factor authentication and revoked web sessions for %s\n", account.Username)
			return nil
		})
	default:
		fmt.Fprintf(stderr, "unknown account command %q\n", args[0])
		return 2
	}
}

func runAddress(ctx context.Context, args []string, stdout, stderr io.Writer, deps Dependencies) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: postlane address <add|assign|unassign|list|enable|disable|remove>")
		return 2
	}

	switch args[0] {
	case "add":
		if len(args) != 2 || strings.HasPrefix(args[1], "-") {
			fmt.Fprintln(stderr, "usage: postlane address add ADDRESS")
			return 2
		}
		return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
			address, err := rt.Identity.CreateAddress(ctx, args[1])
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "created address %s\n", rt.Identity.FullAddress(address.LocalPart))
			return nil
		})

	case "assign":
		fs := flag.NewFlagSet("address assign", flag.ContinueOnError)
		fs.SetOutput(stderr)
		account := fs.String("account", "", "target account username")
		receive := fs.Bool("receive", true, "allow this account to receive mail sent to the address")
		send := fs.Bool("send", true, "allow this account to send from the address")
		defaultSender := fs.Bool("default", false, "make this the account's default sender")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *account == "" || fs.NArg() != 1 {
			fmt.Fprintln(stderr, "usage: postlane address assign --account USERNAME [--receive=true] [--send=true] [--default=false] ADDRESS")
			return 2
		}
		address := fs.Arg(0)
		return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
			if err := rt.Identity.AssignAddress(ctx, appidentity.AssignmentInput{
				Address:         address,
				Username:        *account,
				CanReceive:      *receive,
				CanSend:         *send,
				IsDefaultSender: *defaultSender,
			}); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "assigned %s to %s\n", address, *account)
			return nil
		})

	case "unassign":
		fs := flag.NewFlagSet("address unassign", flag.ContinueOnError)
		fs.SetOutput(stderr)
		account := fs.String("account", "", "account username")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *account == "" || fs.NArg() != 1 {
			fmt.Fprintln(stderr, "usage: postlane address unassign --account USERNAME ADDRESS")
			return 2
		}
		address := fs.Arg(0)
		return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
			if err := rt.Identity.UnassignAddress(ctx, address, *account); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "unassigned %s from %s\n", address, *account)
			return nil
		})

	case "list":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "usage: postlane address list")
			return 2
		}
		return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
			bindings, err := rt.Identity.ListAddressBindings(ctx)
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "ADDRESS\tENABLED\tACCOUNT\tRECEIVE\tSEND\tDEFAULT")
			for _, binding := range bindings {
				account := binding.AccountUsername
				if account == "" {
					account = "-"
				}
				fmt.Fprintf(
					w,
					"%s\t%t\t%s\t%t\t%t\t%t\n",
					rt.Identity.FullAddress(binding.Address.LocalPart),
					binding.Address.Enabled,
					account,
					binding.CanReceive,
					binding.CanSend,
					binding.IsDefaultSender,
				)
			}
			return w.Flush()
		})

	case "enable", "disable":
		if len(args) != 2 || strings.HasPrefix(args[1], "-") {
			fmt.Fprintf(stderr, "usage: postlane address %s ADDRESS\n", args[0])
			return 2
		}
		enabled := args[0] == "enable"
		return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
			if err := rt.Identity.SetAddressEnabled(ctx, args[1], enabled); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "%sd address %s\n", args[0], args[1])
			return nil
		})

	case "remove":
		fs := flag.NewFlagSet("address remove", flag.ContinueOnError)
		fs.SetOutput(stderr)
		force := fs.Bool("force", false, "delete even when assigned to accounts")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(stderr, "usage: postlane address remove [--force] ADDRESS")
			return 2
		}
		address := fs.Arg(0)
		return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
			if err := rt.Identity.DeleteAddress(ctx, address, *force); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "removed address %s\n", address)
			return nil
		})

	default:
		fmt.Fprintf(stderr, "unknown address command %q\n", args[0])
		return 2
	}
}

func runQueue(ctx context.Context, args []string, stdout, stderr io.Writer, deps Dependencies) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: postlane queue <list|show|retry>")
		return 2
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("queue list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		status := fs.String("status", "", "filter by pending|processing|deferred|delivered|failed")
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
		fmt.Fprintf(stdout, "uptime: %s\naccounts: %d active / %d total\naddresses: %d enabled / %d total\nmessages: %d\nqueue: %d pending, %d processing, %d deferred, %d failed\ndatabase: %s\n", summary.Uptime.Round(time.Second), summary.AccountsActive, summary.AccountsTotal, summary.AddressesEnabled, summary.AddressesTotal, summary.MessagesTotal, summary.QueuePending, summary.QueueProcessing, summary.QueueDeferred, summary.QueueFailed, humanBytes(summary.DatabaseBytes))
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

func runServe(ctx context.Context, stderr io.Writer, deps Dependencies) int {
	if err := deps.Serve(ctx); err != nil {
		printError(stderr, err)
		return 1
	}
	return 0
}

func runWithRuntime(ctx context.Context, stderr io.Writer, deps Dependencies, fn func(*Runtime) error) int {
	rt, err := deps.OpenRuntime(ctx)
	if err != nil {
		printError(stderr, err)
		return 1
	}
	if rt == nil || rt.Identity == nil || rt.Operations == nil || rt.Diagnostics == nil || rt.Close == nil {
		printError(stderr, errors.New("CLI runtime is incomplete"))
		return 1
	}
	defer rt.Close()

	if err := fn(rt); err != nil {
		printError(stderr, err)
		return 1
	}
	return 0
}

func runMigrate(ctx context.Context, stderr io.Writer, deps Dependencies) int {
	if err := deps.Migrate(ctx); err != nil {
		printError(stderr, err)
		return 1
	}
	return 0
}

func printError(w io.Writer, err error) {
	switch {
	case errors.Is(err, domainidentity.ErrBootstrapAlreadyComplete):
		fmt.Fprintln(w, "error: bootstrap is already complete; use `admin create` or `account add`")
	case errors.Is(err, domainidentity.ErrBootstrapRequired):
		fmt.Fprintln(w, "error: run `postlane init` before creating additional accounts")
	case errors.Is(err, domainidentity.ErrUsernameConflict):
		fmt.Fprintln(w, "error: username already exists")
	case errors.Is(err, domainidentity.ErrAddressConflict):
		fmt.Fprintln(w, "error: address already exists")
	case errors.Is(err, domainidentity.ErrAccountNotFound):
		fmt.Fprintln(w, "error: account not found")
	case errors.Is(err, domainidentity.ErrAddressNotFound):
		fmt.Fprintln(w, "error: address not found")
	case errors.Is(err, domainidentity.ErrAddressInUse):
		fmt.Fprintln(w, "error: address is assigned to an account; pass --force to remove it")
	case errors.Is(err, domainidentity.ErrAssignmentNotFound):
		fmt.Fprintln(w, "error: address is not assigned to that account")
	case errors.Is(err, domainidentity.ErrInvalidPassword):
		fmt.Fprintln(w, "error: password must be between 12 and 1024 bytes")
	case errors.Is(err, operations.ErrJobNotFound):
		fmt.Fprintln(w, "error: delivery job not found")
	case errors.Is(err, operations.ErrJobBusy):
		fmt.Fprintln(w, "error: delivery job is currently processing")
	case errors.Is(err, operations.ErrJobNotRetryable):
		fmt.Fprintln(w, "error: only failed or deferred delivery jobs can be retried")
	default:
		fmt.Fprintf(w, "error: %s\n", strings.TrimSpace(err.Error()))
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, "%s\n\n", buildinfo.String())
	fmt.Fprint(w, `
Usage:
  postlane version
  postlane serve
  postlane migrate
  postlane init [--username admin] [--address admin@example.com] [--name Administrator]
  postlane admin create --username USER --address ADDRESS [--name NAME]
  postlane account add --username USER --address ADDRESS --name NAME
  postlane account list
  postlane account enable USER
  postlane account disable USER
  postlane account password USER
  postlane account mfa-reset USER
  postlane app create --username NAME --address ADDRESS [--name DISPLAY] [--ttl 10m]
  postlane app credential create|list|revoke NAME ...
  postlane address add ADDRESS
  postlane address assign --account USER [--receive=true] [--send=true] [--default=false] ADDRESS
  postlane address unassign --account USER ADDRESS
  postlane address list
  postlane address enable ADDRESS
  postlane address disable ADDRESS
  postlane address remove [--force] ADDRESS
  postlane status
  postlane diagnostics
  postlane queue list [--status STATUS] [--limit N]
  postlane queue show JOB_ID
  postlane queue retry JOB_ID
  postlane dkim generate --out PATH [--bits 2048] [--force]
  postlane backup create --out PATH
  postlane backup verify --in PATH
  postlane backup restore --in PATH (--target-url URL | --target-url-env ENV) --yes [--allow-configured-target]

Configuration is read from environment variables. See .env.example.
`)
}
