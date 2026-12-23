package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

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
	case errors.Is(err, operations.ErrJobExpired):
		fmt.Fprintln(w, "error: "+operations.ErrJobExpired.Error())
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
