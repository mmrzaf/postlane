package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	appauth "postlane/internal/application/auth"
	appidentity "postlane/internal/application/identity"
)

const appUsage = `usage:
  postlane app create --username NAME --address ADDRESS [--name DISPLAY] [--ttl 10m]
  postlane app credential create NAME LABEL
  postlane app credential list NAME
  postlane app credential revoke NAME KEY_ID`

// runApp manages application accounts: the non-human senders a business backend
// uses for OTP, password-reset and invoice mail.
func runApp(ctx context.Context, args []string, stdout, stderr io.Writer, deps Dependencies) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, appUsage)
		return 2
	}
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("app create", flag.ContinueOnError)
		fs.SetOutput(stderr)
		username := fs.String("username", "", "application account name")
		address := fs.String("address", "", "sender address, for example noreply@example.com")
		name := fs.String("name", "", "display name (defaults to the account name)")
		ttl := fs.Duration("ttl", 0, "how long queued mail stays worth delivering, for example 10m (default: normal retry lifetime)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *username == "" || *address == "" || fs.NArg() != 0 {
			fmt.Fprintln(stderr, appUsage)
			return 2
		}
		display := *name
		if display == "" {
			display = *username
		}
		return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
			account, addr, err := rt.Identity.CreateApplicationAccount(ctx, appidentity.CreateApplicationInput{
				Username: *username, DisplayName: display, Address: *address, MessageTTL: *ttl,
			})
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "created application account %s <%s>\n", account.Username, rt.Identity.FullAddress(addr.LocalPart))
			fmt.Fprintf(stdout, "next: postlane app credential create %s LABEL\n", account.Username)
			return nil
		})

	case "credential":
		if len(args) < 2 {
			fmt.Fprintln(stderr, appUsage)
			return 2
		}
		return runAppCredential(ctx, args[1], args[2:], stdout, stderr, deps)

	default:
		fmt.Fprintf(stderr, "unknown app command %q\n%s\n", args[0], appUsage)
		return 2
	}
}

func runAppCredential(ctx context.Context, verb string, args []string, stdout, stderr io.Writer, deps Dependencies) int {
	switch verb {
	case "create":
		if len(args) != 2 {
			fmt.Fprintln(stderr, appUsage)
			return 2
		}
		return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
			created, err := rt.Auth.CreateAppCredential(ctx, args[0], args[1])
			if err != nil {
				return err
			}
			fmt.Fprintf(stdout, "credential %s created for %s (%s)\n", created.KeyID, args[0], created.Label)
			fmt.Fprintln(stdout, "Use it as the SMTP password with the account name as the username. It is shown only now:")
			fmt.Fprintln(stdout, created.Token)
			return nil
		})
	case "list":
		if len(args) != 1 {
			fmt.Fprintln(stderr, appUsage)
			return 2
		}
		return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
			credentials, err := rt.Auth.ListAppCredentials(ctx, args[0])
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "KEY ID\tLABEL\tCREATED\tLAST USED\tSTATE")
			for _, c := range credentials {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", c.KeyID, c.Label, c.CreatedAt.UTC().Format(time.RFC3339), lastUsed(c), credentialState(c))
			}
			return w.Flush()
		})
	case "revoke":
		if len(args) != 2 {
			fmt.Fprintln(stderr, appUsage)
			return 2
		}
		return runWithRuntime(ctx, stderr, deps, func(rt *Runtime) error {
			if err := rt.Auth.RevokeAppCredential(ctx, args[0], args[1]); err != nil {
				if errors.Is(err, appauth.ErrAppCredentialNotFound) {
					return fmt.Errorf("no active credential %q for %s", args[1], args[0])
				}
				return err
			}
			fmt.Fprintf(stdout, "revoked credential %s; open SMTP sessions that used it end at their next message\n", args[1])
			return nil
		})
	default:
		fmt.Fprintf(stderr, "unknown app credential command %q\n%s\n", verb, appUsage)
		return 2
	}
}

func credentialState(c appauth.AppCredential) string {
	if c.RevokedAt != nil {
		return "revoked " + c.RevokedAt.UTC().Format(time.RFC3339)
	}
	return "active"
}

func lastUsed(c appauth.AppCredential) string {
	if c.LastUsedAt == nil {
		return "never"
	}
	return c.LastUsedAt.UTC().Format(time.RFC3339)
}
