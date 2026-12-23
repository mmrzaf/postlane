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

	appidentity "postlane/internal/application/identity"
	domainidentity "postlane/internal/domain/identity"
)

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
