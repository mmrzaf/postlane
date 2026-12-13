package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	// Account time zones must load on any host, including one without a
	// system zoneinfo database; Go uses the system copy when there is one.
	_ "time/tzdata"

	"postlane/internal/bootstrap"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(bootstrap.RunCLI(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
