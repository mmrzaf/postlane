package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"postlane/internal/bootstrap"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(bootstrap.RunCLI(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
