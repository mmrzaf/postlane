package cli

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"postlane/internal/platform/buildinfo"
)

func TestRunVersionDoesNotRequireConfiguration(t *testing.T) {
	var stdout, stderr bytes.Buffer

	code := Run(context.Background(), []string{"version"}, os.Stdin, &stdout, &stderr, Dependencies{})
	if code != 0 {
		t.Fatalf("Run(version) code = %d, stderr = %q", code, stderr.String())
	}
	want := buildinfo.String()
	if got := strings.TrimSpace(stdout.String()); got != want {
		t.Fatalf("version output = %q, want %q", got, want)
	}
}

func TestRunHelpDoesNotRequireConfiguration(t *testing.T) {
	var stdout, stderr bytes.Buffer

	code := Run(context.Background(), []string{"help"}, os.Stdin, &stdout, &stderr, Dependencies{})
	if code != 0 {
		t.Fatalf("Run(help) code = %d, stderr = %q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), buildinfo.String()) {
		t.Fatalf("help output missing header: %q", stdout.String())
	}
}

func TestReadPasswordFromPipe(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe(): %v", err)
	}
	defer reader.Close()

	if _, err := writer.WriteString("correct horse battery staple\n"); err != nil {
		t.Fatalf("write password: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close writer: %v", err)
	}

	var stderr bytes.Buffer
	password, err := readPassword(reader, &stderr, true)
	if err != nil {
		t.Fatalf("readPassword(): %v", err)
	}
	if password != "correct horse battery staple" {
		t.Fatalf("password = %q", password)
	}
}

func TestAddressCommandsRejectOptionLikeAddresses(t *testing.T) {
	for _, command := range []string{"add", "enable", "disable"} {
		var stdout, stderr bytes.Buffer
		code := runAddress(context.Background(), []string{command, "-h"}, &stdout, &stderr, Dependencies{})
		if code != 2 || !strings.Contains(stderr.String(), "usage: postlane address") {
			t.Errorf("address %s -h: code=%d stderr=%q", command, code, stderr.String())
		}
	}
}
