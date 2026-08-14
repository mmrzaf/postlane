package pgbackup

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"postlane/internal/application/maintenance"
)

func TestCommandDatabaseKeepsPasswordOutOfArguments(t *testing.T) {
	db, env, err := commandDatabase("postgres://alice:supersecret@db.example:5432/mail?sslmode=require")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(db, "supersecret") {
		t.Fatalf("sanitized database URL leaked password: %s", db)
	}
	if !strings.Contains(db, "alice@db.example") {
		t.Fatalf("database URL = %s", db)
	}
	if len(env) != 1 || env[0] != "PGPASSWORD=supersecret" {
		t.Fatalf("env = %#v", env)
	}
}

func TestCommandDatabaseCollapsesDuplicatePasswordSources(t *testing.T) {
	db, env, err := commandDatabase("postgres://alice:userpass@db.example/mail?password=querypass&sslmode=require")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(db, "userpass") || strings.Contains(db, "querypass") || strings.Contains(db, "password=") {
		t.Fatalf("sanitized database URL leaked password material: %s", db)
	}
	if len(env) != 1 || env[0] != "PGPASSWORD=querypass" {
		t.Fatalf("env = %#v", env)
	}
}

func TestSameDatabaseIgnoresPassword(t *testing.T) {
	if !sameDatabase("postgres://alice:one@DB.example/mail?sslmode=require", "postgres://alice:two@db.example/mail?sslmode=require") {
		t.Fatal("expected equivalent database URLs")
	}
}

func TestSameDatabaseIgnoresCredentialsAndConnectionOptions(t *testing.T) {
	a := "postgres://alice:one@DB.example/mail?sslmode=require&application_name=live"
	b := "postgresql://bob:two@db.example:5432/mail?sslmode=disable&application_name=restore"
	if !sameDatabase(a, b) {
		t.Fatalf("expected same physical database: %q %q", a, b)
	}
	if sameDatabase(a, "postgres://alice@other.example/mail") {
		t.Fatal("different host compared equal")
	}
	if sameDatabase(a, "postgres://alice@db.example/other") {
		t.Fatal("different database compared equal")
	}
}

func TestCreateAndVerifyBackup(t *testing.T) {
	dir := t.TempDir()
	pgDump := writeScript(t, dir, "pg_dump", `
if [ "$1" = "--version" ]; then echo "pg_dump (PostgreSQL) 17.10"; exit 0; fi
for arg in "$@"; do case "$arg" in --file=*) out="${arg#--file=}" ;; esac; done
[ -n "$out" ] || exit 9
printf 'fake-custom-archive-v1' > "$out"
`)
	pgRestore := writeScript(t, dir, "pg_restore", `
if [ "$1" = "--version" ]; then echo "pg_restore (PostgreSQL) 17.10"; exit 0; fi
if [ "$1" = "--list" ]; then printf '; archive\n1; 0 0 TABLE public.messages postlane\n'; exit 0; fi
exit 0
`)
	psql := writeScript(t, dir, "psql", `exit 0`)
	backend, err := New(Config{
		DatabaseURL: "postgres://postlane:secret@db.example/postlane?sslmode=require",
		PGDump:      pgDump, PGRestore: pgRestore, PSQL: psql,
		Now: func() time.Time { return time.Date(2026, 8, 14, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "backup.dump")
	created, err := backend.Create(context.Background(), archive)
	if err != nil {
		t.Fatal(err)
	}
	if created.ArchivePath != archive || created.Bytes == 0 || created.SHA256 == "" {
		t.Fatalf("created = %+v", created)
	}
	if info, err := os.Stat(archive); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("archive permissions/stat: %v %v", info, err)
	}
	verified, err := backend.Verify(context.Background(), archive)
	if err != nil {
		t.Fatal(err)
	}
	if !verified.ManifestPresent || !verified.ManifestMatched || verified.Entries != 1 {
		t.Fatalf("verified = %+v", verified)
	}

	original, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archive, append(original, 'x'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.Verify(context.Background(), archive); err == nil || !strings.Contains(err.Error(), "manifest") {
		t.Fatalf("corrupted backup verify error = %v", err)
	}
	if err := os.WriteFile(archive, original, 0o600); err != nil {
		t.Fatal(err)
	}

	// Restore over DATABASE_URL is blocked unless the operator explicitly uses
	// the controlled-outage override.
	_, err = backend.Restore(context.Background(), maintenance.RestoreInput{ArchivePath: archive, TargetDatabaseURL: "postgres://postlane:other@db.example/postlane?sslmode=require", Confirmed: true})
	if err == nil || !strings.Contains(err.Error(), "configured live database") {
		t.Fatalf("restore error = %v", err)
	}
	if _, err := backend.Restore(context.Background(), maintenance.RestoreInput{ArchivePath: archive, TargetDatabaseURL: "postgres://postlane:other@db.example/postlane?sslmode=require", Confirmed: true, AllowConfiguredTarget: true}); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRejectsSymlinkArchive(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.dump")
	if err := os.WriteFile(target, []byte("archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "backup.dump")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	backend, err := New(Config{DatabaseURL: "postgres://postlane@db.example/mail"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backend.Verify(context.Background(), link); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("error=%v", err)
	}
}

func writeScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\nset -eu\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMergedEnvReplacesExistingPassword(t *testing.T) {
	t.Setenv("PGPASSWORD", "wrong")
	env := mergedEnv([]string{"PGPASSWORD=correct"})
	var values []string
	for _, value := range env {
		if strings.HasPrefix(value, "PGPASSWORD=") {
			values = append(values, value)
		}
	}
	if len(values) != 1 || values[0] != "PGPASSWORD=correct" {
		t.Fatalf("PGPASSWORD entries = %#v", values)
	}
}
