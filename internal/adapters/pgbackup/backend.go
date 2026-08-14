package pgbackup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"postlane/internal/application/maintenance"
)

const manifestFormatVersion = 1

type Config struct {
	DatabaseURL string
	PGDump      string
	PGRestore   string
	PSQL        string
	Now         func() time.Time
}

type Backend struct {
	cfg Config
}

type manifest struct {
	FormatVersion int       `json:"format_version"`
	CreatedAt     time.Time `json:"created_at"`
	ArchiveSHA256 string    `json:"archive_sha256"`
	ArchiveBytes  int64     `json:"archive_bytes"`
	PGDumpVersion string    `json:"pg_dump_version"`
}

func New(cfg Config) (*Backend, error) {
	cfg.DatabaseURL = strings.TrimSpace(cfg.DatabaseURL)
	if cfg.DatabaseURL == "" {
		return nil, errors.New("database URL is required")
	}
	if _, _, err := commandDatabase(cfg.DatabaseURL); err != nil {
		return nil, fmt.Errorf("database URL: %w", err)
	}
	if cfg.PGDump == "" {
		cfg.PGDump = "pg_dump"
	}
	if cfg.PGRestore == "" {
		cfg.PGRestore = "pg_restore"
	}
	if cfg.PSQL == "" {
		cfg.PSQL = "psql"
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Backend{cfg: cfg}, nil
}

func (b *Backend) Create(ctx context.Context, output string) (maintenance.CreateResult, error) {
	output = filepath.Clean(output)
	manifestPath := output + ".manifest.json"
	if err := ensureAbsent(output); err != nil {
		return maintenance.CreateResult{}, err
	}
	if err := ensureAbsent(manifestPath); err != nil {
		return maintenance.CreateResult{}, err
	}
	if err := os.MkdirAll(filepath.Dir(output), 0o700); err != nil {
		return maintenance.CreateResult{}, fmt.Errorf("create backup directory: %w", err)
	}

	version, err := commandVersion(ctx, b.cfg.PGDump)
	if err != nil {
		return maintenance.CreateResult{}, err
	}
	db, env, err := commandDatabase(b.cfg.DatabaseURL)
	if err != nil {
		return maintenance.CreateResult{}, err
	}

	tmp, err := os.CreateTemp(filepath.Dir(output), ".postlane-backup-*.dump")
	if err != nil {
		return maintenance.CreateResult{}, fmt.Errorf("create temporary backup: %w", err)
	}
	tmpPath := tmp.Name()
	_ = tmp.Chmod(0o600)
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return maintenance.CreateResult{}, err
	}
	defer os.Remove(tmpPath)

	cmd := exec.CommandContext(ctx, b.cfg.PGDump,
		"--format=custom",
		"--no-owner",
		"--no-privileges",
		"--file="+tmpPath,
		"--dbname="+db,
	)
	cmd.Env = mergedEnv(env)
	var stderr limitedBuffer
	stderr.limit = 64 << 10
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return maintenance.CreateResult{}, fmt.Errorf("pg_dump failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if err := syncFile(tmpPath); err != nil {
		return maintenance.CreateResult{}, err
	}

	sum, size, err := checksumFile(tmpPath)
	if err != nil {
		return maintenance.CreateResult{}, err
	}
	createdAt := b.cfg.Now()
	m := manifest{FormatVersion: manifestFormatVersion, CreatedAt: createdAt, ArchiveSHA256: sum, ArchiveBytes: size, PGDumpVersion: version}
	manifestBytes, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return maintenance.CreateResult{}, fmt.Errorf("encode backup manifest: %w", err)
	}
	manifestBytes = append(manifestBytes, '\n')

	if err := os.Rename(tmpPath, output); err != nil {
		return maintenance.CreateResult{}, fmt.Errorf("publish backup archive: %w", err)
	}
	if err := writeExclusive(manifestPath, manifestBytes, 0o600); err != nil {
		_ = os.Remove(output)
		return maintenance.CreateResult{}, fmt.Errorf("write backup manifest: %w", err)
	}
	if err := syncDir(filepath.Dir(output)); err != nil {
		return maintenance.CreateResult{}, fmt.Errorf("sync backup directory: %w", err)
	}
	return maintenance.CreateResult{ArchivePath: output, ManifestPath: manifestPath, SHA256: sum, Bytes: size, CreatedAt: createdAt, PGDumpVersion: version}, nil
}

func (b *Backend) Verify(ctx context.Context, archive string) (maintenance.VerifyResult, error) {
	archive = filepath.Clean(archive)
	info, err := os.Lstat(archive)
	if err != nil {
		return maintenance.VerifyResult{}, fmt.Errorf("stat archive: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return maintenance.VerifyResult{}, errors.New("backup archive must be a regular file")
	}

	version, err := commandVersion(ctx, b.cfg.PGRestore)
	if err != nil {
		return maintenance.VerifyResult{}, err
	}
	cmd := exec.CommandContext(ctx, b.cfg.PGRestore, "--list", archive)
	var stdout, stderr limitedBuffer
	stdout.limit = 8 << 20
	stderr.limit = 64 << 10
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return maintenance.VerifyResult{}, fmt.Errorf("pg_restore archive check failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	entries := 0
	for _, line := range strings.Split(stdout.String(), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, ";") {
			entries++
		}
	}
	if entries == 0 {
		return maintenance.VerifyResult{}, errors.New("backup archive contains no restorable entries")
	}

	sum, size, err := checksumFile(archive)
	if err != nil {
		return maintenance.VerifyResult{}, err
	}
	result := maintenance.VerifyResult{ArchivePath: archive, ManifestPath: archive + ".manifest.json", SHA256: sum, Bytes: size, Entries: entries, PGRestoreVersion: version}
	manifestInfo, err := os.Lstat(result.ManifestPath)
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return maintenance.VerifyResult{}, fmt.Errorf("stat backup manifest: %w", err)
	}
	if manifestInfo.Mode()&os.ModeSymlink != 0 || !manifestInfo.Mode().IsRegular() {
		return maintenance.VerifyResult{}, errors.New("backup manifest must be a regular file")
	}
	manifestBytes, err := os.ReadFile(result.ManifestPath)
	if err != nil {
		return maintenance.VerifyResult{}, fmt.Errorf("read backup manifest: %w", err)
	}
	result.ManifestPresent = true
	var m manifest
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		return maintenance.VerifyResult{}, fmt.Errorf("decode backup manifest: %w", err)
	}
	if m.FormatVersion != manifestFormatVersion {
		return maintenance.VerifyResult{}, fmt.Errorf("unsupported backup manifest format %d", m.FormatVersion)
	}
	result.ManifestMatched = m.ArchiveSHA256 == sum && m.ArchiveBytes == size
	if !result.ManifestMatched {
		return maintenance.VerifyResult{}, errors.New("backup manifest checksum/size does not match archive")
	}
	return result, nil
}

func (b *Backend) Restore(ctx context.Context, input maintenance.RestoreInput) (maintenance.RestoreResult, error) {
	verified, err := b.Verify(ctx, input.ArchivePath)
	if err != nil {
		return maintenance.RestoreResult{}, err
	}
	if !verified.ManifestPresent || !verified.ManifestMatched {
		return maintenance.RestoreResult{}, errors.New("restore requires a matching postlane backup manifest")
	}
	if sameDatabase(b.cfg.DatabaseURL, input.TargetDatabaseURL) && !input.AllowConfiguredTarget {
		return maintenance.RestoreResult{}, errors.New("refusing to restore over the configured live database; use the explicit live-target override only during a controlled outage")
	}
	db, env, err := commandDatabase(input.TargetDatabaseURL)
	if err != nil {
		return maintenance.RestoreResult{}, fmt.Errorf("target database URL: %w", err)
	}

	cmd := exec.CommandContext(ctx, b.cfg.PGRestore,
		"--clean", "--if-exists", "--no-owner", "--no-privileges",
		"--exit-on-error", "--single-transaction",
		"--dbname="+db, input.ArchivePath,
	)
	cmd.Env = mergedEnv(env)
	var stderr limitedBuffer
	stderr.limit = 128 << 10
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return maintenance.RestoreResult{}, fmt.Errorf("pg_restore failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}

	analyze := exec.CommandContext(ctx, b.cfg.PSQL, "-X", "--set=ON_ERROR_STOP=1", "--dbname="+db, "-c", "ANALYZE")
	analyze.Env = mergedEnv(env)
	stderr.Reset()
	analyze.Stderr = &stderr
	if err := analyze.Run(); err != nil {
		return maintenance.RestoreResult{}, fmt.Errorf("post-restore ANALYZE failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return maintenance.RestoreResult{ArchivePath: input.ArchivePath, Target: redactDatabase(input.TargetDatabaseURL), RestoredAt: b.cfg.Now()}, nil
}

func commandVersion(ctx context.Context, binary string) (string, error) {
	cmd := exec.CommandContext(ctx, binary, "--version")
	var out limitedBuffer
	out.limit = 16 << 10
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s --version: %w: %s", binary, err, strings.TrimSpace(out.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

func commandDatabase(raw string) (string, []string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", nil, err
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return "", nil, errors.New("database URL must use postgres:// or postgresql://")
	}
	if u.Host == "" || strings.TrimPrefix(u.Path, "/") == "" {
		return "", nil, errors.New("database URL must include host and database name")
	}
	var password string
	if u.User != nil {
		if value, ok := u.User.Password(); ok {
			password = value
			u.User = url.User(u.User.Username())
		}
	}
	q := u.Query()
	if value := q.Get("password"); value != "" {
		// libpq connection parameters may also carry password in the query
		// string. Prefer the explicit query parameter and emit exactly one
		// PGPASSWORD entry so child-process behavior is deterministic.
		password = value
		q.Del("password")
		u.RawQuery = q.Encode()
	}
	var env []string
	if password != "" {
		env = []string{"PGPASSWORD=" + password}
	}
	return u.String(), env, nil
}

func sameDatabase(a, b string) bool {
	ca, errA := canonicalDatabase(a)
	cb, errB := canonicalDatabase(b)
	return errA == nil && errB == nil && ca == cb
}

func canonicalDatabase(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return "", errors.New("database URL must use postgres:// or postgresql://")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", errors.New("database URL must include host")
	}
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	database, err := url.PathUnescape(strings.TrimPrefix(u.EscapedPath(), "/"))
	if err != nil || strings.TrimSpace(database) == "" {
		return "", errors.New("database URL must include database name")
	}
	// This identity is intentionally stricter about the physical endpoint than
	// connection semantics: credentials and connection options (sslmode,
	// application_name, etc.) must not let a restore bypass the live-DB guard.
	return net.JoinHostPort(host, port) + "/" + database, nil
}

func redactDatabase(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "<invalid>"
	}
	if u.User != nil {
		u.User = url.User(u.User.Username())
	}
	q := u.Query()
	q.Del("password")
	u.RawQuery = q.Encode()
	return u.String()
}

func mergedEnv(extra []string) []string {
	if len(extra) == 0 {
		return os.Environ()
	}
	keys := make(map[string]struct{}, len(extra))
	for _, value := range extra {
		if key, _, ok := strings.Cut(value, "="); ok {
			keys[key] = struct{}{}
		}
	}
	base := os.Environ()
	out := make([]string, 0, len(base)+len(extra))
	for _, value := range base {
		key, _, ok := strings.Cut(value, "=")
		if ok {
			if _, replaced := keys[key]; replaced {
				continue
			}
		}
		out = append(out, value)
	}
	return append(out, extra...)
}

func checksumFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, fmt.Errorf("open archive: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, fmt.Errorf("hash archive: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func ensureAbsent(path string) error {
	_, err := os.Lstat(path)
	if err == nil {
		return fmt.Errorf("refusing to overwrite existing path %s", path)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect path %s: %w", path, err)
	}
	return nil
}

func writeExclusive(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		_ = f.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}

func syncFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open backup for sync: %w", err)
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync backup: %w", err)
	}
	return nil
}

func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

type limitedBuffer struct {
	bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	original := len(p)
	remaining := b.limit - b.Len()
	if remaining > 0 {
		if len(p) > remaining {
			p = p[:remaining]
		}
		_, _ = b.Buffer.Write(p)
	}
	return original, nil
}

func (b *limitedBuffer) Reset() { b.Buffer.Reset() }
