# Production hardening checklist

Use this before publishing an MX record.

## Host and network

- static public IPv4;
- inbound TCP/25 reachable;
- outbound TCP/25 reachable when using direct delivery;
- PTR/reverse DNS set to the Postlane hostname;
- forward A record resolves that hostname back to the same IP;
- only required public ports exposed;
- PostgreSQL has no host/public port in production Compose;
- internal Postlane HTTP `:8080` is reachable only by the reverse proxy;
- SSH hardened independently.

## DNS and authentication

Prepare before MX cutover:

- A (and AAAA only if IPv6 is fully configured);
- PTR;
- SPF;
- DKIM using `postlane dkim generate`;
- DMARC initially in observation mode if desired;
- operational `postmaster@`, `abuse@`, and DMARC report addresses.

Run:

```bash
postlane diagnostics
```

before real inbound traffic.

## TLS

- valid certificate for the public mail hostname;
- same certificate can be mounted for SMTP STARTTLS and reverse-proxy HTTPS;
- private key readable only by the container's supplemental secrets group;
- automated renewal copies/reloads certificate material safely;
- submission listener stays disabled until TLS is configured.

## Application configuration

Production baseline:

```env
POSTLANE_AUTO_MIGRATE=false
POSTLANE_LOG_FORMAT=json
POSTLANE_HTTP_SECURE_COOKIES=true
POSTLANE_OUTBOUND_MODE=direct
POSTLANE_DKIM_ENABLED=true
```

Explicitly configure trusted proxy CIDRs. Do not trust arbitrary forwarded headers.

Keep catch-all off unless you intentionally want the spam/typo tradeoff.

## Container boundary

The provided production Compose applies:

- non-root Postlane user;
- read-only root filesystem;
- `no-new-privileges`;
- all Linux capabilities dropped for Postlane;
- bounded PID count;
- `noexec,nosuid,nodev` temporary filesystem;
- private PostgreSQL network;
- health checks and graceful shutdown.

## Credentials

- use a random PostgreSQL password;
- keep `.env`, TLS private keys, and DKIM keys out of Git;
- use restrictive file permissions;
- set metrics token only if `/metrics` is required;
- rotate user passwords/admin sessions as normal operational practice;
- do not pass restore DB passwords directly on shared shell command lines when an environment-variable target can be used.

## Backups

Create and verify:

```bash
postlane backup create --out /var/lib/postlane/backups/postlane-$(date +%F).dump
postlane backup verify --in /var/lib/postlane/backups/postlane-$(date +%F).dump
```

Back up separately:

- DKIM private key;
- TLS/certificate configuration;
- deployment `.env`/secrets using your secret-management process.

Regularly restore into a separate disposable database and boot the same Postlane release against it with auto-migration disabled.

Example credential-safe target:

```bash
export POSTLANE_RESTORE_URL='postgres://postlane:secret@127.0.0.1:5432/postlane_restore?sslmode=disable'
postlane backup restore \
  --in /var/lib/postlane/backups/postlane-2026-08-14.dump \
  --target-url-env POSTLANE_RESTORE_URL \
  --yes
unset POSTLANE_RESTORE_URL
```

Restoring over the configured live database requires an additional explicit override. Stop the application first and independently verify the target; textual URL comparison cannot prove that two DNS aliases do not resolve to the same physical database.

## Monitoring

Monitor at minimum:

- readiness;
- PostgreSQL availability/storage;
- delivery queue pending/deferred/failed counts;
- repeated authentication failures;
- inbound SPF/DKIM/DMARC failures;
- disk/container restart events;
- certificate expiry externally;
- backup age and restore-drill success.

Structured stdout/stderr is the durable log source. The admin recent-log view is intentionally bounded and non-durable.

## Release discipline

Before deployment:

```bash
go mod verify
go test -race ./...
TEST_DATABASE_URL=... go test -race -tags=integration ./...
make fuzz-smoke
```

Deploy an immutable tagged image built from the exact commit that passed CI. Run migrations explicitly before swapping the application container when `POSTLANE_AUTO_MIGRATE=false`.
