# Postlane

**Deployment model:** run one active Postlane daemon per mail domain. Abuse budgets are process-local by design; horizontal replicas are not a supported topology.

Postlane is a standalone, single-domain mail server with private webmail. It receives Internet mail over SMTP, stores mail in PostgreSQL, sends mail directly to recipient MX servers, and exposes a small administration surface. It does not require a smart-host relay, spam-filter sidecar, Redis, or a separate mailbox daemon.

Postlane is intentionally narrow: webmail is the mailbox client; IMAP, POP3, JMAP, public registration, multi-tenant organizations, calendars, contacts, marketing/bulk sending, and mailing-list functionality are outside its scope.

## Included

- inbound SMTP with recipient validation, plus addressing, optional catch-all, STARTTLS, PIPELINING, open-relay protection, bounded protocol reads, per-IP abuse controls, and transactional quota enforcement; certificates are reloaded on renewal without a restart;
- application accounts for backends: revocable `plk_` credentials, transactional queue priority and expiry, idempotent resubmission, and a read-only delivery status endpoint (see `docs/TRANSACTIONAL.md`);
- inbound SPF, DKIM, DMARC, optional DNSBL checks, and native deterministic junk scoring for authentication failures, local-domain impersonation, suspicious links, malformed mail, and risky attachments;
- original message preservation plus trusted local `Received`, `Return-Path`, and `Authentication-Results` metadata;
- MIME decoding for the charsets browsers know (windows-1256, ISO-2022-JP, KOI8-R, GB18030 and the rest of the WHATWG table) in bodies and encoded-word headers; forwarded messages, calendar invitations and unnamed parts are kept as attachments;
- PostgreSQL mailboxes with folders, flags, search over one folder or all mail (`from:`, `to:`, `subject:`, `has:attachment`), attachments, per-account quotas, installation-wide storage limits, Trash retention, and physical orphan cleanup;
- private webmail that runs no JavaScript: a list beside the open message, conversations with a reply written in place, compose/reply/forward (RFC 5322 threading headers), a notice when new mail arrives, bulk selection, Undo after every move, confirmation before permanent deletion, unread counts, per-recipient delivery state for sent mail, sender names and a signature, a per-account time zone, recipient suggestions from earlier mail, a sender check on received mail (SPF, DKIM, DMARC and what sent it to Spam), leaving mailing lists by email, the original message with full headers, light and dark themes, attachment download isolation, sandboxed HTML mail with inline images, password management, active-session management, and TOTP two-factor authentication with one-time recovery codes;
- on-premise branding: product name, accent colour, logo, favicon, sign-in notice and a line under outgoing signatures;
- optional TLS-only authenticated SMTP submission with strict raw-message header validation and sender authorization;
- one shared per-account outbound budget covering both webmail and SMTP submission;
- durable direct-MX delivery with leases, crash recovery, fast jittered retries, DKIM signing, MTA-STS enforcement, non-public-destination blocking, and local DSNs;
- administrator UI and CLI for accounts, addresses, queue operations, diagnostics, status, emergency MFA reset, and backups;
- health/readiness endpoints, Prometheus-format metrics, structured logs, and bounded recent logs;
- PostgreSQL-native backup, verification, and restore commands;
- unit/race/integration/fuzz/architecture tests and a single GitHub Actions release gate.

## Runtime shape

```text
Internet TCP/25 -----------------------> Postlane SMTP
Application/SMTP client -- TLS :587 --> Postlane submission (optional)
Browser HTTPS --> reverse proxy ------> Postlane HTTP on private/loopback port
Postlane -----------------------------> external PostgreSQL
Postlane -- direct TCP/25 ------------> recipient MX servers
```

The production Compose file contains only Postlane. PostgreSQL and the HTTPS reverse proxy are intentionally external dependencies.

## Requirements

- a static public IP with working inbound and outbound TCP/25;
- forward DNS for the Postlane hostname and matching PTR/rDNS;
- an external PostgreSQL database; PostgreSQL 17 is the CI/runtime reference version;
- TLS certificates for SMTP and the external HTTPS reverse proxy;
- correct MX, SPF, DKIM, and DMARC DNS records;
- Go 1.27.5+ when building from source, or the supplied container build;
- durable encrypted backups outside the Postlane host.

## First production setup

1. Copy `deploy/.env.example` to `deploy/.env` and replace every placeholder.
2. Generate the MFA encryption key once and store it with your production secrets:

   ```bash
   openssl rand -base64 32
   ```

3. Build or obtain an immutable Postlane image.
4. Generate a DKIM key with `postlane dkim generate`, publish its DNS record, and mount the private key read-only.
5. Run database migrations explicitly:

   ```bash
   postlane migrate
   ```

6. Create the first administrator:

   ```bash
   postlane init --username admin --address admin@example.com --name Administrator
   ```

7. Start Postlane, sign in over HTTPS, and enable two-factor authentication for the administrator.
8. Run `postlane diagnostics` and the production checks in `docs/VALIDATION.md` before publishing or changing the MX record.

Detailed host permissions, external PostgreSQL TLS, reverse-proxy trust, migration/rollback, backup, DNS, and cutover instructions are in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## SMTP submission

Port 587 is optional. Keep it disabled unless an application or SMTP client actually needs it.

When enabled:

- STARTTLS is mandatory before authentication;
- only assigned sender identities may be used;
- server-owned/trace headers and duplicate singleton headers are rejected;
- the visible `From` must match the authenticated envelope sender;
- accepted messages consume the same account throughput budget as webmail;
- accounts protected by TOTP MFA cannot use password-only SMTP AUTH. Use a dedicated account with only the sender/address permissions the application needs.

Postlane is not intended for bulk or marketing mail.

## Direct outbound delivery

Postlane delivers external mail directly to destination MX servers.

Temporary failures are retried with jitter using fast early attempts before longer backoff. Direct delivery validates public destination addresses to prevent MX-based internal-network access. When a destination publishes an enforcing MTA-STS policy, Postlane requires a policy-matching MX and authenticated STARTTLS and persists the valid policy cache across restarts.

For deliverability, software correctness is only half the job: PTR/rDNS, SPF, DKIM, DMARC, TLS, IP reputation, low complaint rates, and controlled sending volume all matter.

## Native junk handling

Postlane keeps filtering inside the application. Authentication and native deterministic heuristics contribute to a score; messages at or above `POSTLANE_SPAM_THRESHOLD` go to Junk. DMARC `p=reject` is rejected when `POSTLANE_DMARC_ENFORCE=true`.

The native scorer deliberately favors explainable signals rather than pretending to be a large-provider machine-learning filter. Expect more spam/phishing pressure than a global hosted-mail provider and tune the score using real traffic.

## Security

Important invariants include:

- passwords use Argon2id with a global expensive-work concurrency ceiling;
- credential throttling includes a source-IP budget independent of username, preventing username rotation from bypassing hashing limits;
- sessions are server-side, bounded, revocable, and invalidated on password/security changes;
- MFA secrets are AES-256-GCM encrypted using `POSTLANE_MFA_MASTER_KEY`; recovery codes are stored only as hashes;
- MFA enablement is serialized with session creation so password-only sessions cannot race past newly enabled MFA;
- enabling MFA revokes older web sessions; disabling/resetting MFA revokes sessions again;
- HTML mail is rendered in a sandboxed security boundary and attachments are downloaded rather than executed in the webmail origin;
- accepted SMTP mail is persisted before the final success response;
- quota/storage accounting is transactional and reference-aware;
- outbound direct-MX dialing refuses private, loopback, link-local, and other non-public destination ranges;
- schema migrations are ordered and checksum-verified;
- the runtime container is non-root, capability-dropped, read-only, and uses bounded temporary storage.

See [docs/HARDENING.md](docs/HARDENING.md).

## CLI

```text
postlane version
postlane serve
postlane migrate
postlane init

postlane admin create
postlane account add|list|enable|disable|password|mfa-reset
postlane address add|assign|unassign|list|enable|disable|remove
postlane app create
postlane app credential create|list|revoke

postlane status
postlane diagnostics
postlane queue list|show|retry

postlane dkim generate
postlane backup create|verify|restore
```

Run `postlane --help` for exact flags.

## Configuration

Runtime configuration is environment-only. Application settings use `POSTLANE_*`; PostgreSQL uses `DATABASE_URL`.

- [.env.example](.env.example) is the complete application reference.
- [deploy/.env.example](deploy/.env.example) adds production Compose/host variables.

Never commit `.env`, `.env.local`, DKIM private keys, TLS private keys, database passwords, metrics tokens, or `POSTLANE_MFA_MASTER_KEY`.

## Release gate

A production release is a committed/tagged source tree and an immutable image, not a mutable working directory. Before deployment the exact release must pass:

```bash
go mod verify
go vet ./...
go test -race ./...
go test -race -tags=integration ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.6.0 ./...
```

The GitHub Actions workflow also performs formatting, a vulnerability scan, fuzz smoke runs, a production-shaped binary build, PostgreSQL integration tests, and a final runtime container build.

## Source layout

```text
cmd/postlane/          process entrypoint
internal/domain/       stable domain/data concepts
internal/application/  use cases and ports
internal/adapters/     SMTP, HTTP, PostgreSQL, DNS, diagnostics, backup
internal/platform/     config, DB, MIME, DKIM, password, secret encryption, logging
internal/bootstrap/    composition root and daemon lifecycle
deploy/                production Compose and environment template
docs/                  architecture, security, deployment, validation
```

Architecture tests enforce the intended inward dependency direction.
