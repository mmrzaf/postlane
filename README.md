# Postlane

Postlane is a small, self-hosted email platform for a single domain. It receives mail over SMTP, stores mail in PostgreSQL, provides private webmail and administration, and can deliver outbound mail directly or through an SMTP relay.

The project intentionally favors a compact, understandable architecture over broad protocol coverage. There is no public signup, no multi-tenant control plane, no IMAP/POP3 in V1, and no hidden collection of separate mail daemons.

## What Postlane includes

- inbound SMTP with recipient validation, plus addressing, catch-all support, STARTTLS, abuse limits, and open-relay protection;
- PostgreSQL-backed mailboxes, raw RFC message preservation, parsed bodies, attachments, folders, flags, and search;
- private webmail with compose, reply, reply-all, forward, attachments, sender identities, and HTML isolation;
- local delivery without SMTP hairpinning;
- authenticated SMTP submission on an optional TLS-only listener;
- persistent outbound queue with leases, retries, delivery history, direct MX delivery, relay delivery, and local DSNs;
- outbound DKIM signing plus inbound SPF, DKIM, and current DMARC evaluation;
- admin UI and CLI for accounts, addresses, queue operations, diagnostics, and status;
- health/readiness endpoints, Prometheus-format metrics, structured logs, and a bounded recent-log view;
- PostgreSQL-native backup/verify/restore commands;
- race tests, PostgreSQL integration tests, parser fuzzing, and architecture dependency checks.

## V1 scope

Postlane is deliberately private and single-domain:

- one configured mail domain;
- administrator-created accounts only;
- multiple addresses per account;
- one address may deliver to multiple accounts;
- webmail is the primary mailbox client;
- IMAP, POP3, CalDAV, CardDAV, billing, organizations, and public registration are out of scope.

## Architecture

The internal dependency direction is explicit:

```text
protocol / infrastructure adapters
            |
            v
      application services
            |
            v
         domain model
```

The repository is organized as:

```text
cmd/postlane/               process entrypoint
internal/domain/            entities, value objects, mail/delivery models
internal/application/       use-cases and repository/adapter ports
internal/adapters/          SMTP, HTTP, PostgreSQL, DNS, diagnostics, backup
internal/platform/          config, DB bootstrap, MIME, DKIM, password, logging
internal/bootstrap/         composition root and daemon lifecycle
deploy/                     production Docker Compose and nginx template
docs/                       design, testing, deployment, hardening, validation
```

An architecture test prevents lower layers from importing outward infrastructure layers.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/SDD.md](docs/SDD.md).

## Requirements

For local development:

- Go 1.25 or newer;
- PostgreSQL;
- optional Mailpit for isolated outbound SMTP testing.

For the provided runtime container, Postlane also includes PostgreSQL client tools used by backup/restore commands.

## Quick local start without Docker

Create a PostgreSQL role/database:

```sql
CREATE ROLE postlane WITH LOGIN PASSWORD 'postlane';
CREATE DATABASE postlane OWNER postlane;
```

Copy the example configuration:

```bash
cp .env.example .env.local
```

For a sealed local test, use `example.test`, localhost listeners, and relay outbound mail to Mailpit. A complete tested configuration is in [docs/LOCAL_TESTING.md](docs/LOCAL_TESTING.md).

Load the environment and build:

```bash
set -a
. ./.env.local
set +a

go mod verify
go build -o ./postlane ./cmd/postlane
./postlane migrate
./postlane init --username admin --address admin@example.test --name Administrator
./postlane serve
```

Webmail defaults to `http://127.0.0.1:8080` in the local-lab configuration.

## CLI

```text
postlane version
postlane serve
postlane migrate
postlane init

postlane admin create
postlane account add|list|enable|disable|password
postlane address add|assign|unassign|list|enable|disable|remove

postlane status
postlane diagnostics
postlane queue list|show|retry

postlane dkim generate
postlane backup create|verify|restore
```

Run `postlane --help` for exact arguments.

## Configuration

Application configuration is environment-only. The public namespace is `POSTLANE_*`; PostgreSQL uses `DATABASE_URL`.

The complete configuration reference with safe defaults is [.env.example](.env.example).

Important production values include:

```env
POSTLANE_DOMAIN=example.com
POSTLANE_HOSTNAME=mail.example.com
DATABASE_URL=postgres://...

POSTLANE_PUBLIC_ORIGIN=https://mail.example.com
POSTLANE_HTTP_SECURE_COOKIES=true

POSTLANE_OUTBOUND_MODE=direct
POSTLANE_DKIM_ENABLED=true
POSTLANE_DKIM_SELECTOR=mail
POSTLANE_DKIM_PRIVATE_KEY=/run/secrets/dkim.pem
```

Do not commit real `.env` files or private keys. `.env` and `.env.local` are ignored by Git and Docker build context.

## Development Docker Compose

The root `compose.yaml` is for development. It exposes PostgreSQL and application listeners only on localhost.

```bash
cp .env.example .env
docker compose up -d postgres
docker compose --profile server up --build
```

The production topology is separate under `deploy/` and does not publish PostgreSQL or the internal HTTP listener.

## Production deployment

Use [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). The intended topology is:

```text
Internet TCP/25  ---> Postlane SMTP
Internet 80/443  ---> nginx ---> Postlane HTTP
                          |
Postlane -----------------+----> private PostgreSQL network
```

Prepare A/PTR/SPF/DKIM/DMARC and TLS first. Publish the domain MX record only after inbound SMTP, storage, TLS, diagnostics, and backups have been verified on the production host.

## CI

Postlane ships with two CI definitions:

- `.gitman-ci.yml` for Gitman/Docker-based CI;
- `.github/workflows/ci.yml` as a portable secondary gate.

The Gitman pipeline builds one Go CI image from the repository, then runs:

1. formatting and module verification;
2. `go vet`;
3. unit tests with the race detector;
4. `govulncheck`;
5. fuzz smoke runs;
6. PostgreSQL integration tests on an isolated Docker network;
7. the final runtime image build;
8. runtime image/version and OCI-label verification.

Exact Git tags become image/version tags. Non-tagged commits use a `ci-<commit>` image identity, so ordinary commits still validate the Dockerfile without pretending to be releases.

## Testing

```bash
make fmt-check
make mod-verify
make vet
make test
make test-race
make fuzz-smoke
```

For integration tests, use a disposable database because the suite truncates Postlane tables:

```bash
createdb -O postlane postlane_test
TEST_DATABASE_URL='postgres://postlane:postlane@127.0.0.1:5432/postlane_test?sslmode=disable' \
  go test -race -tags=integration ./...
```

The configuration tests are hermetic: loading a local `.env.local` into your shell does not change default-value tests.

## Security model

Some important invariants are tested explicitly:

- unauthenticated inbound SMTP cannot relay to external recipients;
- SMTP submission requires authentication and TLS when enabled;
- an account can only send from an assigned sender identity;
- accepted inbound mail is persisted before the SMTP `250` response;
- local Bcc recipients are not exposed to other local mailbox projections;
- webmail HTML is isolated and remote navigation metadata is stripped;
- passwords use Argon2id;
- web sessions are server-side and revocable;
- admin mutations require session, role, same-origin, and CSRF checks;
- delivery jobs are leased and recovered after process failure;
- schema migration history is checksum-verified;
- backup manifests are checksummed and destructive restores require explicit confirmation.

See [docs/HARDENING.md](docs/HARDENING.md).

## Release versioning

Version metadata is not hard-coded in the CLI. Release builds inject version, commit, and build time into `internal/platform/buildinfo` using Go linker flags.

A local build reports `postlane dev`. A tagged CI image reports the injected release tag and commit.

## License

No license has been selected in this repository. Add one before publishing Postlane as an open-source project.
