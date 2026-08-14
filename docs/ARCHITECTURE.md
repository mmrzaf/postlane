# Postlane architecture

Postlane is a modular monolith. SMTP, HTTP, PostgreSQL, DNS, and maintenance tooling are adapters around application services; application services own use-case rules; domain packages own the stable data model and invariants.

## Dependency direction

```text
cmd/postlane
     |
     v
internal/bootstrap
     |
     +-----------------------------+
     |                             |
     v                             v
internal/adapters            internal/platform
     |                             |
     +-------------+---------------+
                   |
                   v
          internal/application
                   |
                   v
             internal/domain
```

Rules enforced by `internal/bootstrap/architecture_test.go`:

- `domain` cannot import application, adapters, platform, or bootstrap;
- `application` cannot import adapters, platform, or bootstrap;
- `platform` cannot import application, adapters, or bootstrap;
- adapters cannot import bootstrap;
- only the executable entrypoint depends on the composition root.

## Domain packages

`internal/domain/addressing`
: Email/domain normalization and parsing.

`internal/domain/identity`
: Accounts, roles, addresses, address assignments, authentication-facing identity errors.

`internal/domain/mail`
: Canonical message data, recipients, parsed MIME representation, attachments, security evidence.

`internal/domain/delivery`
: Outbound build models and delivery/bounce data shared across application and platform implementations.

`internal/domain/authentication`
: SPF/DKIM/DMARC result models.

## Application packages

`identity`
: Account/address administration and bootstrap.

`auth`
: Credential verification and persisted web sessions.

`routing`
: Canonical local-recipient resolution used by inbound and outbound paths.

`inbound`
: Accepts a complete SMTP message, revalidates recipients, evaluates policy, and persists delivery.

`inboundpolicy`
: Translates authentication/reputation evidence into accept, spam, defer, or reject policy.

`submission`
: Validates authorized sender identity, local/external recipients, builds/signs messages, and commits Sent/local/queue state atomically.

`delivery`
: Claims leased delivery jobs, executes transports, records attempts, retries temporary failures, and creates local DSNs for permanent failures.

`mailbox`
: Account-scoped listing/search/read/move/delete behavior and projection privacy.

`abuse`
: In-memory connection/message/credential rate controls with bounded state.

`operations`
: Admin status, queue inspection/manual retry, metrics summary, account/address operations.

`diagnostics`
: DNS/TLS/endpoint checks through narrow probe interfaces.

`maintenance`
: Backup/restore use-cases over the PostgreSQL-native backend.

## Adapter packages

`adapters/smtp`
: Inbound SMTP and authenticated submission protocol servers.

`adapters/smtpclient`
: Outbound SMTP client used for direct MX and relay transport.

`adapters/httpweb`
: Webmail/admin HTTP routes, templates, middleware, CSRF/origin/session boundaries, HTML isolation.

`adapters/postgres`
: Repository implementations and all mail/identity/queue SQL.

`adapters/emailauth`
: SPF, DKIM, and DMARC mechanics.

`adapters/dnsresolver`
: DNS behavior required by mail authentication/delivery.

`adapters/diagnostics`
: DNS/TLS/SMTP diagnostics probes.

`adapters/pgbackup`
: `pg_dump`/`pg_restore` execution, manifests, verification, and restore guards.

`adapters/cli`
: Operator command parsing. It receives capabilities from bootstrap instead of opening infrastructure itself.

## Platform packages

`config`
: Environment parsing and validation.

`database`
: pgx pool, migrations, migration verification.

`password`
: Argon2id implementation and PHC-format hashes.

`mime`
: MIME parsing/building helpers.

`dkim`
: Outbound signing and key generation.

`observability`
: structured logging, bounded recent-log ring, runtime counters and Prometheus rendering.

`buildinfo`
: linker-injected version metadata.

## Inbound mail flow

```text
remote MTA
   |
   v
SMTP adapter
   |
   +--> RCPT validation through routing service
   |
   v
DATA received with bounded line/message size
   |
   v
inbound service
   |
   +--> MIME parse
   +--> SPF/DKIM/DMARC + reputation evidence
   +--> inbound policy
   +--> final recipient revalidation
   |
   v
one PostgreSQL transaction
   +--> canonical raw message
   +--> parsed metadata / attachments
   +--> security evidence
   +--> mailbox projections
   |
 COMMIT
   |
   v
SMTP 250
```

The protocol adapter does not return success before durable persistence commits.

## Local and outbound submission flow

```text
webmail or SMTP submission
          |
          v
submission service
          |
          +--> authenticate/authorize sender
          +--> normalize To/Cc/Bcc
          +--> resolve local recipients
          +--> MIME build
          +--> DKIM sign
          |
          v
one PostgreSQL transaction
          +--> canonical message
          +--> sender Sent projection
          +--> local Inbox projections
          +--> external delivery jobs
```

Local recipients never hairpin through public SMTP/DNS.

## Bcc privacy

A canonical message can be shared by sender and local recipients. Mailbox projection rules therefore differ:

- Sent view may expose To/Cc/Bcc to the sender;
- recipient views expose visible To/Cc only;
- envelope-only/Bcc recipients are not returned to other recipients or searchable through their mailbox projection.

## Outbound queue

Delivery jobs are PostgreSQL rows with leases.

```text
pending -> processing -> delivered
                    \-> deferred -> retry
                    \-> failed -> local DSN when allowed
```

Workers claim with transactional locking (`FOR UPDATE SKIP LOCKED`), renew active leases, and recover expired work after crashes. SMTP is inherently at-least-once across the remote-accept/local-commit crash window; Postlane preserves stable Message-IDs and does not claim exactly-once remote delivery.

Manual retry is limited to `failed` and `deferred`. Retry generations preserve immutable historical attempts.

## PostgreSQL storage

PostgreSQL is V1's only persistence backend. It stores:

- identities and address assignments;
- server-side sessions;
- raw RFC messages and parsed bodies;
- recipients and attachments;
- mailbox projections and flags;
- message authentication/security evidence;
- delivery jobs and attempt history;
- migration checksums.

The schema is created by embedded, versioned SQL migrations. Startup verifies migration checksums and rejects unknown future migrations to prevent accidental binary/schema downgrade.

## HTTP security boundary

Webmail is served by the same process but remains an adapter:

- secure, revocable sessions;
- HTTP-only/SameSite cookies;
- same-origin + CSRF checks for mutations;
- explicit trusted-proxy CIDRs;
- bounded request header/time limits;
- private/no-store cache headers;
- admin role checks;
- hostile HTML messages rendered in a sandboxed isolated document with restrictive CSP and stripped navigation metadata.

## Process composition

`internal/bootstrap` is the only composition root. It opens configuration, PostgreSQL, repositories, services, SMTP/HTTP servers, diagnostics, delivery workers, and observability once, then shares those dependencies across adapters.

This keeps the CLI, HTTP server, SMTP servers, and workers from constructing different versions of the application.
