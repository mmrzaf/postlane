# Postlane architecture

## Product boundary

Postlane is a single-process, single-domain mail platform. Run one active daemon per domain; process-local abuse budgets intentionally make horizontal replicas unsupported. The daemon owns:

- inbound SMTP;
- optional authenticated SMTP submission;
- private webmail/admin HTTP;
- local mailbox delivery;
- direct outbound MX delivery;
- native authentication/junk policy;
- queue workers and housekeeping;
- operational diagnostics/metrics.

PostgreSQL is the durable state store. An external reverse proxy terminates public HTTPS. No message relay, IMAP/POP server, Redis, queue broker, or external spam daemon is part of the architecture.

## Dependency direction

```text
adapters / platform / bootstrap
             |
             v
       application services
             |
             v
          domain model
```

Domain and application packages do not import protocol or persistence adapters. An architecture test enforces the main dependency boundaries.

## Process topology

```text
                        Internet
                 +---------+---------+
                 |                   |
             SMTP :25           remote MX :25
                 |                   ^
                 v                   |
          +-----------------------------+
          |          Postlane           |
          |                             |
Browser ->| HTTP          delivery queue|
(proxy)   | SMTP submit   housekeeping  |
          +--------------+--------------+
                         |
                         v
                 external PostgreSQL
```

Public HTTP is expected to terminate at an external HTTPS proxy. The Postlane HTTP listener should be reachable only by that proxy. SMTP port 25 is public. Port 587 is optional and should only be published when SMTP submission is required.

## Durable mail model

A message is stored once as the physical message object, with mailbox projections referencing it. This avoids duplicating large raw/body/attachment payloads when one physical message is visible in multiple folders or accounts.

The stored representation retains original RFC message bytes and separately records locally generated transport metadata. This allows SPF/DKIM/DMARC evidence to remain tied to the bytes that actually arrived while still presenting required local trace fields.

Mailbox/account logical storage accounting is reference-aware. Removing one projection does not release bytes still referenced by another mailbox projection or an active delivery job.

## Inbound SMTP

Inbound and submission share one session engine (`adapters/smtp/session.go`) with a policy per listener: inbound routes recipients and never offers AUTH; submission requires TLS before AUTH and authorizes senders. Both advertise PIPELINING (RFC 2920): replies are buffered until the client's input is drained, and a client that pipelines commands after STARTTLS gets `554` and is disconnected, so plaintext cannot be injected into the encrypted session. A line ending in a bare LF is refused with `521 5.5.2` and the connection closed, which blocks SMTP smuggling through lenient line parsing. Certificates are reloaded from disk when they change.

A connection may send 100 commands that lead to no message before it is dropped with `421`, so one held open cannot be used to probe or to tie up a slot. On shutdown an idle session gets `421`, and one in the middle of a message has 15 seconds to finish it; a message already accepted is never abandoned. Per-client limits count an IPv6 /64 as one source, because one client controls all of it.

The inbound adapter performs protocol/state validation and cheap abuse admission first. Recipient routing is checked before DATA. Message persistence and final quota checks happen transactionally before the final `250` response.

The application pipeline is:

```text
SMTP envelope + DATA
        |
        v
bounded MIME parse
        |
        +--> SPF / DKIM / DMARC
        |
        +--> optional DNSBL reputation
        |
        +--> native deterministic junk heuristics
        |
        v
accept / Junk / reject / defer
        |
        v
transactional message + mailbox storage
```

Temporary authentication DNS failures can defer delivery instead of making a permanent decision from incomplete evidence.

## Native junk policy

Postlane keeps filtering deterministic and explainable. Authentication results and native heuristics contribute to a score. Native signals include malformed structure, local-domain impersonation without aligned DMARC, suspicious Reply-To/domain relationships, link characteristics, HTML-only mail, risky attachment types, and a From field that does not name senders of one domain.

Messages at or above the configured threshold are stored in Junk. DMARC reject policy can be enforced at SMTP time. DNSBL lookups are optional rather than a required architectural dependency; only a listing answer (`127.0.0.0/8`) scores, and the error answers lists give to a blocked or over-quota resolver (`127.255.255.0/24`) count as no answer.

Mail that is damaged but acceptable is stored with whatever could be read. Headers and bodies in legacy or undeclared charsets are decoded the way browsers do, and a header that cannot be decoded keeps its address, so the claimed sender stays visible.

## Authentication and MFA

Passwords use Argon2id. Expensive hashing is globally concurrency-bounded. Credential throttling combines:

- a source-IP attempt budget that cannot be bypassed by rotating usernames;
- a source-IP + username budget;
- failure blocking.

Web sessions are server-side, hashed at rest, bounded per account, and revocable.

TOTP MFA secrets are encrypted with an installation master key using AES-256-GCM. Recovery codes are high-entropy one-time values stored only as SHA-256 hashes. Enabling MFA and creating web sessions synchronize on the account row so a password-only login cannot race through after MFA becomes active. Enabling MFA revokes older sessions. Wrong codes are counted in memory for the account rather than the client, because whoever reaches that step already knows the password and may use many addresses. Sign-in counts are bound to the credential version, so a new password starts afresh, and Settings counts alone, so guessing at sign-in cannot lock the owner out of a session they have.

SMTP AUTH deliberately remains password-only. Therefore MFA-enabled human accounts cannot use SMTP AUTH; applications that need port 587 should use a dedicated least-privilege account with only the necessary sender assignment.

## Submission and outbound authorization

Webmail compose and SMTP submission converge on the same `application/submission` service. That shared layer owns:

- sender authorization;
- recipient normalization/classification;
- message-size/recipient bounds;
- the per-account outbound throughput budget (people and application accounts have separate budgets);
- idempotent submission keyed on `(account, Message-ID)` with a fingerprint of what was submitted;
- DKIM signing;
- transactional queue/local-delivery storage.

Raw SMTP submission receives additional strict RFC header validation. Client-controlled trace/authentication fields are rejected, singleton headers cannot be duplicated, and the visible `From` must be exactly one mailbox authorized for the authenticated envelope sender.

## Application accounts and delivery status

An application account is the identity of a backend. `app_credentials` holds revocable credentials; the submission transaction re-checks the credential under a row lock, so revocation, password reset and MFA enablement all end an open SMTP session at its next message. Jobs from application accounts are inserted with priority 0 and an `expires_at` derived from the account's lifetime; the worker orders by priority and expires, rather than bounces, jobs that are too old.

`GET /api/v1/messages` is read-only and authenticated with the same credential. It has its own failure gate and per-account limiter, separate from webmail sign-in.

## Direct outbound delivery

External recipients create durable delivery jobs. Workers claim jobs with leases so process crashes can be recovered. Remote SMTP has no distributed transaction with PostgreSQL, so the boundary is intentionally at-least-once: a crash after remote acceptance but before the local completion commit can produce a rare duplicate.

Temporary failures use fast early retries with bounded jitter before longer backoff. Permanent recipient failures finalize the job and generate a local DSN where appropriate.

STARTTLS is opportunistic unless MTA-STS enforces (RFC 7435): when a receiver advertises STARTTLS but the handshake fails, delivery retries once on a fresh connection without TLS instead of deferring until the message expires. Under an enforcing MTA-STS policy there is no such fallback. Opportunistic TLS accepts TLS 1.0 and up, because the alternative for an old receiver is no encryption at all.

Direct MX resolution is guarded before dialing. Loopback, private, link-local, CGNAT, multicast, documentation, benchmark, and other non-public destinations are refused to prevent malicious MX records from turning Postlane into an internal-network probe.

MTA-STS policies are fetched over bounded HTTPS, validated, persisted in PostgreSQL, cached, and enforced until expiry. Cached policies periodically re-check the `_mta-sts` TXT policy id so legitimate policy updates are adopted without discarding a still-valid enforcing policy when refresh fails. Under an enforcing policy, every failure before authenticated TLS remains temporary; a pre-TLS attacker cannot manufacture a permanent SMTP failure to force a bounce.

## Storage lifecycle

Three separate controls prevent unbounded growth:

1. per-account mailbox logical quota;
2. installation-wide logical mail ceiling;
3. bounded retention for Trash and completed delivery history.

Delete from a normal folder moves to Trash. Each move records `previous_folder`, which is what Undo and Restore use; the server decides where a message returns, so the browser never names a destination it could forge. Delete from Trash is permanent and confirmed first. Housekeeping purges expired Trash projections, terminal queue history, expired sessions, stale MTA-STS entries, and physical messages that no longer have any durable reference.

Housekeeping uses bounded batches so cleanup does not become a long blocking transaction.

## PostgreSQL transaction boundaries

High-value invariants are enforced in repositories, not left to HTTP/SMTP callers:

- password change/reset and session revocation;
- session creation against the exact authenticated password hash;
- MFA/session race prevention;
- quota reservation/release;
- accepted inbound persistence before SMTP success;
- queue claiming/leasing;
- reference-aware physical cleanup.

This keeps security properties consistent across CLI, HTTP, SMTP, and background workers.

## Web security boundary

Webmail uses server-side sessions, secure cookies, same-origin checks, CSRF tokens derived from the session, bounded request bodies, restrictive response headers, and trusted-proxy parsing that only honors forwarded headers from explicitly configured proxy ranges.

HTML email is not inserted into the normal webmail DOM. It is isolated in a sandboxed iframe with a restrictive CSP and navigation/network-affecting metadata stripped. The webmail pages run no JavaScript (`script-src 'none'`), so compose double-submit protection, the skip link and all navigation work server-side. Accessibility is checked in Chromium with axe (WCAG 2.2 AA) at desktop and phone widths. Remote images in HTML mail are never loaded; there is no opt-in, so opening a message cannot reveal that it was read. Attachments are served as downloads with `nosniff` rather than executed in the webmail origin.

Without a script, state lives in three places. Menus, dialogs and the phone drawer are HTML popovers, and a selection or a started reply is read by CSS with `:has()`. Where the reader is lives in the address: a message link carries the view, search and page it was opened from (`in`, `q`, `page`), so the list beside it, the way back and its neighbours need nothing stored. The notice about new mail is a small frame (`/mail/pulse`) that reloads itself every minute; it is the only page of the interface that may be framed, and only by the interface. A form whose first button would act on a message starts with a button that does nothing, because Enter in a checkbox presses the first one.

Typefaces are embedded in the binary and served from `/assets/fonts/` under names that carry their version. Assets with a version in the address are cached for good.

## Operations

The daemon exposes:

- liveness/readiness endpoints;
- Prometheus-format metrics;
- structured logs;
- queue inspection/retry;
- DNS/TLS/DKIM diagnostics;
- logical mail storage and physical database-size visibility;
- PostgreSQL-native backup/verify/restore commands.

Readiness is bounded so a health checker cannot create an unbounded PostgreSQL ping workload.

## Migrations

Schema migrations are ordered SQL files embedded in the binary. Applied migration checksums are recorded and verified. Production runs migrations explicitly before starting the new release; automatic migration is disabled by default.

## Source packages

```text
cmd/postlane/          executable entrypoint
internal/domain/       entities and stable mail/security data concepts
internal/application/  use cases and ports
internal/adapters/     SMTP, HTTP, PostgreSQL, DNS, diagnostics, backup
internal/platform/     configuration, DB bootstrap, MIME, cryptography, logging
internal/bootstrap/    dependency composition and daemon lifecycle
```
