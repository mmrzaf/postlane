# Postlane software design document

**Release:** V1  
**Architecture:** modular monolith  
**Language:** Go  
**Database:** PostgreSQL  
**Deployment target:** one Linux host/VPS, typically containerized

## 1. Product definition

Postlane is a private, single-domain email platform. An administrator configures one domain, creates accounts, assigns addresses, and users read/send mail through webmail. There is no public signup.

Example:

```text
configured domain: example.com

account: alice
addresses:
  alice@example.com
  support@example.com
```

Addresses and accounts are separate. A shared address can deliver to several accounts, and an account may send only from explicitly authorized addresses.

## 2. V1 goals

Postlane must:

- receive SMTP mail for configured local addresses;
- reject anonymous relay to external domains;
- persist accepted mail durably in PostgreSQL;
- provide authenticated webmail;
- support accounts, shared addresses, plus addressing, and optional catch-all;
- send local mail atomically without external SMTP;
- queue and deliver external mail directly by MX or through a relay;
- sign outbound mail with DKIM when configured;
- evaluate inbound SPF, DKIM, and DMARC;
- provide bounded abuse controls;
- provide admin/diagnostic/health/metrics surfaces;
- survive process restarts without losing accepted or queued mail;
- support PostgreSQL-native backup/restore.

## 3. V1 non-goals

- public registration;
- multi-tenant organizations;
- multiple hosted customer domains;
- IMAP/POP3;
- calendar/contacts;
- mailing lists;
- distributed storage or clustering;
- billing;
- built-in malware engine;
- exactly-once remote SMTP delivery.

## 4. Identity model

### Account

An authenticated human/admin identity:

```text
id
username
display_name
password_hash
role
status
created_at
updated_at
```

Roles: `admin`, `user`.

### Address

An email local-part under the configured domain. Addresses do not own passwords.

### Account-address assignment

A many-to-many mapping with:

```text
can_receive
can_send
is_default_sender
```

This supports shared addresses while keeping login identity unambiguous.

## 5. Mailboxes

V1 folders:

```text
Inbox
Sent
Archive
Spam
Trash
```

There is intentionally no server-side Drafts feature in V1.

Mailbox state is per account/message projection, not stored globally on the canonical message.

## 6. Message storage

PostgreSQL stores the original raw RFC message plus parsed metadata. Raw preservation is mandatory so messages can be reparsed and debugging does not depend on parser behavior at receipt time.

Core tables include:

```text
accounts
addresses
account_addresses
web_sessions
messages
message_recipients
attachments
mailbox_messages
message_security
message_dkim_results
delivery_jobs
delivery_attempts
schema_migrations
```

Empty security arrays are stored as empty PostgreSQL arrays, never SQL NULL.

## 7. Inbound SMTP

Public server-to-server SMTP supports the required V1 state machine including:

```text
EHLO / HELO
MAIL FROM
RCPT TO
DATA
RSET
NOOP
QUIT
STARTTLS when configured
```

Limits include connection count, command/data line bounds, message size, recipient count, timeouts, IP rate controls, and invalid-recipient blocking.

`RCPT TO` accepts only local configured recipients, plus-address forms, or catch-all matches. An anonymous client cannot relay to an external recipient.

The final `250` after DATA is returned only after persistence succeeds.

## 8. Mail authentication and policy

Inbound evidence includes SPF, all relevant DKIM signatures, and DMARC evaluation using the current DNS-tree model. Temporary authentication errors can defer receipt when configured.

Authentication evidence and policy are separate:

```text
SPF/DKIM/DMARC/DNS reputation
            |
            v
      normalized evidence
            |
            v
       inbound policy
            |
      accept / spam / defer / reject
```

This keeps RFC mechanics outside SMTP protocol code and makes the same evidence available to diagnostics/admin views.

## 9. Submission

Two entrypoints share the same submission service:

- authenticated webmail;
- optional SMTP submission listener.

Submission validates:

- authenticated account;
- authorized sender identity;
- message/recipient size limits;
- local-recipient existence;
- null reverse-path rules when used by SMTP submission.

The service builds one MIME message, applies DKIM when enabled, and atomically persists Sent/local/queue state.

## 10. Outbound delivery

Modes:

### Direct

Resolve MX and deliver to remote SMTP over TCP/25 with opportunistic STARTTLS.

### Relay

Submit to one configured smart host. Relay credentials may not be used with plaintext transport.

The queue is persistent and leased. Temporary failures defer with backoff; permanent failures create a local DSN unless the original envelope sender was null.

## 11. Webmail

V1 provides:

- Inbox/Sent/Archive/Spam/Trash;
- message view;
- compose/reply/reply-all/forward;
- attachments;
- sender selection;
- search;
- read/star/move/delete;
- admin console for admin accounts.

Remote/untrusted HTML is never injected directly into the application document.

## 12. Administration

Admin capabilities include:

- create/enable/disable accounts;
- password reset/session revocation;
- create/assign/unassign/enable/disable/remove addresses;
- queue list/detail/manual retry;
- diagnostics;
- status/storage/security summaries;
- bounded recent logs.

Manual queue retry is allowed only for failed or deferred jobs.

## 13. Observability

Structured `slog` output is the durable logging source for the deployment runtime. A bounded in-memory ring exists only for convenient recent-log display.

Endpoints:

```text
/healthz  process alive
/readyz   PostgreSQL/application ready
/metrics  bearer-protected when configured
```

## 14. Backups

Postlane delegates database archive semantics to PostgreSQL:

- `pg_dump` custom-format archive;
- adjacent SHA-256/size manifest;
- verification before restore;
- explicit target URL;
- explicit confirmation;
- additional override when target matches configured live DB;
- `pg_restore --single-transaction` behavior through the backend;
- post-restore analysis.

Private DKIM/TLS/configuration files are outside PostgreSQL and must be backed up separately.

## 15. Configuration

Public configuration keys use `POSTLANE_*`; database connectivity uses `DATABASE_URL`.

Configuration is validated at startup. Offline commands load only the minimum required subset (for example DKIM generation does not require a database connection).

## 16. Deployment model

Recommended production services:

```text
nginx
Postlane
PostgreSQL
```

Public ports:

```text
25   SMTP
80   HTTP redirect / certificate workflow
443  webmail HTTPS
587  optional authenticated submission
```

PostgreSQL and Postlane's internal HTTP port are not public.

## 17. Reliability invariants

- SMTP success means the accepted message is durable.
- Queue state survives restart.
- Queue claims use leases and deterministic PostgreSQL locking.
- Local cross-sends acquire account/address locks in deterministic order.
- Migrations are checksum-verified and unknown future migrations are rejected.
- Per-job delivery panics are contained at worker boundaries.
- parsers/readers have explicit bounds.

## 18. Testing requirements

Release gates include:

- formatting;
- module checksum verification;
- `go vet`;
- race-enabled unit tests;
- PostgreSQL integration tests;
- fuzz smoke tests for addressing, SMTP, MIME, and HTML isolation;
- vulnerability scan;
- runtime container build/version verification.
