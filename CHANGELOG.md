# Changelog

## Unreleased

This release edits the initial schema in place. The production database must be recreated (backup, stop, drop, tag); see "Release that resets the database" in `deploy/README.md`.

Mail correctness:

- legacy charsets decode in bodies and encoded-word headers (windows-1256, ISO-2022-JP, KOI8-R, GB18030 and others);
- forwarded messages, calendar invitations and unnamed parts are kept as attachments instead of being dropped;
- replies carry full References chains; In-Reply-To, References and a conversation key are stored;
- HTML mail keeps the sender's text direction and language; inline `cid:` images render without any network request;
- HTML-only mail has a list preview and is searchable;
- very long bodies no longer make the search index refuse the message.

Protocol and operations:

- one SMTP session engine for inbound and submission, with PIPELINING;
- TLS certificates reload on renewal without a restart;
- bare LF is refused with a `521` reply instead of a silent disconnect;
- opportunistic STARTTLS failures fall back to plaintext unless MTA-STS enforces;
- `POSTLANE_HTTP_TRANSFER_TIMEOUT` lets large uploads and downloads finish on slow links;
- `POSTLANE_DEFAULT_TIMEZONE` sets the time zone for accounts that have not chosen one;
- folder search is 7 to 20 times faster on large mailboxes (1.4 s to 60-220 ms at 100,000 messages);
- alert examples and a database-reset runbook in the deployment docs.

Webmail:

- bulk selection with Archive, Spam, Trash, Mark read and Mark unread;
- Undo after every move; confirmation before permanent deletion;
- unread counts on the folder bar;
- a Settings page: name, time zone, signature, the name on each sending address, password, two-factor authentication and sessions;
- the sender's name in the From header;
- To, Cc and Bcc on the message page, links in plain-text mail, the conversation a message belongs to, and per-recipient delivery state for sent mail;
- a dark theme that follows the system setting, with a derived dark variant of the brand accent;
- an unknown local recipient in compose is named in the error.

Security:

- an open redirect through a control character in `next` is closed;
- attachment downloads carry a sandboxing CSP.

## 1.0.0

Initial standalone Postlane release:

- direct inbound and outbound SMTP for a single domain;
- private webmail, administration, TOTP MFA, and session management;
- PostgreSQL-backed mailboxes, quotas, retention, queueing, and backups;
- DKIM signing, SPF/DKIM/DMARC evaluation, MTA-STS, native junk scoring, and abuse controls;
- hardened SMTP submission with shared account throughput limits;
- production Compose for external PostgreSQL and an external HTTPS reverse proxy;
- application accounts with revocable credentials, transactional priority and expiry, idempotent submission, and a read-only delivery status API;
- a global SMTP DATA memory budget, SIZE/8BITMIME negotiation, and a concurrent worker pool;
- a redesigned, responsive webmail interface with configurable name, accent colour, logo, favicon and sign-in notice;
- administration for application accounts: creation, credentials shown once, revocation, and one-step address creation with delivery;
- tag-driven deployment through Gitman with a host overlay, database init script and runbook;
- unit, race, integration, fuzz, architecture, vulnerability, browser (isolation and accessibility), and container release gates.
