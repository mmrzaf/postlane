# Changelog

## Unreleased

No schema change: this release needs no database reset.

Security:

- the build requires Go 1.27.5, whose standard library fixes six vulnerabilities reachable from Postlane; an older cached builder image now fails the build instead of shipping them;
- wrong authenticator and recovery codes are limited per account, 10 an hour and then a block of one hour, however many addresses they come from. A new password starts a fresh count. The count is kept in memory, so a restart clears it;
- sign-ins and refused sign-ins, webmail and SMTP, are logged with account and address. What was typed is never logged unless it names an account;
- the client address behind a proxy can no longer be chosen by the client when the proxy adds a second `X-Forwarded-For` line or an unreadable hop;
- submission refuses field names with a space before the colon, such as `From :`, which carried a second sender or a visible Bcc past the checks;
- an administrator changes their own password in Settings, which asks for the current one, and no longer under Accounts;
- delivery refuses IPv6 addresses that lead to private IPv4 ones, and tries at most 10 addresses per attempt, so a domain that lists many dead servers no longer holds a delivery slot;
- attachment names no longer contain marks that reorder text, which could show a program as a PDF.

Mail correctness:

- DKIM signatures of messages with an empty body, and of messages with legacy 8-bit text, now verify; receivers saw them as broken;
- a sender such as `Doe, Jane <jane@example.net>`, or a name in an unknown charset, no longer hides who the message is from, and replies go to that address instead of the bounce address;
- damaged mail keeps everything that could be read instead of arriving empty;
- unencoded 8-bit names and subjects are readable;
- empty attachments are sent and shown instead of being dropped;
- message lines up to 64 KiB are accepted from the Internet, where lines over 998 bytes lost real newsletters. An environment that still sets `POSTLANE_SMTP_MAX_DATA_LINE_BYTES=998` keeps the old limit.

Delivery and SMTP:

- a retry from the queue page gets a full delivery lifetime, where an old message used to fail again at once;
- a 5xx greeting from one MX no longer fails the message while other hosts could take it;
- a short database outage no longer cuts off a delivery in progress, and answers submission with a temporary `451` instead of refusing the sender;
- overlong command and message lines get the documented replies;
- the Received header carries the trace id shown everywhere else;
- shutdown lets a message in transfer finish and closes idle sessions with `421`;
- a connection that sends commands without sending mail is dropped (`postlane_smtp_command_limit_total`);
- per-client limits count an IPv6 /64 as one source;
- error answers from a DNS blocklist no longer mark all mail as listed.

Webmail, new:

- Starred view, and search over all mail with `from:`, `to:`, `subject:` and `has:attachment`;
- a sender check on received mail: SPF, DKIM and DMARC in plain words, and the signals that put a message in Spam;
- the original message: full headers, and the whole message as `.eml`;
- recipient suggestions from earlier mail;
- mailing lists can be left by a prefilled message, or by the list's https link;
- a notice after sending that links to the message and its delivery;
- outgoing mail has an HTML form beside the text, with the signature set off and, when `POSTLANE_BRAND_NAME` is set, the brand below it.

Webmail, fixed:

- lines of right-to-left text in a mixed message keep their direction and punctuation;
- a form left open keeps working for the whole session, and a message written before signing in again comes back instead of being lost;
- a database outage shows an error instead of signing everyone out;
- wrong authenticator codes in Settings count toward the sign-in limits;
- searching for an address with `_` or `%` matches those characters;
- deleting the last page of a folder shows the page before it;
- on phones, a long subject or file name no longer widens or clips the page, and all message actions fit the action bar;
- administration notices can no longer be worded by a crafted link;
- errors appear on a page that says what happened and leads back, instead of a line of plain text;
- a few people signing in at once wait their turn instead of being told the server is busy;
- the preview of a right-to-left message stays beside its subject.

Operations:

- diagnostics warn when a certificate ends within 14 days and when `postmaster@` does not accept mail; the log warns daily about the certificate the SMTP listeners serve;
- a panic in an SMTP session or a delivery is logged with its stack.

## 1.1.0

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
