# Software design

## Goals

Postlane provides a compact, auditable mail system for one private/business domain:

- receive standard Internet SMTP safely;
- store accepted mail durably in PostgreSQL;
- provide private webmail and account administration;
- send local and external mail from authorized identities;
- deliver external recipients directly to their MX hosts;
- operate without a relay or separate spam daemon;
- remain recoverable and understandable under failure.

## Non-goals

Postlane does not provide IMAP, POP3, JMAP, public signup, organizations/tenants, calendar/contact sync, mailing lists, newsletter/bulk delivery, or an extensible plugin ecosystem. There is also no HTTP send endpoint and no webhooks: SMTP is the single submission path, and status is polled.

## Account/address model

An account is a login/security identity. An address is a mail identity. Assignments define whether an account may receive for, send from, or use an address as its default sender.

This separation allows aliases/shared addresses without conflating mailbox login identity with RFC mailbox identity.

## Inbound contract

Anonymous SMTP can deliver only to configured local recipients. It cannot relay arbitrary external recipients.

Recipient resolution happens before DATA. After DATA, Postlane bounds parsing, evaluates authentication/native junk policy, then stores the accepted message and mailbox projections transactionally. SMTP success is sent only after that transaction commits.

Quota failures are protocol-significant: account mailbox exhaustion and temporary installation-wide storage pressure are distinguished so remote MTAs can make the right retry decision.

## Message representation

The database retains the original received/generated message bytes and parsed display/search fields. Locally owned transport metadata is stored separately so receiver trace information can be presented without invalidating the exact bytes used for inbound cryptographic authentication evidence.

Attachments are decoded for mailbox access but remain bounded by parser/message limits. Every non-body part is kept as an attachment, including forwarded messages and calendar invitations; inline `cid:` images referenced by the HTML are embedded into the isolated message view instead of being listed.

Text in legacy charsets is decoded with the WHATWG charset table, in bodies and in encoded-word headers. HTML-only messages get a plain-text rendering (`derived_text`, from the HTML5 parse tree, at most 256 KiB) that feeds the list preview and search. The search index covers the sender, subject and text, cut at 250,000 characters so that no message can exceed PostgreSQL's 1 MiB tsvector limit and be refused for it.

Each message stores In-Reply-To, References and a `thread_key`: the first References id, else the key of the message it replies to, else its own Message-ID. Replies carry the parent's References plus its Message-ID, keeping the root when the list is trimmed. The message view lists the other messages of the conversation; the mailbox list stays one row per message.

A mailbox view is one folder, all mail, or starred mail outside Spam and Trash. Free text in a search covers sender, subject, text and recipients; `from:`, `to:`, `subject:` and `has:attachment` narrow it. Recipients other than To and Cc are found only by the account that sent the message, so a search never reveals a blind copy.

The message view shows the stored authentication results. Its verdict follows DMARC, the only result about the address people see, and says that a verified sender is not a safe one. A mailing list's `List-Unsubscribe` offers a prefilled message that the user reviews and sends, or an https link the browser opens; Postlane itself never requests a sender's URL, and Spam and Trash offer neither.

## Inbound policy

SPF, DKIM and DMARC establish sender-domain authentication/alignment. Optional DNSBL results and built-in deterministic heuristics add junk signals. Policy outcomes are:

- accept to Inbox;
- accept to Junk;
- temporary defer;
- permanent reject when an enforced policy requires it.

A valid authenticated sender can still be malicious. Native content/reputation heuristics therefore supplement authentication rather than treating authentication as proof of safety.

## Web authentication

Passwords are Argon2id. Hashing capacity is globally bounded. Credential abuse state includes both source-only and source+username dimensions.

Session tokens contain high cryptographic entropy; only token hashes are stored. Sessions are bounded per account and can be revoked individually or as a set.

Password/reset mutations revoke sessions as an application invariant rather than relying on each adapter to remember the side effect.

## TOTP MFA

TOTP uses the standard 30-second/6-digit HMAC-SHA-1 profile for authenticator interoperability, accepting only the adjacent time window. MFA secrets are encrypted at rest with an installation AES-256-GCM key. One-time recovery codes carry independent high entropy and are stored as hashes.

MFA setup requires password re-verification. Enabling MFA atomically revokes other web sessions while serializing against new session creation. Disabling MFA requires both the current password and a valid authenticator/recovery code and then revokes sessions. Ten wrong codes for one account within an hour block further codes, right or wrong, for an hour.

An operator can reset a lost MFA configuration through the authenticated host CLI; this also revokes web sessions.

## Submission

Webmail compose and SMTP submission share the same application service. The shared service owns sender authorization, recipient normalization, account throughput limits, message limits, DKIM signing and persistence.

Webmail writes plain text and sends it as `multipart/alternative` with an HTML rendering of the same words: paragraphs, nested quotes, links and the set-off signature, with no images. The mailbox keeps showing the text. When `POSTLANE_BRAND_NAME` names the installation, the signature ends with "name · domain"; the block is part of the text being written, so the writer sees it and can change it.

Application accounts (`kind='application'`) are the identity for backends: no webmail login, revocable `plk_` credentials, transactional queue priority, a per-account message lifetime, and their own sending budget. A client-chosen `Message-ID` identifies a message per account: an identical resubmission returns the original receipt, and a different message reusing the id is refused with `550 5.6.0`. Webmail compose uses the same mechanism through a per-form key, so a double click sends once.

SMTP submission additionally requires TLS and password authentication. Raw submitted headers are normalized/validated before signing. Postlane owns trace/authentication/DKIM fields; clients cannot inject them. Duplicate singleton headers are rejected, closing ambiguous `From`/signing behavior.

## Outbound queue

Each external recipient is represented by a durable job. Workers claim due jobs with a lease. A crashed worker's lease is recovered.

Application mail is claimed before ordinary mail. A job whose message lifetime has passed ends as `expired` without a bounce. Workers run in slots, so one slow remote does not hold back others, and outcomes are recorded even during shutdown. Backends read per-recipient results from `GET /api/v1/messages`; states describe what Postlane knows (`remotely_accepted` is the remote server's SMTP acceptance, not inbox placement).

Temporary SMTP/network/DNS failures are retried. Early retries are fast for time-sensitive mail and include random jitter to avoid synchronized retry storms. Retry age and attempt counts are finite. A retry from the queue page starts a new generation with a full lifetime; one whose message lifetime has passed is refused.

A host that refuses the connection itself with 5xx speaks only for that host: the domain's other hosts are tried, and the message fails only when all of them refuse. A refused sender, recipient or message settles the delivery at once.

The SMTP remote-accept/local-commit boundary is at-least-once. A crash in the tiny interval after the remote server accepts but before local completion commit may cause a retry/duplicate; arbitrary Internet SMTP cannot participate in a database transaction.

## Direct SMTP security

MX names are resolved and only public destination IPs are eligible for direct dialing. The validated IP is pinned for the connection while the MX hostname remains the TLS identity, preventing a second DNS lookup from bypassing the destination check.

MTA-STS enforcement upgrades destinations that publish a valid enforcing policy: MX policy match, STARTTLS, and Web-PKI certificate identity are required. Valid policy state persists through PostgreSQL until expiry.

## Deletion and retention

Normal delete moves to Trash. Moves remember the folder a message left, so every move offers Undo and Restore in Trash returns each message where it came from. Permanent deletion (one message or Empty trash) asks for confirmation first. Housekeeping purges expired Trash, terminal queue history, expired/revoked sessions, stale transport-security cache entries, and unreferenced physical messages in bounded batches.

Logical storage accounting follows physical payload references rather than folder-projection count, preventing double charging/releasing for self-sent/shared mail.

## Operations and recovery

Readiness requires database access. Metrics/logs expose queue and storage state. Backup commands use PostgreSQL client tools without shell interpolation and produce checksummed metadata.

Production release procedure is snapshot/backup -> stop or drain old release -> migrate explicitly -> start immutable new release -> validate. Binary rollback after a schema migration is not assumed; restoring the pre-upgrade database snapshot is the safe rollback boundary when an older binary does not understand newer migrations.
