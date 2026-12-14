# Postlane 1.1.0 working document

Status: **released on GitHub as 1.1.0** (tag `v1.1.0` on the `release: 1.1.0` merge, GHCR image `ghcr.io/mmrzaf/postlane:1.1.0`, linux tarballs in the GitHub Release; production deployment pending the owner-run database reset, after which the same tag object is pushed to the Gitman remote). GitHub CI on `develop`, `main`, and the tag is green, including the Go 1.27.5 pin for the vulnerability scan and the tag-condition fix in the release workflow. This file is the persistent record of the 1.1.0 effort: findings, decisions, progress and verification evidence. Update it at every phase boundary. The version is 1.1.0 (owner decision, 2026-12-14): the change set adds user-visible features (Settings page, threading, bulk actions with Undo, dark theme, new env vars) on top of fixes, which is a minor bump, not a 1.0.1 patch.

Deployment consequence: this release edits `001_initial_schema.sql`. Migrations are checksum-verified, so the production database is recreated at release (owner-approved, owner-triggered; runbook in `deploy/README.md`).

## Findings

| # | Finding | Verdict | Status |
| --- | --- | --- | --- |
| 1 | Only UTF-8, Latin-1 and cp1252 bodies decode; encoded-word headers in other charsets stay raw (`platform/mime/parser.go`) | Confirmed by reading | fixed: WHATWG charset table via `x/text` for bodies and encoded words; undeclared 8-bit falls back to windows-1252; tests with windows-1256, ISO-2022-JP, KOI8-R |
| 2 | `message/rfc822`, `text/calendar` and unnamed non-text parts are silently dropped | Confirmed by reading | fixed: every non-body leaf is an attachment with a derived name (`message.eml`, `invite.ics`, `part-N.ext`) |
| 3 | Reply `References` holds only the parent Message-ID (RFC 5322 3.6.4); In-Reply-To/References are not stored | Confirmed by reading | fixed: `in_reply_to`/`references_header` stored; `domain/mail.ReplyReferences` keeps root and newest ids; integration-tested |
| 4 | Message HTML loses the sender's `dir`/`lang` (html/body dropped); the `dir="auto"` wrapper can override a declared direction | Confirmed by reading | fixed: the isolator emits a full document, carries validated `dir`/`lang`, defaults to `dir=auto`; fuzzing found and fixed an unterminated `<style>` swallowing the closing markup |
| 5 | `cid:` inline images never render (`img-src 'none'`) | Confirmed by reading | fixed: referenced raster parts are embedded as `data:` URLs (`img-src data:`); a linked URL would load without the Lax session cookie from the opaque-origin frame. Inline-shown images leave the attachment list |
| 6 | Times render in the server's zone (UTC in the container) | Confirmed by reading | fixed: per-account IANA zone in Settings, default `POSTLANE_DEFAULT_TIMEZONE`; every page and the reply quote use the reader's zone |
| 7 | Folder pills show total, not unread, counts | Confirmed by reading | fixed: unread counts for Inbox, Archive and Spam from a partial index on unread rows; totals stay in the list header |
| 8 | Permanent delete has no confirmation; moves have no undo (ISO-00.01.02-R13) | Confirmed by reading | fixed: bulk selection; every move leaves a notice with Undo (the server restores `previous_folder`, so no signed token is needed); Delete forever and Empty trash ask first. Undo after a merge follows the surviving projection |
| 9 | Inbound and submission SMTP are two duplicated state machines; no PIPELINING | Confirmed by reading | fixed: one session engine (`smtp/session.go`) with an inbound and a submission policy; PIPELINING on both, replies batched until input is drained; STARTTLS injection guard kept and tested; AUTH now honours `=` and `*` (RFC 4954), refuses a foreign authorization identity (RFC 4616) and AUTH inside a transaction; RCPT parameters answer 555 |
| 10 | TLS certificate is read once; renewal needs a restart | Confirmed by reading | fixed: both listeners serve certificates through a loader that rechecks the files every 30 s and keeps the last good pair on a half-written renewal; tested |
| 11 | Records said "never installed" | Confirmed | fixed (AGENTS.md, schema header, memory) |
| 12 | Opportunistic STARTTLS failure deferred the message until it expired; no plaintext fallback (RFC 7435). EHLO greeting line could parse as a keyword | Confirmed by reading | fixed: one plaintext retry on a fresh connection unless MTA-STS enforces; opportunistic TLS accepts 1.0+; tests with a fake MX |
| 13 | Senders cannot see per-recipient delivery state in webmail | Confirmed by reading | fixed: Sent messages list each recipient's state, labelled honestly (`remotely_accepted` reads "Accepted", not "Delivered") |
| 14 | Open redirect: `safeRelative` let `/<TAB>/host` through; browsers strip the tab and follow `//host` | Confirmed by reading | fixed: control characters and backslashes refused; table test |
| 15 | Attachment responses carried the sender's content type without a sandbox | Defence in depth | fixed: `Content-Security-Policy: sandbox; default-src 'none'` on downloads |
| 16 | HTTP read/write timeouts of 30 s cut off a message-sized compose upload or attachment download on a slow link | Confirmed by reading | fixed: `POSTLANE_HTTP_TRANSFER_TIMEOUT` (10 min) replaces the deadline on compose, attachments and message HTML. A proxy in front has its own limits (Traefik's entrypoint read timeout defaults to 60 s): document in deploy |
| 17 | Dockerfile defaulted to two named package mirrors (owner rule: mirrors only in deploy config) | Confirmed | fixed: upstream defaults; `.gitman.yml` already passes the mirrors as build args |

| 18 | Python's smtplib (and other LF-only clients) got a silent disconnect on bare LF | Found while seeding test mail | fixed: the refusal stays (anti-smuggling) but now answers `521 5.5.2` first, logs at info and counts `bare_lf_rejected_total` |
| 19 | A body over about 1 MiB of distinct lexemes made the `search_vector` insert fail, so the message was refused | Measured in PostgreSQL 18 | fixed: the indexed text is cut at 250,000 characters (at most 4 bytes each, under the 1 MiB limit); integration test with 150,000 distinct Persian words |
| 20 | HTML-only mail had no preview or search text; a tokenizer approach let an unclosed `<head>` or `<svg>` swallow the body | Found in review | fixed: `derived_text` from the HTML5 tree (`html.Parse`), bounded to 256 KiB on a rune boundary, fuzzed |
| 21 | The webmail From header was the bare address; the Sent view showed a header the server had rewritten | Confirmed by reading | fixed: per-address sender name (default the account name), From built with `net/mail` quoting; the Sent view shows the stored From |
| 22 | An unknown local recipient in compose said only "enter a valid address" | Found in the browser pass | fixed: `RejectedRecipientError` names the address ("There is no mailbox for …") |
| 23 | Saving a profile with a bad sender name stored the other fields, then reported a refusal | Found in review | fixed: names, zone and signature are validated before anything is saved (an address the account cannot send from, which only a forged form can submit, is still refused after the profile is stored) |
| 24 | A flash cookie with an unknown kind rendered an empty notice | Found by the new web tests | fixed: only known kinds parse |
| 25 | Searching a folder took 1.4-1.8 s at 100k messages: the recipient `OR EXISTS` kept the text index unused and probed recipients once per message | `EXPLAIN ANALYZE` on 100k messages with 255k recipients and 10k attachments | fixed: matches are collected (text index, recipients) and intersected with the folder: 60-80 ms for a rare word or an address fragment, about 200 ms for a word in a quarter of all mail. The count no longer joins `messages` without a query (42 to 12 ms). A trigram index would take the recipient scan (~40 ms) further but needs the `pg_trgm` extension; not worth a new deployment requirement at this scale |
| 26 | Compose fields had no inner padding; text touched the focus ring | Owner, from the browser | fixed: 12 px inline padding, Cc/Bcc toggle aligned to the same column |
| 28 | GO-2026-7052 (HTTP/2 CPU exhaustion) reported by govulncheck in `x/net` 0.63.0 and Go 1.27.4 | govulncheck | fixed in the module graph: `x/net` 0.64.0; govulncheck run under Go 1.27.5 reports nothing. The Go side needs a 1.27.5 toolchain: the `golang:1.27-alpine` build image is a floating tag that must be pulled fresh; this workstation's Go is still 1.27.4. Correction (2026-12-14): CI run 49313013115 proved setup-go's `1.27.x` resolves to 1.27.4, not 1.27.5, and govulncheck failed the unit job on six 1.27.4 stdlib vulnerabilities; the unit job is now pinned to `1.27.5` while the compatibility job keeps `1.27.x` |
| 27 | A large unread count stretched the folder bar | Seen with 100k messages | fixed: badges show at most `999+`; the exact count stays in the accessible text |

## Decisions

- Production mail is disposable; `001` stays the only migration and is edited in place (owner, 2026-12-13).
- `golang.org/x/text` promoted from indirect to direct (ISO-00.01.02-R07): it solves legacy charset decoding with the WHATWG label table browsers use. The alternative, hand-written tables, would cover a fraction of the charsets and duplicate a maintained dependency already in the build.
- Unknown charsets are not reported in `parse_error`: the fallback (UTF-8, else windows-1252) loses no bytes, and a parse warning nobody reads is not worth a field.
- SMTPUTF8 (RFC 6531) is not advertised. Local addresses are ASCII by schema, and accepting UTF-8 envelope senders that webmail could not answer would be inconsistent. Revisit together with outbound SMTPUTF8.
- The public MX listener accepts TLS 1.0 and up, because a peer limited to old TLS otherwise falls back to plaintext (RFC 7435). Submission, which carries credentials, stays at TLS 1.2.
- Conversations are grouped by a stored `thread_key` (first References id, else the parent's key, else the own Message-ID) and shown on the message page; the list stays one row per message. A threaded inbox would need JavaScript-free expand/collapse and doubles the list query cost for little gain at this scale.
- Undo is server-side (`previous_folder`), not a signed token: the server already knows where a message came from, and a token would add a key and an expiry to get the same answer.
- The dark theme follows `prefers-color-scheme`; there is no manual toggle (it would need a stored preference for every page and a cookie before sign-in). The operator's accent gets a derived dark variant: neutral accents become the dark text colour, coloured ones are lightened to 4.5:1 on the dark surface.
- `time/tzdata` is embedded in the binary (about 450 KB), so an account's time zone loads on a host without a zoneinfo database; the image's `tzdata` package stays for the PostgreSQL client tools.
- Kept from 1.0.0: no JavaScript, no remote images, no IMAP/POP/JMAP, no HTTP send endpoint or webhooks, one daemon per domain. Drafts stay deferred.

## Progress

- Phase 0 (records, tracker): done.
- Phase 1 (live-mail correctness): findings 1-5 and 12 fixed. Audited without defects: MTA-STS (RFC 8461), the authentication engine (SPF null sender, DKIM result mapping, DMARC From rules), the delivery worker (leases, outcome recording, retry bounds).
- Phase 2: done (findings 9, 10; SMTPUTF8 deferred).
- Phase 3: done (findings 14-17). Reviewed without defects: CSRF (double-submit with `__Host-` cookies plus Origin check), session cookies, proxy-chain client IP, admin MFA gate, login timing (dummy hash), API bearer throttling, backup commands (no shell, password via env), security headers.
- Phase 4: done (findings 6-8, 13, 18-24). Bulk actions with Undo, delete confirmation, unread counts, per-account time zone, Settings page (profile, sender names, signature, security), conversation list, To/Cc/Bcc, linkified plain text, delivery state, dark theme. Browser pass at 390, 768 and 1280 px in light and dark; axe clean on every page in both schemes.
- Phase 5 (operations, production reset runbook): query plans done (finding 25). At 100k messages with 255k recipients: first page 0.7 ms, Sent page with recipients 5 ms, unread counts 6 ms (partial index), conversation 0.4 ms, search 60-220 ms (was 1.4 s), page 800 108 ms (accepted: deep offsets are rare and still fast enough).
- Phase 5 docs: alert examples with the real metric names (`docs/DEPLOYMENT.md` section 15), certificate reload, the proxy upload limit, and the database-reset runbook (`deploy/README.md`).
- Phase 6: README, SDD, ARCHITECTURE, VALIDATION, DEPLOYMENT, deploy README and CHANGELOG updated; `POSTLANE_DEFAULT_TIMEZONE` in both env examples.

## Verification evidence

- Unit and package tests pass (`go test ./...`), including new web flow tests (batch, Undo, tampered flash, delete confirmation, profile refusal) and integration tests (thread keys, conversation, move/restore/merge, Delete forever only from Trash, preferences, sender names, long multibyte body).
- `go test -race -tags=integration -p 1 ./...` against disposable PostgreSQL 18.7 and 17.10 (the CI version): pass on both.
- `EXPLAIN ANALYZE` at 100,020 mailbox rows: see Phase 5 progress.
- `make browser-test` with Playwright Chromium and axe-core: isolation and UI checks pass, axe clean in light and dark at 1280 and 390 px.
- `FuzzTextFromHTML` 45 s (1.28 M execs): no failures.
- `make fmt-check mod-verify vet test-race fuzz-smoke`: pass (fuzz smoke now includes `FuzzTextFromHTML`, also in CI).
- Database reset rehearsed against a 1.0.0-created database (see `deploy/README.md`): refusal, drop, migrate, init, `/readyz` 200.
- `time/tzdata`: in an empty (`FROM scratch`) image, the binary loads `Asia/Tehran`; the same code built without the import refuses it.
- Message page and reply tests: Bcc shown only on the Sent copy, reply to a sent message keeps its sender and To, delivery labels never say "Delivered" for remote acceptance.
- Screenshots at 390, 768 and 1280 px in light and dark, with 100k messages loaded for the 768 pass.
- Real daemon on a scratch database: seeded mail in windows-1256, ISO-2022-JP and HTML-only; a browser drove select, archive, Undo, Settings, reply, trash, restore and delete forever; screenshots reviewed.
- GitHub tag workflow (`.github/workflows/release.yml`): a `v*.*.*` tag builds linux/amd64 and linux/arm64 tarballs with `SHA256SUMS`, pushes `ghcr.io/<owner>/postlane` (plus `latest` on non-prerelease), and publishes the GitHub Release with the CHANGELOG section as notes. Manual dispatch runs the same builds and publishes nothing, so it is tested on `main` before tagging. The tag pushed to GitHub is the same tag object later pushed to the Gitman remote, whose push is what deploys production after the database reset.
