# Postlane 1.0.0 release working document

Status: **Released as 1.0.0 on the owner's decision.** Engineering scope is complete and verified as listed. The owner-side items at the bottom could not be proven from a development machine and are validation on the first host, not completed work: real mail exchange with outside providers and a multi-day soak are still open, and the first deployment is where they start.
Decision (owner): Postlane has never been installed anywhere. The schema lives in a single
`001_initial_schema.sql` that is edited in place; there are no compatibility shims or forward
migrations before 1.0.0.

## Verification evidence (2026-12-05, branch `develop`, Go 1.27.4, PostgreSQL 18 scratch instance)

| Gate | Result |
| --- | --- |
| `go build`, `go vet`, `gofmt -l`, `go mod verify` | pass |
| `go test -race -tags=integration ./...` against PostgreSQL 18 | pass |
| `govulncheck ./...` | no vulnerabilities (one reachable `x/text` issue found and fixed by upgrade) |
| Fuzz smoke (`make fuzz-smoke`: addressing, SMTP path, MIME, HTML isolation, app-credential token) | pass |
| Browser, real Chromium (`make browser-test`) | HTML isolation test and axe WCAG 2.2 AA over login, inbox, message, compose and security at 1280 and 390 px: pass. Negative control: a low-contrast colour made axe fail. |
| Container | image builds; `migrate` then `serve` run as `postlane:postlane` against the database; `/healthz`, `/readyz` and `/metrics` respond |
| End to end, real daemon and sockets | STARTTLS submission with an application credential, local and remote recipient, identical retry (deduplicated), reused Message-ID (refused `550 5.6.0`), bad token (`535`), status API by Message-ID (`delivered_locally`, `failed` with reason), API bad token (`401`) |
| Backup/restore drill | `backup create`, `verify` and `restore` into a second database: row counts match, restored copy opens with the same configuration; a flipped byte fails verification |
| Load: 60 simultaneous 1 MiB senders against a 12 MiB DATA budget | exactly four admitted (the budget), 56 refused `451 4.3.1` before uploading, heap growth 15 MiB. Before the fix (chunked reservation) one was admitted and heap grew 110 MiB. |
| Failure injection (queue) | 10 concurrent workers claim 300 jobs with no duplicates; transactional jobs are claimed first; a worker holding a lease cannot be raced and its jobs are reclaimable after the lease lapses; expiry produces no bounce |

## Verdicts on the 13 leads

| # | Lead | Verdict | Status |
| --- | --- | --- | --- |
| 1 | MFA session-creation race | **Confirmed.** The MFA check was a subquery inside the `FOR UPDATE` statement and kept that statement's snapshot, so a login blocked behind MFA enablement still created a password-only session. | Fixed (`adapters/postgres/auth.go`). Regression test fails on old code, passes on new. |
| 2 | MFA confirm not bound to verified secret | **Confirmed.** `Enable` updated by account only, so a concurrent setup restart could activate an unverified secret. | Fixed: `Enable` requires the verified ciphertext and `enabled_at IS NULL`; new `ErrSetupChanged`. Tested. |
| 3 | SMTP sessions keep authority after security changes | **Confirmed** for password reset and MFA enablement (account status and address permissions were already re-checked per message). | Fixed: new `accounts.credential_version` (bumped on password set/reset and MFA enable, not on hash upgrades) is captured at AUTH and re-checked under the account row lock; a revoked session gets `421 4.7.0` and is closed so the client re-authenticates. Tested, including that a hash upgrade does not kill sessions. |
| 4 | MFA disable / session revocation not atomic | **Confirmed** (web handler and CLI revoked in a separate step; disable took no account lock). | Fixed: one transaction locks the account, deletes MFA, revokes sessions. Tested. |
| 5 | Memory exhaustion from concurrent large DATA | **Confirmed by inspection:** the only bound was per message, so 96 default connections x 25 MiB could buffer about 2.4 GiB before parsing copies. | Fixed: one global byte-weighted budget (`POSTLANE_SMTP_DATA_MEMORY_BYTES`, default 256 MiB, validated to be at least 3x the max message) shared by both listeners; each message reserves 3x its size while buffered and processed; a declared `SIZE` is reserved in full and refused with a temporary `451 4.3.1` before any upload; undeclared sizes grow the reservation and are refused after draining. Load-measured (see evidence table); the measurement exposed and fixed a starvation flaw in the first design. |
| 6 | Outbound SMTP ignores context cancellation | **Confirmed** (deadlines only). | Fixed: a watcher on the raw connection plus deadline-then-check arming (no lost cancellations, race-clean across STARTTLS); cancellation is ignored once the DATA terminator is being written so the final reply is never abandoned. Delivery outcomes are now recorded on a context detached from shutdown, so a delivered message is not re-sent after a restart. Three pipe tests; no worker-level shutdown test yet. |
| 7 | Wrong outbound SIZE / 8BITMIME negotiation | **Confirmed.** SIZE was sent to any ESMTP peer, the advertised limit was ignored, 8-bit bodies went to peers without 8BITMIME, and capabilities from the post-STARTTLS EHLO were discarded. | Fixed with tests: SIZE only when advertised, local 552 over the limit, `BODY=8BITMIME` or local 554. |
| 8 | Invalid UTF-8 from byte truncation | **Confirmed** in delivery results (remote text, which can also carry NUL, was stored in TEXT columns), inbound parse errors and user agent. | Fixed with shared `domain/textutil` (rune-safe, NUL-safe). Unit tested. |
| 9 | BCC visibility depends on current folder | **Confirmed.** | Fixed: visibility follows `messages.submitted_by_account_id`. Tested (submitter sees BCC from Archive; other accounts never do). |
| 10 | HTML navigation relies on unsupported directive | **Confirmed.** `navigate-to` is not enforced by browsers. Message HTML was served raw with only `<meta>`/`<base>` stripped, so protection was the CSP sandbox alone. | Fixed: directive removed; message HTML is re-serialized from tokens (active elements, forms, comments, event attributes dropped; text re-escaped; links limited to http/https/mailto and opened with `target=_blank rel=noopener noreferrer nofollow`); the sandbox allows popups that escape it. Verified in real Chromium (`make browser-test`): scripts, meta refresh, `<base>`, tracking pixel and nested iframe are inert, links open an opener-less tab and never navigate the app or the frame. With the sanitizer disabled the same test fails, and the CSP sandbox still blocks scripts and the pixel. Fuzzed 60 s with an independent re-tokenizing oracle. Decision: remote images stay blocked with no opt-in (see Decisions). |
| 11 | Migration docs inconsistent | **Confirmed.** Docs cited migrations 001-009 and a backfill "007"; only `001` exists. | Fixed in `VALIDATION.md` and `DEPLOYMENT.md`. |
| 12 | Env files in distributable archives | `.env` is untracked and gitignored. `.dockerignore` only matched the root `.env`; the builder stage runs `COPY . .`, so a real `deploy/.env` would have entered the build context. | Fixed: `.dockerignore` now uses `**/.env`, `**/.env.*` with `.env.example` kept. Not code: no archive script exists, so a tarball made outside git is the operator's responsibility (the `.dockerignore` fix covers image builds). |
| 13 | Toolchain / dependency reproducibility | Go 1.27.4 and all modules resolve; `go mod verify` passes. | Fixed/verified: `govulncheck` found one reachable vulnerability (GO-2026-6629, `x/text` panic reachable via pgx) plus several unreachable ones in `x/net` and `x/crypto`; modules upgraded, rescan reports none. The Dockerfile builds, runs as `postlane:postlane` and starts the CLI offline (image not started against a database yet). |

## Additional findings (beyond the list)

- **TOTP replay (fixed):** a code was reusable inside the ±1 step window (RFC 6238 §5.2). `account_mfa.last_used_step` is advanced atomically; replays fail closed. Tested. The code used to confirm setup is not yet recorded as used.
- **SMTP AUTH was refused for MFA accounts (fixed by design):** backends use *application accounts* (`kind='application'`, no webmail login) with independently revocable credentials `plk_<keyid>_<secret>` (192-bit secret, stored as SHA-256). Revocation is checked under a row lock at every message, and SMTP closes with 421 4.7.0.
- **Transactional queue (new):** `delivery_jobs.priority` (transactional ahead of bulk), per-account `message_ttl_seconds` and `expires_at`. Expiry gives an `expired` state without a bounce. The worker is a slot pool, so one slow remote cannot block the rest, and outcomes are recorded even during shutdown.
- **Idempotent submission (new):** a partial unique index on `(submitted_by_account_id, internet_message_id)` for outbound mail. A `submission_fingerprint` (SHA-256 of envelope and client bytes before signing) separates a byte-identical retry (original receipt, `Duplicate=true`, nothing queued) from a *different* message reusing the Message-ID (`550 5.6.0`, nothing queued). Eight concurrent retries produce exactly one queued job; both mismatch cases are integration-tested. An independent review found this hole before it shipped.
- **Delivery status API (new, read-only; see `docs/TRANSACTIONAL.md`):** `GET /api/v1/messages?message_id=` and `GET /api/v1/messages/{trace}` with `Authorization: Bearer plk_...`. It is scoped to the submitting account, so other accounts get 404. A webmail cookie is not accepted. Rate-limited per IP with failure counting. The API uses its own failure gate and per-account limiter, so polling cannot lock out webmail sign-in (tested). `delivered_locally` is derived from a mailbox copy, not from a missing job row; purged history reports `unknown`. State names are deliberately modest: `queued`, `attempting`, `deferred`, `remotely_accepted`, `failed`, `expired`, `delivered_locally` and `unknown`. `remotely_accepted` means the remote MX accepted the message, never inbox placement or read. **Scope decision for 1.0.0:** SMTP is the submission path, with no HTTP send endpoint (a second ingestion path would duplicate validation and the abuse surface) and no webhooks (polling plus idempotency covers the need; revisit after 1.0).
- **No mailbox side effects for application accounts (found in an end-to-end run):** a real daemon run showed an OTP backend would have accumulated a Sent copy per message plus unread bounce messages in a mailbox nobody can open, eventually exhausting its quota and blocking sending. Application accounts now get no Sent copy, no mailbox quota charge and no local bounce; the status API reports failures and retention removes the records (integration-tested).
- **Separate budgets for application accounts:** `POSTLANE_OUTBOUND_APP_MESSAGE_RATE` (6000/h) and `POSTLANE_OUTBOUND_APP_RECIPIENT_RATE` (12000/h) are bounded but larger than the human limit (200 messages/h, 500 recipients/h). The SMTP pre-DATA check is non-consuming (`Available`), and the submission service is the single place that charges.
- **MFA confirm double-submit (fixed):** the second request now reports "already enabled"/"setup changed" instead of a 500. A "replace recovery codes" action (password + current code) now makes a lost first response recoverable.

## Findings from the later phases

- **`ListAccounts` did not scan `kind` or the lifetime (my regression):** the admin accounts page would have failed at runtime. Fixed; integration-tested, and the admin templates are now rendered by a test.
- **Chunked DATA memory reservation starved concurrent senders (found by the load test):** many clients each held part of the budget and almost all failed. A declared `SIZE` is now reserved in full before `354`.
- **Application accounts accumulated unread mail (found end to end):** see the section above.
- **Compose double-submit:** each compose form carries a key that becomes a deterministic Message-ID plus a content fingerprint, so a double click, reload or back-button resend sends once, and an edited resend of a used form is refused. Integration-tested.
- **Recovery codes:** the security page can replace all codes (password plus a current code); the old set dies at once. The code that confirmed MFA setup can no longer be replayed as a first login.
- **Admin:** account kinds and lifetimes are shown, the queue lists `expired`, and the overview shows the age of the oldest overdue application and ordinary message.
- **Accessibility:** skip links on every page, visible focus, contrast fixes (axe found none left), `aria-current`, reduced motion, phone layout with sign-out reachable.
- **Docs:** `DEPLOYMENT.md` documented backup flags that do not exist (`backup create` without `--out`); corrected, and a restore drill added.

## Interface and administration (added after the engineering pass)

- **Interface:** a top bar with folder pills and one centered column replaces the sidebar layout; message HTML shows by default in its sandbox frame; the pages are responsive without scripts. Axe (WCAG 2.2 AA) and the isolation test pass at 1280 and 390 px.
- **Branding:** `POSTLANE_BRAND_*` (name, accent, logo, favicon, sign-in notice). Images are sniffed from their bytes, size limited, SVG with scripts or event handlers refused, served with a restrictive policy. The accent comes from a stylesheet because the CSP forbids inline styles.
- **Optional administrator MFA:** `POSTLANE_ADMIN_REQUIRE_MFA` (default `true`). The sign-in form no longer shows a code field to everyone; accounts with MFA are asked for the code in a second step. Production keeps the default.
- **Administration in the web UI:** application accounts, their credentials (shown once, revocable) and one-step address creation with delivery. These were CLI-only before.
- **CLI:** `address add|enable|disable` refuse option-like arguments; `address add -h` used to create the address `-h@<domain>`.
- **Tag deployment:** `.gitman.yml` builds on every ref and, for a `v*.*.*` tag, runs `postlane migrate`, deploys `deploy/compose.yaml` with the host overlay and verifies the running version. The runbook is `deploy/README.md`.

## Decisions recorded

- **No JavaScript in webmail** (`script-src 'none'`): kept as a security feature. Consequently there are no keyboard shortcuts or client-side draft saving; all navigation works with plain links and forms.
- **No remote images, no opt-in:** opening mail cannot reveal that it was read.
- **No server-side drafts in 1.0.0:** a drafts folder needs new schema, a second composition path and retention rules; the browser keeps form state across back/forward, and the risk is lost composition, not lost mail. Revisit after 1.0.
- **No HTTP send endpoint and no webhooks:** one submission path (SMTP) keeps validation, abuse limits and DKIM signing in one place. Status is polled.
- **Application accounts keep no mailbox state** (see above).
- **DANE:** not implemented. Outbound MTA-STS is enforced; DANE needs DNSSEC-validating resolution, which the direct-MX design does not have. Not a 1.0.0 blocker.

## Remaining after release (owner-side, cannot be done from a dev machine)

1. **Real-world interoperability (the first deployment to a real host is this step, not a substitute for it):** deliver to and receive from Gmail, Outlook and one independent MTA from a host with correct PTR, SPF, DKIM, DMARC and MTA-STS. Nothing here has talked to an external MTA.
2. **Long soak on production-like hardware** (days, not minutes) with the oldest-overdue gauge watched; the load figures above are from one laptop.
3. **Run `make check-all` / the full release gates and the CI container pipeline** on a clean checkout (they were deliberately not run in full here).
4. **Tag and release:** requires explicit authorization; nothing has been committed, tagged or pushed.

## Verification limitations

A scratch PostgreSQL 18 on port 56789 was used. Chromium came from the system package. The load test uses in-process pipes, so it measures the memory budget, not kernel socket limits. The container was run on the host network with a self-signed certificate.
