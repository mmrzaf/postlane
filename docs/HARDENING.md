# Production hardening

This checklist describes the supported standalone Postlane deployment.

## Host and network

- [ ] Exactly one active Postlane daemon serves the domain; do not horizontally replicate it.
- [ ] Dedicated/static public IP.
- [ ] Public TCP/25 reaches Postlane inbound SMTP.
- [ ] Outbound TCP/25 is permitted to arbitrary recipient MX hosts.
- [ ] Port 587 is not published unless SMTP submission is needed.
- [ ] Postlane HTTP is private/loopback-only and reached through an HTTPS reverse proxy.
- [ ] Host firewall exposes only the intended public ports.
- [ ] Forward DNS and PTR/rDNS agree with `POSTLANE_HOSTNAME`.
- [ ] Server clock is synchronized; TOTP, TLS, DKIM/DMARC and queue timestamps depend on accurate time.

## DNS and transport identity

- [ ] MX points to the production Postlane hostname.
- [ ] A/AAAA records point to the public mail IP actually used.
- [ ] PTR points back to `POSTLANE_HOSTNAME`.
- [ ] SPF authorizes the actual outbound IP.
- [ ] DKIM signing is enabled and the selector record matches the mounted private key.
- [ ] DMARC is published and alignment is validated.
- [ ] SMTP STARTTLS certificate covers the Postlane hostname and renews automatically.

## PostgreSQL

- [ ] PostgreSQL is external to the Postlane container.
- [ ] PostgreSQL `sslmode` matches the deployment trust boundary; use `verify-full` across untrusted networks when certificate/hostname verification is available.
- [ ] DB credentials are unique to Postlane and have no infrastructure-wide privileges.
- [ ] Pool size fits the provider's connection budget.
- [ ] Provider snapshots/PITR are enabled where available.
- [ ] Database alerts cover connection saturation, storage growth, replication/availability and backup failure.

## Secrets

Treat all of the following as production secrets:

- `DATABASE_URL` credentials;
- TLS private key;
- DKIM private key;
- `POSTLANE_MFA_MASTER_KEY`;
- metrics token;
- account passwords and generated MFA recovery codes.

- [ ] Secrets are not stored in Git or the container image.
- [ ] Secret directories are readable only by the Postlane runtime group.
- [ ] `POSTLANE_MFA_MASTER_KEY` is generated from 32 random bytes (`openssl rand -base64 32`).
- [ ] The MFA master key is backed up independently from PostgreSQL. Losing it makes stored TOTP secrets undecryptable.
- [ ] DKIM/TLS key rotation procedures are documented before an emergency is needed.

## Accounts and MFA

- [ ] Administrator account enables TOTP MFA immediately after bootstrap.
- [ ] Recovery codes are stored outside the mailbox/server.
- [ ] Administrator password is unique and at least 12 characters; a password manager is preferred.
- [ ] `/admin` is limited to the people who need it.
- [ ] Old sessions are reviewed/revoked after endpoint/device changes.
- [ ] Emergency operator procedure for `postlane account mfa-reset USERNAME` is documented and access to the host is protected.

MFA-enabled accounts cannot use SMTP AUTH. This prevents password-only port-587 access from bypassing the second factor.

Backends use *application accounts* (`postlane app create`), which cannot sign in to webmail and authenticate to SMTP and the status API with revocable `plk_` credentials (192-bit secret, stored only as a SHA-256). Give each backend its own account and credential, assign it only the sender addresses it needs, and set `--ttl` so stale one-time codes expire instead of arriving late. Revoking a credential takes effect at the next message, even on an open connection. See `docs/TRANSACTIONAL.md`.

- [ ] Every backend has its own application account and credential; none is shared.
- [ ] Credentials are in the backend's secret store, never in source control.
- [ ] `postlane_delivery_oldest_due_transactional_seconds` is alerted on.

## Authentication capacity and abuse controls

Postlane protects expensive password verification with both rate limits and a global Argon2 concurrency ceiling. Do not disable these controls at the reverse proxy or application layer.

Recommended starting values are in `deploy/.env.example`.

- [ ] Source-IP credential attempt limit is enabled.
- [ ] Source+username failure blocking is enabled.
- [ ] Argon2 memory remains at least the supplied 64 MiB unless deliberately reviewed.
- [ ] `POSTLANE_PASSWORD_MAX_CONCURRENT` is sized to host memory/CPU.
- [ ] SMTP per-IP connection/message/bad-recipient limits are active.
- [ ] Shared outbound account message and recipient budgets are active; both cover webmail and SMTP submission.
- [ ] Submission recipient limit is appropriate for a private/business server, not bulk mail.

## Inbound SMTP transport

The public MX listener accepts TLS 1.0 and up on STARTTLS: a sender limited to old TLS would otherwise fall back to plaintext, which protects less (RFC 7435). Submission, which carries credentials, requires TLS 1.2. Outbound delivery falls back to plaintext after a failed STARTTLS handshake unless the destination enforces MTA-STS.

- [ ] Senders are expected to tolerate `521 5.5.2` for bare-LF line endings; a count above zero in `postlane_smtp_bare_lf_rejected_total` names a broken client, not an attack to tune away.
- [ ] Certificate renewal writes the chain and key atomically; Postlane reloads them within 30 seconds.

The public listener accepts message lines up to `POSTLANE_SMTP_MAX_DATA_LINE_BYTES` (64 KiB by default), above the 998 bytes of RFC 5321, because newsletters and scripts exceed it and refusing them loses mail. Submission keeps the 998-byte limit: what accounts send goes on to servers that may enforce it.

## SMTP submission

If port 587 is enabled:

- [ ] TLS certificate/key are configured; Postlane refuses plaintext AUTH.
- [ ] AUTH brute-force limits are tested.
- [ ] Only assigned sender identities are accepted.
- [ ] Duplicate `From`/singleton headers are rejected.
- [ ] `Sender`, `Return-Path`, `Received`, `Authentication-Results`, DKIM and ARC trace/signature headers supplied by the client are rejected.
- [ ] Null reverse-path behavior is tested and still requires an authorized single visible From.
- [ ] Per-account send budget applies to SMTP and webmail identically; application accounts have their own, larger, bounded budget.
- [ ] `POSTLANE_SMTP_DATA_MEMORY_BYTES` is sized for the host. A client that declares `SIZE` is admitted or refused with `451 4.3.1` before it uploads anything, and a measured run of 60 simultaneous 1 MiB senders against a 12 MiB budget admitted exactly four and kept heap growth near 15 MiB.

## Native junk policy

Postlane does not depend on an external spam daemon. The native policy combines SPF/DKIM/DMARC, optional DNSBL reputation, and deterministic message heuristics.

- [ ] `POSTLANE_AUTH_DEFER_TEMPERROR=true` so transient DNS/authentication failures do not create false permanent decisions.
- [ ] `POSTLANE_DMARC_ENFORCE=true` after DNS/authentication validation.
- [ ] Junk threshold is reviewed against real traffic.
- [ ] Operators understand that a valid SPF/DKIM/DMARC sender can still send phishing; authentication is not a content guarantee.
- [ ] Users treat unexpected executable/script/archive attachments and credential links as hostile even if delivered to Inbox/Junk.

## Storage protection

- [ ] `POSTLANE_MAILBOX_QUOTA_BYTES` is finite.
- [ ] `POSTLANE_SYSTEM_MAIL_STORAGE_MAX_BYTES` is finite and leaves substantial headroom below real DB/storage capacity.
- [ ] System-mail reserve is configured so DSNs can still be created near a user quota.
- [ ] Trash and terminal delivery history have finite retention.
- [ ] Logical Postlane storage and physical PostgreSQL database size are monitored separately.
- [ ] Alerts trigger before provider/disk exhaustion, not at 100%.

## Web proxy

- [ ] HTTPS only at the public origin.
- [ ] `POSTLANE_PUBLIC_ORIGIN` exactly matches the browser origin.
- [ ] `POSTLANE_HTTP_TRUSTED_PROXY_CIDRS` contains only the actual proxy source range(s).
- [ ] Sign-in warnings (`sign-in refused`, `sign-in blocked after wrong authenticator codes`) reach somebody; the second one means a password is known.
- [ ] The proxy overwrites forwarded headers rather than appending untrusted client values.
- [ ] Proxy request/body/header/time limits are compatible with Postlane's own limits.
- [ ] `/metrics` is private or protected with the configured bearer token.

## Container

The production Compose already uses:

- non-root UID/GID;
- read-only filesystem;
- `no-new-privileges`;
- all Linux capabilities dropped;
- PID/file-descriptor limits;
- bounded `noexec,nosuid,nodev` tmpfs;
- explicit writable backup mount.

Do not weaken those settings to work around host filesystem ownership. Fix host ownership instead.

## Backups and recovery

- [ ] Backups are encrypted and copied off-host/off-account.
- [ ] Retention has multiple restore points.
- [ ] A checksum-verified restore has been completed into a separate database.
- [ ] DKIM, TLS and MFA master keys are included in a secure configuration/secrets backup plan.
- [ ] Recovery procedure includes DNS/IP considerations, not only PostgreSQL.
- [ ] RPO/RTO are acceptable for the mailbox's importance.

## Release discipline

- [ ] Working tree is clean.
- [ ] Release is committed and tagged.
- [ ] Runtime image is immutable/digest-addressable.
- [ ] The race/vet/unit gate passes with the Go release `go.mod` names.
- [ ] PostgreSQL integration tests pass with race detector.
- [ ] `govulncheck` passes or every finding is reviewed/documented.
- [ ] Container build and `postlane version` verification pass.
- [ ] Database backup/snapshot exists immediately before migration.
- [ ] Migration and rollback procedure is written for the exact release.

## Failure drills

Before relying on Postlane for important mail, deliberately test:

- process restart with queued mail;
- database temporarily unavailable;
- DNS timeout/temporary failure;
- remote MX deferral and recovery;
- storage/account quota exhaustion;
- invalid/expired SMTP TLS certificate alerting;
- backup restore;
- MFA recovery code and operator MFA reset;
- lost browser session/revocation;
- power/reboot restart behavior.
