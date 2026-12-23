# Production deployment

This is the supported production topology:

```text
Internet TCP/25 -----------------------> Postlane SMTP
Internet TCP/587 ----------------------> Postlane submission (optional)
Browser HTTPS --> external proxy ------> 127.0.0.1:8080 Postlane HTTP
Postlane -----------------------------> external PostgreSQL (verified TLS)
Postlane -- TCP/25 --------------------> remote MX hosts
```

Postlane delivers external mail directly. There is no outbound smart-host mode.

Deployment to a Docker host that already runs Traefik and a shared PostgreSQL, started by a version tag through Gitman, has its own runbook: [`deploy/README.md`](../deploy/README.md).

## 1. Prerequisites

Before cutover, obtain:

- a static public IP with inbound and outbound TCP/25;
- `mail.example.com` (or your chosen hostname) A/AAAA and matching PTR/rDNS;
- external PostgreSQL reachable privately or over authenticated TLS;
- TLS certificate/key covering the SMTP hostname;
- an external HTTPS reverse proxy;
- durable storage for Postlane backup files;
- an off-host encrypted backup destination;
- monitoring/alerting destination.

Do not publish the final MX until the validation section succeeds.

## 2. Host directories and ownership

The container runs as UID/GID `10001`. Use a separate group for read-only TLS/DKIM material if desired.

Example:

```bash
sudo groupadd --gid 10002 postlane-secrets || true
sudo install -d -o root -g postlane-secrets -m 0750 /opt/postlane/tls
sudo install -d -o root -g postlane-secrets -m 0750 /opt/postlane/secrets
sudo install -d -o 10001 -g 10001 -m 0750 /opt/postlane/backups
sudo install -d -o root -g root -m 0750 /opt/postlane
```

Install private material with restrictive permissions:

```bash
sudo install -o root -g postlane-secrets -m 0640 fullchain.pem /opt/postlane/tls/fullchain.pem
sudo install -o root -g postlane-secrets -m 0640 privkey.pem   /opt/postlane/tls/privkey.pem
sudo install -o root -g postlane-secrets -m 0640 dkim.pem      /opt/postlane/secrets/dkim.pem
```

The numeric GID in `deploy/.env` must match `postlane-secrets`.

## 3. PostgreSQL

Create a dedicated Postlane database/user. Prefer a managed service with snapshots/PITR.

Postlane does not force a PostgreSQL TLS mode. Choose `sslmode` according to the network trust boundary and your database provider. For example:

```env
# TLS without hostname/CA verification (provider/private-network dependent)
DATABASE_URL=postgres://postlane:...@db.example.net:5432/postlane?sslmode=require

# Strong verification across an untrusted network
DATABASE_URL=postgres://postlane:...@db.example.net:5432/postlane?sslmode=verify-full&sslrootcert=/path/to/ca.pem
```

`sslmode=disable` is also supported when the database connection is already protected by a trusted local/private transport and that choice is intentional. If your provider requires a CA file, mount it read-only and reference it in the PostgreSQL connection settings.

Size the pool against the provider limit. The default production example uses ten maximum connections; do not raise it casually because SMTP, webmail, delivery, housekeeping, diagnostics/readiness, and admin work share the same pool.

## 4. Configuration

```bash
cd deploy
cp .env.example .env
chmod 0600 .env
```

Replace every placeholder, especially:

- image identity;
- domain/hostname;
- database credentials/host;
- host secret/backup paths;
- public origin;
- trusted proxy CIDRs;
- storage ceiling;
- metrics token if used.

Generate the MFA encryption key once:

```bash
openssl rand -base64 32
```

Put the result in `POSTLANE_MFA_MASTER_KEY` and store a protected copy outside the Postlane database/host. Do not casually change this value after users enroll MFA; the database contains TOTP secrets encrypted under this key.

`POSTLANE_AUTO_MIGRATE=false` is the supported production setting.

Administration requires the administrator to have two-factor authentication. On a trusted private network you can set `POSTLANE_ADMIN_REQUIRE_MFA=false` to drop that requirement; accounts that have MFA enabled are still asked for a code at sign-in.

### Branding

Webmail and administration can carry your own identity. All settings are optional:

| Variable | Effect |
| --- | --- |
| `POSTLANE_BRAND_NAME` | Product name in the sidebar, page titles, login page and the authenticator app issuer (default `Postlane`). Any other name also closes the signature of mail written in webmail, as "name · domain". |
| `POSTLANE_BRAND_ACCENT` | Accent colour as `#rrggbb`. It must reach 3:1 contrast against white; the button text colour is chosen automatically. |
| `POSTLANE_BRAND_LOGO` | Path to a logo image (up to 256 KB) shown instead of the initial. |
| `POSTLANE_BRAND_FAVICON` | Path to a favicon (up to 128 KB). |
| `POSTLANE_BRAND_LOGIN_NOTICE` | Short plain-text note under the sign-in form, such as a help contact. |

Images are png, jpeg, gif, webp, ico or svg, detected from their content and read once at startup, so restart after changing them. SVG files containing scripts, event handlers or `foreignObject` are rejected. With the production Compose file, put the files in `deploy/brand/` (or the directory named by `POSTLANE_BRAND_DIR`) and reference them as `/run/brand/logo.svg`; the container reads them as UID `10001`, so keep them world-readable.

## 5. DKIM

Build/run the image with the production environment and generate a DKIM key to a protected temporary path or use the binary directly:

```bash
postlane dkim generate --out ./dkim.pem --bits 2048
```

Publish the printed TXT record at the selector name, then install the private key at `/opt/postlane/secrets/dkim.pem` as described above.

DKIM signing is mandatory; configure `POSTLANE_DKIM_PRIVATE_KEY` and publish the matching DNS record.

## 6. Database migration

Take a provider snapshot/backup first. Then run the exact new image as a one-shot migration process with the same environment and database reachability as production.

Example using Compose configuration:

```bash
docker compose run --rm --no-deps postlane migrate
```

Run migration only once per release process; a second run should be harmless and verify the already-applied checksums.

## 7. First administrator

```bash
docker compose run --rm --no-deps postlane \
  init --username admin --address admin@example.com --name Administrator
```

Start the service, sign in through the final HTTPS origin, open **Security**, and enable TOTP MFA immediately. Store recovery codes offline.

## 8. Reverse proxy

Publish Postlane HTTP on loopback only unless the proxy runs in a network namespace that requires a different private bind.

The proxy must:

- terminate HTTPS with a valid certificate;
- forward to Postlane HTTP;
- overwrite `X-Forwarded-For` and `X-Forwarded-Proto` based on the real connection;
- use a stable source IP/range that is the only value configured in `POSTLANE_HTTP_TRUSTED_PROXY_CIDRS`;
- enforce reasonable connection/header/body/time limits;
- not expose Postlane's internal HTTP port directly.

If the proxy connects from the Docker bridge gateway, identify that exact address/subnet rather than trusting all RFC1918 networks. Trusting an unnecessarily broad proxy CIDR can let an attacker forge client IPs and bypass source-based authentication limits.

`POSTLANE_PUBLIC_ORIGIN` must exactly match what users type, e.g. `https://mail.example.com`, and Postlane always issues secure `__Host-` cookies.

## 9. SMTP ports

Port 25 is required for Internet inbound mail and direct outbound delivery.

Submission port 587 is optional. Keep `POSTLANE_SUBMISSION_ENABLED=false` unless an application/client needs SMTP submission. Compose binds 587 to loopback by default; change `POSTLANE_SUBMISSION_PUBLISH_HOST` to a public interface only when you intentionally want Internet-facing submission. When enabled, Postlane requires STARTTLS before AUTH.

MFA-enabled human accounts cannot use password-only SMTP AUTH. Create a dedicated application account, assign only the sending address it needs, use a long unique password, and leave receive permissions off if the account does not need a mailbox.

## 10. DNS

A typical minimum set is:

```text
example.com.             MX 10 mail.example.com.
mail.example.com.        A     203.0.113.10
203.0.113.10 PTR         mail.example.com.
example.com.             TXT   "v=spf1 ip4:203.0.113.10 -all"
mail._domainkey.example.com. TXT "v=DKIM1; k=rsa; p=..."
_dmarc.example.com.      TXT   "v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"
```

Use your real address/records. Confirm forward and reverse DNS before sending.

Start DMARC reporting early. Move the domain policy to the enforcement level appropriate for your environment after you have confirmed every legitimate sender path.

## 11. TLS

SMTP STARTTLS should serve a certificate whose identity matches `POSTLANE_HOSTNAME`. Automate renewal and deploy renewed files atomically (write to a temporary name, then rename). Both SMTP listeners recheck the certificate and key files every 30 seconds and switch to a renewed pair without a restart; if the pair does not load (for example, halfway through a copy), the last good certificate stays in use and the failure is logged.

The reverse proxy separately owns the browser HTTPS certificate.

Outbound MTA-STS evaluation is always enabled for direct delivery. Cached policies periodically re-check the DNS policy id and remain enforced through transient refresh failures until their authenticated `max_age` expires.

## 12. Start

```bash
docker compose up -d

docker compose ps
docker compose logs --tail=200 postlane
```

Verify:

```bash
curl -fsS http://127.0.0.1:8080/readyz
```

The public web origin should only be tested through HTTPS/proxy.

## 13. Diagnostics

Run:

```bash
docker compose exec postlane postlane status
docker compose exec postlane postlane diagnostics
```

Resolve every failed DNS/TLS/DKIM item before MX cutover.

Two warnings need action even though mail flows. A certificate within 14 days of its end means the renewal, or its copy into `POSTLANE_TLS_DIR`, is stuck. A missing `postmaster@` address breaks RFC 5321, and other operators write there; add it under Addresses and deliver it to an account somebody reads.

Then perform the end-to-end scenarios in `docs/VALIDATION.md`, including mail to/from multiple unrelated providers.

## 14. Backups

Create and verify the first backup before accepting important mail:

```bash
docker compose exec postlane postlane backup create --out /var/lib/postlane/backups/postlane-$(date +%F).pgbackup
docker compose exec postlane postlane backup verify --in /var/lib/postlane/backups/postlane-<date>.pgbackup
```

`create` refuses to overwrite an existing path and writes a manifest next to the archive. `verify` checks the archive against the manifest (a changed byte fails) and that `pg_restore` can read it.

Copy backups off-host using an encrypted backup system. Also keep provider snapshots/PITR where available.

### Restore drill

Never discover restore options during an outage. Restore into a separate, empty database and point a throwaway instance at it:

```bash
createdb postlane_drill
docker compose exec postlane postlane backup restore \
  --in /var/lib/postlane/backups/postlane-<date>.pgbackup \
  --target-url-env DRILL_DATABASE_URL --yes
DATABASE_URL="$DRILL_DATABASE_URL" postlane account list      # accounts and kinds are back
```

Restoring over the configured database is refused unless you pass `--allow-configured-target`, which is for a controlled outage only. A drill on 2026-12-05 restored a database holding an administrator, an application account with a credential and the schema; row counts matched and the restored copy opened normally with the same configuration.

Back up configuration secrets separately, especially:

- MFA master key (without it every enrolled TOTP secret is unreadable; recovery codes still work, but users must re-enrol);
- DKIM private key;
- TLS key/certificate automation state;
- database credentials/CA information.

## 15. Monitoring

Monitor at least:

- process/container availability;
- `/readyz`;
- PostgreSQL availability and connection saturation;
- physical database/storage size;
- Postlane logical mail usage versus configured ceiling;
- deferred/failed delivery jobs and oldest deferred age;
- authentication/rate-limit events;
- SMTP reject/defer rate;
- outbound delivery failures by class;
- MTA-STS failures;
- backup success/age;
- TLS certificate expiry;
- DNS/PTR/DKIM/DMARC configuration drift;
- CPU/RAM/file descriptors/disk.

A business mailbox needs alerts that reach you somewhere other than the mailbox being monitored.

`/metrics` (Prometheus text, bearer `POSTLANE_METRICS_TOKEN`) exposes counters since process start and gauges read from the database at scrape time. Starting points for alerts:

| Alert | Expression | Why |
| --- | --- | --- |
| Queue stuck | `postlane_delivery_oldest_due_standard_seconds > 3600` | outbound mail has waited past its retry time for an hour: a remote outage, a blocklisting, or the worker is not running |
| Transactional mail late | `postlane_delivery_oldest_due_transactional_seconds > 300` | application mail (password resets, codes) is useless when late |
| Delivery failures | `increase(postlane_delivery_queue_failed[1h]) > 0` | a permanent failure is often a DNS, SPF or reputation problem, not the recipient |
| Password guessing | `rate(postlane_login_failure_total[15m]) > 0.2` or `rate(postlane_submission_auth_failure_total[15m]) > 0.2` | sustained failures beyond normal typos; the rate limits hold, but someone is trying |
| Storage near the ceiling | `postlane_logical_mail_storage_bytes / <POSTLANE_SYSTEM_MAIL_STORAGE_MAX_BYTES> > 0.85` | at the ceiling, inbound mail is refused with a temporary error |
| Clients sending bare LF | `increase(postlane_smtp_bare_lf_rejected_total[1d]) > 0` | a sender or a local script is broken; each attempt is refused with `521` |

Counters reset when the process restarts, so alert on `rate` or `increase`, not on raw values.

## 16. Cutover

Before changing MX:

1. release CI is green for the exact commit/tag;
2. image is immutable and recorded by digest;
3. migration completed;
4. admin MFA enabled;
5. backup + restore drill completed;
6. inbound SMTP/TLS verified externally;
7. outbound delivery with SPF/DKIM/DMARC verified externally;
8. queue/retry and restart drills passed;
9. alerts are active.

Lower DNS TTL in advance if you need a controlled migration. Keep the previous service available during DNS propagation where possible.

## 17. Upgrade and rollback

Safe upgrade sequence:

1. identify exact current image/commit and database migration level;
2. snapshot/backup PostgreSQL;
3. pull/build the new immutable image;
4. stop/drain the old Postlane process;
5. run `postlane migrate` from the new image;
6. start the new image;
7. run readiness/diagnostics/smoke mail;
8. watch queue/errors/storage before declaring success.

Do not assume an older binary can run against a database with newer migrations. If rollback requires an older schema, restore the pre-upgrade database snapshot together with the previous image.

## 18. Emergency MFA reset

If a user loses both authenticator and recovery codes, an operator with host access can run:

```bash
docker compose exec postlane postlane account mfa-reset USERNAME
```

This removes the account's MFA configuration and revokes its web sessions. The user must authenticate again and should re-enroll MFA immediately.
