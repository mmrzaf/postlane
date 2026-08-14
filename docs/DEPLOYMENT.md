# Production Docker deployment

This guide assumes one Linux VPS, one mail domain, a static public IP, and Docker Compose.

Do not publish the domain MX until the production SMTP/storage path has been tested successfully.

## 1. Prerequisites

You need:

- public hostname such as `mail.example.com`;
- static IP;
- inbound TCP/25;
- outbound TCP/25 for direct delivery, or a configured SMTP relay;
- provider-controlled PTR/reverse DNS;
- TLS certificate for the mail hostname;
- Docker/Compose;
- a tagged Postlane image that passed CI.

## 2. DNS preparation

Before MX cutover prepare:

```text
mail.example.com       A     <server-ip>
example.com            TXT   SPF policy
mail._domainkey...     TXT   DKIM public key
_dmarc.example.com     TXT   DMARC policy
<server-ip>            PTR   mail.example.com
```

Only configure AAAA if IPv6 delivery and reverse DNS are fully working.

Publish MX last:

```text
example.com MX 10 mail.example.com.
```

## 3. Server directories

Example:

```bash
sudo install -d -m 0750 /opt/postlane
sudo install -d -m 0750 /opt/postlane/tls
sudo install -d -m 0750 /opt/postlane/secrets
sudo install -d -m 0750 /opt/postlane/backups
```

Create a host group allowed to read TLS/DKIM private material and note its numeric GID. The Compose file adds that group to the non-root Postlane container user.

## 4. DKIM

Generate a 2048-bit key using the release image or binary:

```bash
POSTLANE_DOMAIN=example.com \
POSTLANE_DKIM_SELECTOR=mail \
postlane dkim generate --out /opt/postlane/secrets/dkim.pem --bits 2048
```

Publish exactly the TXT record printed by the command.

## 5. TLS

Obtain a certificate for `mail.example.com` using your normal ACME workflow. Place/copy the active material as:

```text
/opt/postlane/tls/fullchain.pem
/opt/postlane/tls/privkey.pem
```

Postlane uses it for SMTP STARTTLS; nginx uses the same certificate for webmail HTTPS.

Automate renewal and reload/restart as required by your certificate workflow.

## 6. Production environment

Copy deployment files:

```bash
cp deploy/compose.yaml /opt/postlane/compose.yaml
cp -R deploy/nginx /opt/postlane/nginx
cp deploy/.env.example /opt/postlane/.env
```

Edit `/opt/postlane/.env`.

At minimum set:

```env
POSTLANE_IMAGE=postlane:v1.0.0
POSTLANE_POSTGRES_PASSWORD=<random-secret>
POSTLANE_DOMAIN=example.com
POSTLANE_HOSTNAME=mail.example.com
POSTLANE_PUBLIC_ORIGIN=https://mail.example.com
POSTLANE_TLS_DIR=/opt/postlane/tls
POSTLANE_SECRETS_DIR=/opt/postlane/secrets
POSTLANE_BACKUP_DIR=/opt/postlane/backups
POSTLANE_SECRETS_GID=<numeric-gid>
POSTLANE_HTTP_TRUSTED_PROXY_CIDRS=172.30.50.0/24
POSTLANE_AUTO_MIGRATE=false
POSTLANE_DKIM_ENABLED=true
POSTLANE_DKIM_SELECTOR=mail
POSTLANE_OUTBOUND_MODE=direct
POSTLANE_SUBMISSION_ENABLED=false
```

Protect it:

```bash
chmod 600 /opt/postlane/.env
```

## 7. Database and migrations

Start PostgreSQL:

```bash
cd /opt/postlane
docker compose --env-file .env up -d postgres
```

Run migrations explicitly with the release image:

```bash
docker compose --env-file .env run --rm postlane migrate
```

Initialize the first administrator:

```bash
docker compose --env-file .env run --rm postlane \
  init --username admin --address admin@example.com --name Administrator
```

Create/assign `postmaster@`, `abuse@`, and your normal mail addresses.

## 8. Start services

```bash
docker compose --env-file .env up -d
```

Production Compose publishes:

- TCP/25 to Postlane inbound SMTP;
- TCP/587 to the submission container port (the application listener remains disabled unless configured);
- TCP/80 and 443 to nginx;
- no PostgreSQL port;
- no Postlane HTTP port.

## 9. Verify before MX

Check:

```bash
docker compose --env-file .env ps
docker compose --env-file .env logs postlane
```

Then:

```bash
docker compose --env-file .env run --rm postlane diagnostics
```

Externally verify SMTP STARTTLS and HTTPS. Confirm outbound TCP/25 if direct mode is enabled.

Create and verify the first backup before accepting real mail.

## 10. Publish MX and test

After all checks pass, publish the MX record. Test both directions with at least two large external providers and inspect received authentication results.

Start DMARC enforcement conservatively; observe real traffic first.

## 11. Upgrade procedure

For a new tagged image:

1. back up and verify;
2. pull/load the new immutable image;
3. read migration notes;
4. stop the Postlane application if required by the release;
5. run `postlane migrate` using the new image;
6. start the new image;
7. verify `/readyz`, diagnostics, SMTP, webmail, queue, and logs;
8. keep the old tagged image available for binary rollback—but never run an older binary against a schema it refuses to verify.

## 12. Gitman release image

`.gitman-ci.yml` is designed to build the runtime image from the exact tested source. Exact Git tags become the injected Postlane version and Docker image tag; commit/date become build metadata and OCI labels.

If your environment uses local/preloaded base images and a private Go proxy, override:

```text
GO_IMAGE
RUNTIME_IMAGE
POSTGRES_IMAGE
GOPROXY
ALPINE_MIRROR
```

without changing application source.
