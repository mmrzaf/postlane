# Postlane on a Traefik and Gitman host

This folder is what a `v*.*.*` tag deploys to `/srv/apps/postlane`: `compose.yaml` plus the host overlay `compose.host.yaml`, this README, `.env.example` and `db/init.sql`. The pipeline never touches `.env` or `compose.override.yaml`, which belong to the operator. The general production guide is `docs/DEPLOYMENT.md`; this file only covers what is specific to a host that runs Traefik on a `proxy` network and a shared PostgreSQL on a `data` network, and follows its own app standards.

Pushing a tag deploys, so finish the first-deploy steps below before the first tag.

## Before the first tag

Nothing here is done by the pipeline, and several steps open the host to the internet, so each one is the operator's decision.

1. **Choose the mail domain and hostname.** `POSTLANE_DOMAIN` is the domain in addresses (`info@<domain>`); `POSTLANE_HOSTNAME` is the server name (`mail.<domain>`). The host's TLS certificate (`/srv/.secrets/tls/current`) must cover the hostname.
2. **Directories**, owned by the container user:

       sudo groupadd --gid 10002 postlane-secrets
       sudo install -d -o root -g postlane-secrets -m 0750 /srv/data/apps/postlane/tls /srv/data/apps/postlane/secrets
       sudo install -d -o 10001 -g 10001 -m 0750 /srv/data/snapshots/postlane
       sudo install -d -o root -g root -m 0755 /srv/data/apps/postlane/brand

3. **Certificate.** The key in `/srv/.secrets/tls/current` is `root:root 0600`, which the container user cannot read. Copy both files into `/srv/data/apps/postlane/tls` as `fullchain.pem` and `privkey.pem` (`root:postlane-secrets`, `0640`). Repeat the copy after each certificate renewal and run `docker compose restart postlane`, because the certificate is read at startup.
4. **DKIM key.** Generate it with `postlane dkim generate --path ./dkim.pem --bits 2048` (see `docs/DEPLOYMENT.md` section 5), store it as `/srv/data/apps/postlane/secrets/dkim.pem` (`root:postlane-secrets`, `0640`) and publish the printed TXT record.
5. **Database.** Create the role and database on the shared PostgreSQL with `db/init.sql` (usage is in its header). The schema needs no extensions.
6. **`.env`.** Copy `.env.example` to `.env` (`chmod 600`) and set at least:

   | Variable | Value |
   | --- | --- |
   | `POSTLANE_TLS_DIR` | `/srv/data/apps/postlane/tls` |
   | `POSTLANE_SECRETS_DIR` | `/srv/data/apps/postlane/secrets` |
   | `POSTLANE_BACKUP_DIR` | `/srv/data/snapshots/postlane` |
   | `POSTLANE_BRAND_DIR` | `/srv/data/apps/postlane/brand` |
   | `POSTLANE_SECRETS_GID` | `10002` |
   | `DATABASE_URL` | `postgres://postlane:<password>@postgres:5432/postlane?sslmode=disable` (private `data` network) |
   | `POSTLANE_DOMAIN`, `POSTLANE_HOSTNAME`, `POSTLANE_PUBLIC_ORIGIN` | from step 1; the origin is `https://<hostname>` |
   | `POSTLANE_HTTP_TRUSTED_PROXY_CIDRS` | the subnet of the `proxy` network (`docker network inspect proxy`); empty makes every visitor share Traefik's address in rate limits |
   | `POSTLANE_MFA_MASTER_KEY` | `openssl rand -base64 32`, with a protected copy kept off the host |
   | `POSTLANE_SMTP_DATA_MEMORY_BYTES` | `134217728`; the container limit is 768 MB on a 4 GB host |

   Leave `POSTLANE_ADMIN_REQUIRE_MFA=true` and `POSTLANE_AUTO_MIGRATE=false`. `POSTLANE_IMAGE` is set by the pipeline.
7. **DNS** (the hostname must not be behind a CDN or proxy, because remote servers connect to port 25 directly): an `A` record for the hostname to the server's public address `<ip>`; `MX 10 <hostname>`; SPF `v=spf1 ip4:<ip> -all`; the DKIM TXT record; a DMARC TXT record. Reverse DNS (PTR) for `<ip>` must be `<hostname>`; it is set at the VPS provider.
8. **Firewall.** Docker-published ports bypass ufw, so publishing port 25 is what opens it. Add the ufw rule too, so the rule set matches what is exposed: `sudo ufw allow 25/tcp`.
9. **Host standards.** Record this app and the port 25 exception wherever the host's standards document lists its apps and published ports.

## Deploy and verify

Push the tag from `main` (git-flow release). The pipeline builds `postlane:<version>`, runs `postlane migrate` with the new image, starts the container and waits for its health check, then checks that the running version matches the tag and `/readyz` answers.

    cd /srv/apps/postlane
    docker compose ps                  # healthy
    docker compose logs --tail 50
    curl -sk -H 'Host: <hostname>' https://127.0.0.1/login -o /dev/null -w '%{http_code}\n'   # 200

Then create the first administrator (`docker compose -f compose.yaml -f compose.host.yaml run --rm --no-deps postlane init --username admin --address admin@<domain> --name Administrator`), sign in, enable two-factor authentication, open Administration, Diagnostics and fix whatever it reports. Send test mail to and from several providers before relying on it (`docs/VALIDATION.md`).

## Update and roll back

A new tag redeploys. The pipeline migrates before the new version starts and the old container keeps running if the migration fails. A release that changes the schema needs the stop-then-migrate sequence in `docs/DEPLOYMENT.md` section 17 instead; do not tag it without reading that first.

To roll back, set `POSTLANE_IMAGE` in `.env` to the previous image (`docker images postlane`) and run `docker compose -f compose.yaml -f compose.host.yaml up -d`. If the newer version changed the schema, restore the pre-upgrade database backup as well.

## Backups

The host keeps no durable backups. Back up from a workstation: dump the `postlane` database and archive `/srv/data/apps/postlane`. `postlane backup create` writes to `/srv/data/snapshots/postlane` for a quick local restore point only (`docs/DEPLOYMENT.md` section 14).
