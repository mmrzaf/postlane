# Local isolated testing without Docker

This lab exercises the real Postlane binary and PostgreSQL while keeping mail delivery away from the public Internet.

Use:

```text
fake mail domain: example.test
PostgreSQL:       127.0.0.1:5432
Postlane SMTP:    127.0.0.1:2525
Postlane webmail: 127.0.0.1:8080
Mailpit SMTP:     127.0.0.1:1025
Mailpit UI:       127.0.0.1:8025
```

`.test` is appropriate for local test naming and prevents accidental ownership of a real domain.

## 1. PostgreSQL

Create a local role/database:

```sql
CREATE ROLE postlane WITH LOGIN PASSWORD 'postlane';
CREATE DATABASE postlane OWNER postlane;
```

Verify:

```bash
psql 'postgres://postlane:postlane@127.0.0.1:5432/postlane?sslmode=disable'
```

## 2. Mailpit

Start Mailpit bound only to localhost:

```bash
mailpit \
  --listen 127.0.0.1:8025 \
  --smtp 127.0.0.1:1025 \
  --disable-version-check \
  --smtp-disable-rdns
```

Mailpit UI: `http://127.0.0.1:8025`.

## 3. Local environment

Create `.env.local` (it is ignored by Git):

```env
POSTLANE_DOMAIN=example.test
POSTLANE_HOSTNAME=mail.example.test
DATABASE_URL=postgres://postlane:postlane@127.0.0.1:5432/postlane?sslmode=disable
POSTLANE_AUTO_MIGRATE=true

POSTLANE_LOG_LEVEL=debug
POSTLANE_LOG_FORMAT=text

POSTLANE_SMTP_LISTEN=127.0.0.1:2525

POSTLANE_HTTP_LISTEN=127.0.0.1:8080
POSTLANE_PUBLIC_ORIGIN=http://127.0.0.1:8080
POSTLANE_HTTP_SECURE_COOKIES=false

POSTLANE_SUBMISSION_ENABLED=false

POSTLANE_OUTBOUND_MODE=relay
POSTLANE_RELAY_HOST=127.0.0.1
POSTLANE_RELAY_PORT=1025
POSTLANE_RELAY_USERNAME=
POSTLANE_RELAY_PASSWORD=
POSTLANE_RELAY_REQUIRE_TLS=false

POSTLANE_DKIM_ENABLED=false
POSTLANE_AUTH_DEFER_TEMPERROR=false
POSTLANE_DMARC_ENFORCE=false
POSTLANE_DNSBL_ZONES=
POSTLANE_CATCH_ALL_ENABLED=false
```

Load it:

```bash
set -a
. ./.env.local
set +a
```

## 4. Build and initialize

```bash
go mod verify
go build -o ./postlane ./cmd/postlane
./postlane migrate
./postlane init --username admin --address admin@example.test --name Administrator
./postlane account add --username alice --address alice@example.test --name Alice
./postlane account add --username bob --address bob@example.test --name Bob
./postlane serve
```

## 5. Webmail local delivery

Open `http://127.0.0.1:8080` as Alice and send to `bob@example.test`.

Expected path:

```text
Alice webmail -> submission -> PostgreSQL -> Bob Inbox
```

Mailpit should remain empty because local recipients never leave Postlane.

## 6. Outbound relay capture

Send from Alice to `test@outside.test`.

Expected path:

```text
Alice -> delivery queue -> Postlane SMTP client -> Mailpit
```

The message should appear at `http://127.0.0.1:8025` and nowhere on the public Internet.

## 7. Raw inbound SMTP

```bash
printf 'EHLO sender.test\r\nMAIL FROM:<john@sender.test>\r\nRCPT TO:<alice@example.test>\r\nDATA\r\nFrom: John <john@sender.test>\r\nTo: Alice <alice@example.test>\r\nSubject: Incoming SMTP test\r\n\r\nHello Alice.\r\n.\r\nQUIT\r\n' \
  | nc 127.0.0.1 2525
```

The response after DATA must be `250`, and the message must appear in Alice's Inbox.

## 8. Open-relay rejection

```bash
printf 'EHLO evil.test\r\nMAIL FROM:<spammer@evil.test>\r\nRCPT TO:<victim@outside.test>\r\nQUIT\r\n' \
  | nc 127.0.0.1 2525
```

The external `RCPT TO` must be rejected with a permanent SMTP error.

## 9. Plus and shared-address tests

Create/assign `support@example.test`, then send inbound mail to it. Assign it to both Alice and Bob and verify both receive one projection of the same canonical message.

Also test:

```text
alice+shop@example.test -> alice@example.test
```

## 10. Queue outage/recovery

Stop Mailpit, send to an external address, and inspect:

```bash
./postlane queue list
```

The job should defer. Restart Mailpit and either wait for automatic retry or use:

```bash
./postlane queue retry JOB_ID
```

## 11. Unit tests

Tests are isolated from your loaded `POSTLANE_*` environment:

```bash
go test ./...
go test -race ./...
```

## 12. PostgreSQL integration tests

Never point integration tests at a database containing mail you care about. The integration suite truncates application tables.

```sql
CREATE DATABASE postlane_test OWNER postlane;
```

Then:

```bash
TEST_DATABASE_URL='postgres://postlane:postlane@127.0.0.1:5432/postlane_test?sslmode=disable' \
  go test -race -tags=integration ./...
```

## 13. Fuzz smoke

```bash
make fuzz-smoke
```

The fuzz targets cover domain/addressing input, SMTP paths, MIME parsing, and hostile HTML isolation.
