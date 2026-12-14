# Postlane

Standalone single-domain mail server with private webmail. Go, PostgreSQL. One active daemon per mail domain; replicas are not a supported topology. Intentionally narrow: no IMAP, POP3, JMAP, public registration, multi-tenancy or bulk sending. Read `docs/ARCHITECTURE.md` (dependency direction), `docs/SDD.md` and, for hosting, `docs/DEPLOYMENT.md` and `docs/HARDENING.md`.

## Commands

- Quick, run freely: `make fmt-check`, `make vet`, `go test ./path/...` for the package you touched.
- The pre-change set from `CONTRIBUTING.md`: `make fmt-check mod-verify vet test-race fuzz-smoke`. Persistence, queue and mailbox changes also need the PostgreSQL integration suite (`go test -race -tags=integration ./...` against a disposable `TEST_DATABASE_URL`). Run these once at the end or when asked.
- Never point tests at a real mailbox database. Don't touch whatever is on ports 55432 or 56789.

## Architecture rules

Domain packages own stable concepts, application packages own use cases and ports, adapters implement protocols, platform packages provide shared mechanics, bootstrap owns composition. HTTP and SMTP handlers contain no SQL; repositories hold no protocol rules; new behavior is testable without starting the daemon. For SMTP, MIME and security changes, check command ordering, bounds, and abuse behavior, and add a regression or fuzz case.

## Pre-release

Postlane 1.0.0 is live, but its mail is disposable: keep editing the `001` schema in place, with no shims, forward migrations or compatibility paths. Because migrations are checksum-verified, a release that edits `001` needs the production database reset (`deploy/README.md`), which only the owner triggers. Source and docs name no hosting providers or mirrors; those belong in deploy config. Branch flow: `develop`, releases via `/release`.
