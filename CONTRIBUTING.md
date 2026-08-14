# Contributing to Postlane

Postlane intentionally keeps a strict modular-monolith boundary. Changes should preserve the dependency direction documented in `docs/ARCHITECTURE.md`.

## Before opening a change

Run:

```bash
make fmt-check
make mod-verify
make vet
make test-race
make fuzz-smoke
```

For persistence/queue/mailbox changes, also run the PostgreSQL integration suite against a disposable database:

```bash
TEST_DATABASE_URL='postgres://postlane:postlane@127.0.0.1:5432/postlane_test?sslmode=disable' \
  go test -race -tags=integration ./...
```

## Architecture rules

- domain packages own stable business/data concepts;
- application packages own use-cases and ports;
- adapters implement protocols/infrastructure ports;
- platform packages provide shared mechanics such as config, MIME, DKIM, DB bootstrap, and hashing;
- bootstrap owns composition and daemon lifecycle;
- HTTP/SMTP handlers must not contain SQL;
- PostgreSQL repositories must not own protocol rules;
- new behavior should be testable without starting the whole daemon.

## Mail-specific review checklist

For SMTP/MIME/security changes, explicitly consider:

- command/state ordering;
- line/message/recipient bounds;
- CRLF and dot-stuffing behavior;
- null reverse-path behavior;
- envelope versus visible recipients;
- Bcc privacy;
- retry classification and at-least-once delivery semantics;
- DNS/network temporary errors;
- authorization of sender identities;
- transaction boundaries before SMTP success responses;
- crash/restart recovery.

## Commits

Prefer small semantic commits such as:

```text
feat(smtp): ...
fix(storage): ...
refactor(auth): ...
test(integration): ...
ci(gitman): ...
docs(deploy): ...
```

Do not mix unrelated protocol, schema, and UI changes into one commit when they can be reviewed independently.
