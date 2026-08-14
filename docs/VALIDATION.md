# Validation guide

Postlane's release gate is designed to exercise protocol boundaries, storage semantics, concurrency, and the runtime image—not only compilation.

## Fast local gate

```bash
make fmt-check
make mod-verify
make vet
make test
make build
```

## Race gate

```bash
make test-race
```

The race detector is particularly valuable around SMTP connections, queue workers, abuse gates, session handling, and observability counters.

## PostgreSQL integration

Use a disposable database:

```bash
TEST_DATABASE_URL='postgres://postlane:postlane@127.0.0.1:5432/postlane_test?sslmode=disable' \
  go test -race -tags=integration ./...
```

The integration suite covers migration compatibility, account bootstrap/session lifecycle, inbound persistence, local/outbound submission, queue state, retries, shared recipients, Bcc privacy, and concurrency-sensitive locking.

## Fuzz smoke

```bash
make fuzz-smoke
```

Targets:

```text
domain normalization
SMTP path parsing
MIME parsing
HTML isolation
```

Run longer fuzz sessions before high-risk parser changes.

## Isolated mail-lab validation

Follow `docs/LOCAL_TESTING.md` and prove:

1. Alice -> Bob local delivery;
2. external compose -> Mailpit relay capture;
3. raw SMTP -> Alice receives;
4. anonymous external relay is rejected;
5. plus addressing works;
6. shared addresses deliver to each assigned account;
7. Bcc stays private;
8. relay outage defers queue jobs;
9. restart preserves queue state;
10. restored relay resumes delivery.

## Backup/restore drill

A backup is not considered tested until restore has been proven.

1. create archive;
2. copy archive + manifest away from the live data path;
3. run `postlane backup verify`;
4. restore to a separate PostgreSQL database;
5. verify schema with the same binary release;
6. start Postlane against the restored DB with `POSTLANE_AUTO_MIGRATE=false`;
7. confirm identities, mailbox counts, queue history, and representative messages/attachments.

## CI

`.gitman-ci.yml` uses Docker as the execution boundary:

- one CI image pins the Go toolchain and downloaded module graph;
- unit/race/vulnerability/fuzz checks run from that image;
- integration tests use an isolated PostgreSQL container/network;
- the final runtime image is built only after those checks;
- the runtime image is executed with `postlane version` and OCI labels are checked.

GitHub Actions mirrors the same main gates for portability.
