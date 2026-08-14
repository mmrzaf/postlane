# Changelog

## v1.0.0 — initial Postlane release

- single-domain account/address model with shared addresses and plus addressing;
- inbound SMTP with durable PostgreSQL acceptance and open-relay protection;
- private webmail and administration;
- local delivery plus persistent external delivery queue;
- direct MX and SMTP relay delivery;
- DKIM signing, SPF/DKIM/DMARC inbound authentication, abuse controls;
- operations dashboard, diagnostics, health/readiness, metrics and structured logs;
- PostgreSQL-native backup/verify/restore;
- hardened parsers, bounded protocol reads, queue panic containment and migration verification;
- isolated local-lab guide and production Docker deployment;
- Gitman and GitHub CI with race, integration, fuzz and container gates.
