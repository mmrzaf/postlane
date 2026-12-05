# Changelog

## 1.0.0

Initial standalone Postlane release:

- direct inbound and outbound SMTP for a single domain;
- private webmail, administration, TOTP MFA, and session management;
- PostgreSQL-backed mailboxes, quotas, retention, queueing, and backups;
- DKIM signing, SPF/DKIM/DMARC evaluation, MTA-STS, native junk scoring, and abuse controls;
- hardened SMTP submission with shared account throughput limits;
- production Compose for external PostgreSQL and an external HTTPS reverse proxy;
- application accounts with revocable credentials, transactional priority and expiry, idempotent submission, and a read-only delivery status API;
- a global SMTP DATA memory budget, SIZE/8BITMIME negotiation, and a concurrent worker pool;
- a redesigned, responsive webmail interface with configurable name, accent colour, logo, favicon and sign-in notice;
- administration for application accounts: creation, credentials shown once, revocation, and one-step address creation with delivery;
- tag-driven deployment through Gitman with a host overlay, database init script and runbook;
- unit, race, integration, fuzz, architecture, vulnerability, browser (isolation and accessibility), and container release gates.
