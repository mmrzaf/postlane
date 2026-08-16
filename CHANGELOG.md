# Changelog

## 1.0.0

Initial standalone Postlane release:

- direct inbound and outbound SMTP for a single domain;
- private webmail, administration, TOTP MFA, and session management;
- PostgreSQL-backed mailboxes, quotas, retention, queueing, and backups;
- DKIM signing, SPF/DKIM/DMARC evaluation, MTA-STS, native junk scoring, and abuse controls;
- hardened SMTP submission with shared account throughput limits;
- production Compose for external PostgreSQL and an external HTTPS reverse proxy;
- unit, race, integration, fuzz, architecture, vulnerability, and container release gates.
