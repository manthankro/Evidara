# Project status

Reviewed against the repository on 2026-12-27. Working single-service MVP; **not ready for an unrestricted public launch**. No deployment URL, customers, revenue, field precision percentage, certification or compliance status is asserted.

| Status | Capabilities |
| --- | --- |
| Implemented | Strict consent; public-target/redirect validation (incl. www/apex canonical redirects) and IP pinning; selected browser headers/cookies; TLS/certificate observations incl. expired-cert classification; deterministic scoring; English findings with EN/HI priority summary; ownership-verified deep checks and optional browser observation; public GitHub code scans with OSV dependencies; optional paid report lock with cookie unlock; async scan jobs; early report deletion; EN/HI/MR summaries and UI chrome; SQLite WAL persistence with schema migrations; 90-day expiry; JSON/PDF/print; CLI and `evidara serve`; liveness/readiness with fail-fast config validation; per-process rate (trusted-proxy aware) and two-scan capacity limits |
| Partially implemented | Basic SPF/DMARC policy checks; common-selector DKIM discovery; DNSKEY signal; limited HTML-resource inspection; operational readiness and backup recovery (synthetic rehearsal, no managed backup schedule) |
| Planned, not started in code | Recurring monitoring, email/WhatsApp delivery, Marathi reports, accounts, billing, reseller dashboard and DPDP educational checklist (verified ownership, EN/HI/MR summaries, async jobs, report deletion, code/browser scans and the operator unlock flow are implemented; finding texts remain English) |
| Not established | Public deployment, independent accuracy benchmark, full accessibility review, external security audit, customer validation and production monitoring/restore evidence |

The [production audit](docs/PRODUCTION_AUDIT.md) is a dated historical record (67 passing tests at that time; the suite has since grown past 130) and browser/container/recovery evidence from the engineering audit, plus the boundaries of each check. It is historical evidence, not an always-current CI badge. The [release plan](docs/RELEASE_PLAN.md) maps the founder PDFs to implementation and prerequisites.

This presentation update adds an original vector logo family, local social artwork, an implementation-based README, environment reference, brand guidelines and scanner methodology. It does not alter scanner logic, database schema, deployment configuration or application UI.

Next engineering task: select a controlled staging environment and authorized fixtures, then validate infrastructure egress, hard whole-scan deadlines, fleet-level resource controls, encrypted off-machine backup/restore and private alert delivery. Obtain legal review before publishing DPDP guidance. Preserve the approved 90-day report policy.

## Reliability update

Whole-scan subprocess deadline and actual request-byte limits are implemented and regression-tested. See docs/RELIABILITY_PASS.md. Independent egress isolation, deployment hardening and customer-environment acceptance remain open; the prior unrestricted public-launch verdict is not changed.
