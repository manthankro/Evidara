# KavachScan Implementation Plan

**Planning basis:** `PRD.md`, `DESIGN.md`, `ARCHITECTURE.md`, `DATABASE.md`, `API.md`, and `AGENTS.md`  
**Status:** MVP foundation is implemented. Target-connection pinning and key report failure states are implemented; deployment controls and manual accessibility/layout review remain.  
**Last reviewed:** 2026-10-31

## Phase 0 — Baseline and decisions

### Goal

Confirm the committed MVP baseline and resolve privacy/security decisions before using real customer data.

### Tasks

1. Inventory current routes, checks, schema, configuration, docs, and CI; record any mismatch against the source-of-truth documents.
2. Decide report-link access model for pilot: bearer UUID, expiration/revocation, or authenticated access.
3. Decide report retention and deletion process.
4. Confirm permitted scan authorization wording and review customer-facing privacy/legal copy with qualified counsel before real pilot use.

### Likely files

`PRD.md`, `ARCHITECTURE.md`, `DATABASE.md`, `API.md`, `docs/PRIVACY_SECURITY.md`, `docs/ROADMAP.md`.

### Dependencies

Founder/product/legal decisions for items 2–4. Task 1 can proceed independently.

### Database/API changes

None for inventory. Follow-up depends on access and retention decisions.

### Tests

No new tests for document/inventory work. Capture the current test/lint baseline.

### Completion criteria

Known mismatches are listed, and decisions needed before a real pilot are recorded without representing assumptions as settled facts.

## Phase 1 — Close critical target-safety gaps

### Goal

Make public target validation robust against DNS rebinding and time-of-check/time-of-use gaps before exposing the scanner beyond controlled use.

### Tasks

1. [x] Trace how validated DNS addresses are used by HTTP, TLS, DNS, security.txt, and redirect checks.
2. [x] Pin HTTP/TLS TCP connections to validated public addresses while preserving hostname-based Host/SNI and certificate verification.
3. [x] Revalidate every redirect and retain the redirect-count and same-domain restrictions.
4. [ ] Define egress firewall/network policy for deployment so private, loopback, link-local, and metadata ranges remain unreachable even if application validation fails.
5. [x] Keep full URLs, report UUIDs, and target content out of application logs.

### Likely files

`kavachscan/checks.py`, `tests/test_scanner_safety.py`, deployment documentation, possibly `Dockerfile`/deployment config only if an approved egress policy is available.

### Dependencies

Phase 0 inventory; egress control implementation requires a chosen host/network environment.

### Database/API changes

None.

### Tests

Unit tests for public/private IPv4 and IPv6, DNS answers, rebinding between validation and connect, redirect chains, cross-domain redirect rejection, unsupported ports/schemes, credential URLs, query strings, and bounded redirects. Use mocked sockets/HTTP; do not scan public internet targets.

### Completion criteria

Target website HTTP/TLS connections use an address validated as public for that request, focused tests cover the pinned backend, and deployment requirements document independent egress restrictions. Deployment egress policy remains a host-selection task.

## Phase 2 — Complete user-facing failure and accessibility behavior

### Goal

Make scan and report states clear, keyboard accessible, and consistent with `DESIGN.md`.

### Tasks

1. [x] Add an explicit missing-report state for invalid or unavailable report links.
2. [x] Improve request/network error messages and preserve entered input after recoverable failures.
3. [x] Announce loading, success, empty findings, clipboard outcomes, and rate-limit messages through status regions.
4. [x] Add visible focus states, reduced-motion behavior, and report semantics.
5. [ ] Check the layout at 320 px, tablet, desktop, keyboard-only, and 200% zoom.

### Likely files

`kavachscan/static/index.html`, `kavachscan/static/app.js`, `kavachscan/static/styles.css`, optional manual QA notes.

### Dependencies

Phase 0 product copy/access decision; does not require new backend services.

### Database/API changes

None unless UI investigation reveals a contract mismatch; document any such change first.

### Tests

Add focused DOM/client tests only if a test harness is justified; otherwise perform and record manual keyboard, responsive, and screen-reader smoke checks. Verify API errors still render safely.

### Completion criteria

Each state in `DESIGN.md` is present and understandable; primary tasks work on keyboard and narrow screens; no fabricated progress or security claims appear.

## Phase 3 — Durable abuse control and bounded execution

### Goal

Prevent avoidable resource exhaustion and make limits meaningful for the intended pilot deployment.

### Tasks

1. Define the allowed pilot request volume and concurrency based on measured scan behavior.
2. Add a concurrency cap to prevent many simultaneous scans from exhausting workers/sockets.
3. Replace process-local scan limits with a durable/shared store only if deploying multiple instances or if restart-reset abuse is unacceptable for the pilot.
4. Align response limits, per-check timeouts, total scan deadline, and DNS limits; expose partial-check uncertainty rather than hiding it.
5. Return a stable retry-after signal for rate-limited requests if supported by the chosen limiter.

### Likely files

`kavachscan/main.py`, `kavachscan/checks.py`, `docs/CONFIGURATION.md`, `API.md`, relevant tests. Add dependencies only with a documented deployment need.

### Dependencies

Phase 1; deployment topology decision before selecting a shared limiter.

### Database/API changes

No report schema change expected. API may add standard rate-limit headers; update `API.md` and tests.

### Tests

Concurrent request cap, rolling-window semantics, restart behavior if intentionally retained, timeout exhaustion, and partial failures using deterministic fakes.

### Completion criteria

Measured limits bound resource use for the selected pilot size, and the public contract accurately describes rate-limit behavior.

## Phase 4 — Pilot-ready data operations

### Goal

Implement the approved report access, retention, deletion, and recovery policy before storing real customer reports.

### Tasks

1. Implement the Phase 0-selected report access policy (expiry/revocation or authenticated access only if approved).
2. Implement scheduled or operator-driven retention cleanup and a deletion mechanism that removes findings with their scan.
3. Add versioned migrations and a backup-before-migration procedure before production schema evolution.
4. Select a deployment database only if SQLite's single-instance constraints do not fit the chosen pilot.
5. Define encrypted backup, restore procedure, access policy, and rehearse recovery.

### Likely files

`kavachscan/storage.py`, new migration/storage modules only if needed, `DATABASE.md`, `API.md`, `PRD.md`, tests, operational docs.

### Dependencies

Phase 0 decisions and deployment/data-retention requirements.

### Database/API changes

Potential report access metadata/expiry fields and deletion operation; do not add until access policy is approved. Any schema change uses versioned migration.

### Tests

Migration from the current schema, report expiration/authorization, deletion cascade, retention boundary, backup/restore, and failure rollback.

### Completion criteria

Data retention and report access match the approved policy, deletion is verifiable, schema upgrades are reversible or recoverable, and a restore rehearsal succeeds.

## Phase 5 — Production deployment and operations

### Goal

Deploy only to a selected environment with appropriate network, secret, and operational controls.

### Tasks

1. Select host, region, DNS/TLS/domain, database, and data processor/subprocessor after reviewing privacy requirements.
2. Configure HTTPS, restrictive ingress, outbound egress allow/deny rules, non-root runtime, persistent data, and secret handling.
3. Decide whether `/docs` and OpenAPI endpoints are exposed in production.
4. Add structured redacted logs, uptime/error monitoring, database health checks, actionable alerts, and backup monitoring.
5. Write deploy, rollback, incident, and recovery instructions; run production build and staging smoke test.

### Likely files

`Dockerfile`, `docker-compose.yml` or chosen host config, CI workflow, `docs/CONFIGURATION.md`, new operational docs, `ARCHITECTURE.md`.

### Dependencies

Phases 1, 3, and 4; selected provider and explicit production environment.

### Database/API changes

Health endpoint may gain explicit readiness semantics; specify liveness versus dependency readiness in `API.md` before implementation.

### Tests

Container build, startup/readiness, migrations, HTTPS/headers, egress policy, rate limits, backup/restore, and staging end-to-end scan against an owned fixture.

### Completion criteria

Staging deployment is repeatable, outbound scope is enforced, secrets are not in the image/repository, alerts are actionable, rollback/recovery are practiced, and no unapproved production claims are made.

## Phase 6 — Customer-validated expansion

### Goal

Add roadmap capabilities only after the corresponding validation gate and approval.

### Candidate work, each requiring a separate scoped approval

- Accounts and organization/report ownership.
- Recurring monitoring and notifications.
- PDF export and additional languages.
- Payments, pricing plans, and reseller workflows.
- Awareness content and compliance templates after qualified legal review.
- Proposals from `KavachScan_Codex_Blueprint.pdf`: Next.js frontend, Supabase/Postgres, Gemini-generated explanations, owner contact fields, dashboard, and DPDP workflows. See `docs/BLUEPRINT_REVIEW.md`; these require explicit scope, privacy, security, and architecture decisions before implementation.

### Likely files

To be determined per approved feature; update all source-of-truth documents before implementation.

### Dependencies

Founder plan validation gates and customer evidence; decisions on privacy, authorization, billing, and support.

### Database/API changes

Feature-specific and must be designed before code is written.

### Tests

Feature-specific unit, integration, authorization, privacy, failure, and user-journey tests.

### Completion criteria

Each feature has an approved PRD/API/data model update, acceptance tests, operational owner, and evidence that it addresses validated demand.

## Current progress and next task

Address pinning, strict consent, 90-day expiry, local PDF export, storage failure responses, connection cleanup, and a schema-readiness endpoint are implemented. See [production audit](docs/PRODUCTION_AUDIT.md) for verified checks and unresolved launch gates. Existing phase descriptions remain the dependency plan, not a statement that all tasks are pending or completed.

The next task is selecting a controlled-pilot deployment and implementing independent outbound egress controls and explicit scan capacity limits. Then validate owned/authorized fixture sites, define backup retention and RPO/RTO, configure monitoring, and complete accessibility review before inviting customers. The accepted report policy is 90-day expiring bearer links; do not ask for that decision again.
