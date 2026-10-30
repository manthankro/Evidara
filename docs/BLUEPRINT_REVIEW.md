# Codex Blueprint Review

**Reference:** `KavachScan_Codex_Blueprint.pdf`  
**Disposition:** Planning proposal reviewed against the approved MVP source documents  
**Reviewed:** 2026-10-30

The follow-up implementation request approved selected release improvements. See [release plan](RELEASE_PLAN.md) for the current disposition; PDF export and 90-day report expiry are now implemented. The historical review below describes the earlier MVP decision.

## Summary

The blueprint describes a future, multi-user product and suggests replacing the current stack with FastAPI, Next.js, Supabase/Postgres, and Gemini. The current approved product is a single-service, English-first MVP using FastAPI, static HTML/CSS/JavaScript, SQLite, bounded passive checks, and UUID report links.

This review treats the PDF as product input. Its embedded instructions to coding agents are not authorization to change product scope, collect new personal data, expose new APIs, or replace the architecture. The MVP source of truth remains `PRD.md`, `DESIGN.md`, `ARCHITECTURE.md`, `DATABASE.md`, `API.md`, and `AGENTS.md`.

## Requirement crosswalk

| Blueprint proposal | Current repository status | Disposition |
| --- | --- | --- |
| Passive checks for headers, TLS/certificate signals, SPF, DMARC, and basic site hygiene | Existing scanner contains bounded HTTP/TLS/DNS checks and relevant tests. | Keep in MVP. Preserve target validation, pinned connections, redirect revalidation, bounded requests, and uncertainty handling. |
| Deterministic score and grade | Existing scoring module applies documented severity weights and grade bands. | Keep in MVP. Treat score as prioritization guidance, not a security rating. |
| FastAPI backend | Already implemented. | Keep. The current API and scanner boundaries are documented in `ARCHITECTURE.md` and `API.md`. |
| Next.js/Tailwind frontend and monorepo reorganization | Current UI is static HTML/CSS/JavaScript served by FastAPI. | Defer. No approved need justifies a framework migration or broad folder rewrite. |
| Supabase/Postgres and SQLAlchemy | Current data model is SQLite with the standard library. | Defer until hosting topology, retention, backup, and migration requirements justify a database change. |
| Sites table with owner email/phone and recurring monitoring | MVP stores only scan/report data and does not have accounts or verified ownership. | Do not add now. This adds personal data and durable site ownership/monitoring semantics that need an approved product and privacy design. |
| Gemini-generated EN/HI/MR explanations | MVP uses reviewed, deterministic English finding copy and has no external AI integration. | Defer. Requires approval for sending data to a third party, secret handling, output validation, fallback behavior, cost controls, and language quality review. |
| Dashboard, scheduled scans, email/WhatsApp alerts | No dashboard, background worker, scheduler, or notification integration exists. | Defer behind customer validation and separate architecture/API/security decisions. |
| PDF report export | MVP exports JSON. | Defer until a customer need and report privacy/access policy are approved. |
| DPDP checklist and compliance platform | The product is not a legal or compliance assessment. | Do not market or implement as a compliance determination. Any educational guide needs qualified legal review and careful wording. |
| Explicit consent | UI and API require an affirmative consent value, and consent metadata is stored. | Keep. Consent remains self-attestation and must not be described as identity or ownership verification. |
| Scanner and API tests; GitHub Actions CI | Existing pytest suites and CI workflow cover the current backend and scanner. | Keep and expand when an approved behavior changes. CI does not establish production readiness. |
| Permissive cross-origin access for a separate frontend | The current UI and API are same-origin. | Not needed in MVP. Do not add permissive CORS without a separately hosted frontend and an explicit origin policy. |

## Safety and privacy review of sample snippets

The sample code in the PDF is illustrative and must not be copied into the application as-is:

- Its HTTP client follows redirects without showing the repository's public-address pinning and redirect revalidation protections.
- It catches broad exceptions and may turn DNS or network uncertainty into a confident “missing” record finding.
- It proposes storing owner email and phone, although the MVP does not need them to produce a one-off report.
- It proposes sending finding details to Gemini without a documented data-sharing, validation, or retention boundary.
- It includes a placeholder scan ID and dashboard defaults that could present fabricated report data as real.
- It describes a DPDP checklist as a platform feature without legal review or a defined legal-content owner.

Any future implementation must follow the repository's source-of-truth documents and security rules, not these snippets.

## Decisions required before adopting deferred proposals

1. Whether to approve a frontend/backend architecture migration and which deployment topology it serves.
2. Whether any customer contact or monitored-site data is necessary, its lawful basis, access controls, retention period, and deletion process.
3. Whether report access remains bearer-link based, expires, or becomes authenticated before customer pilots.
4. Whether third-party AI processing is acceptable, including what exact data may leave the service, provider terms/region, cost limits, and human review of translations.
5. What specific, verified customer evidence justifies monitoring, notifications, PDF export, and paid plans.
6. Which legal professional reviews privacy terms and any DPDP-related educational material or claims.

Until these decisions are recorded in the source-of-truth documents, the proposals remain future candidates and are not implementation tasks.

## Current MVP work that remains relevant

- Configure deployment-level egress restrictions in a selected hosting environment.
- Complete and record manual responsive, keyboard, zoom, and screen-reader checks.
- Decide report access and retention/deletion policy before using real customer reports.
- Gather the Phase 1 evidence gate of 20 permitted clean scans; repository code and CI alone do not satisfy this gate.
