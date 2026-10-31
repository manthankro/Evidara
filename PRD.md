# KavachScan Product Requirements Document

**Status:** MVP source of truth  
**Product:** KavachScan  
**Initial market:** Small businesses in India  
**Last reviewed:** 2026-10-28

## 1. Product summary

KavachScan gives an owner or authorized representative a plain-language snapshot of selected public website and email security signals. The visitor submits a public HTTP(S) website, confirms authority to scan it, receives a point-in-time report, and can share or download that report.

The product is an educational triage tool. A scan is not a penetration test, security certification, compliance assessment, legal opinion, or guarantee that a site is safe.

## 2. Problem and value proposition

Small businesses often depend on a website or an outside developer but lack an accessible way to identify basic public security configuration issues and explain what to fix. Existing technical outputs may be difficult for a non-specialist to interpret.

**Value proposition:** a low-friction, permission-first check that translates a bounded set of public signals into understandable findings and practical next steps that can be shared with the person maintaining the site.

## 3. Target users

### Primary user

- Owner or operator of an Indian small business with a public website.
- May not have a dedicated security team.
- Wants to understand whether obvious website or email configuration gaps merit attention.

### Secondary user

- A developer, IT provider, or website agency explicitly authorized by the owner to check a client site.
- Uses the report to prioritize basic remediation.

### Not an MVP user

- Security teams seeking penetration testing, vulnerability exploitation, continuous attack-surface management, or compliance certification.
- Users seeking scans of targets for which they do not have permission.

## 4. Product goals and non-goals

### Goals

1. Make a first scan understandable and consent-based.
2. Perform a bounded set of passive checks against public website and DNS signals.
3. Explain each finding, its confidence, a practical fix, and a likely person to contact.
4. Avoid collecting credentials, page contents, or unnecessary personal data.
5. Learn whether owners value the report and will pay for follow-up before expanding the product.

### Non-goals for MVP

- Proving that a site is secure or compliant.
- Active exploitation, vulnerability payloads, brute force, authenticated scanning, crawling, or private-area access.
- Accounts, teams, tenant administration, paid subscriptions, payment processing, or reseller/white-label workflows.
- Recurring monitoring, alert delivery, or translated reports.
- AI-generated recommendations or third-party AI processing.

## 5. Core user journeys

### J1. Create an authorized scan

1. Visitor lands on the home page and sees the product limits and permission requirement.
2. Visitor enters a public website address.
3. Visitor checks the statement that they own the site or have explicit permission and understand the scan limits.
4. Visitor starts the scan.
5. The service validates the URL and public destination, then performs the bounded checks.
6. The visitor sees the report with a score, grade, findings, explanations, fixes, likely owners, and confidence labels.

### J2. Return to or share a report

1. Visitor copies the report URL or retains the generated report identifier.
2. A person with that link opens the report.
3. The person may download JSON or a locally generated PDF, or print the report.
4. The report page explains that the link is a bearer link and should be treated as private.

### J3. Recover from an unsuccessful scan

1. The visitor submits an invalid, restricted, unreachable, or rate-limited target.
2. The interface presents a plain-language error and preserves the entered URL where safe to do so.
3. The visitor can correct the input or retry after the stated limit.

## 6. User stories and acceptance criteria

| ID | User story | Acceptance criteria |
| --- | --- | --- |
| US-01 | As a business owner, I want to understand what the scanner checks before submitting a site. | Landing page describes the passive public checks, permission requirement, and limitations before the submit action. |
| US-02 | As an authorized user, I want to submit a site only after recording my consent. | The consent checkbox is required by the UI and the API rejects any request that does not contain `consent: true`. The consent time and disclosure version are persisted with the report. |
| US-03 | As a user, I want unsafe or non-public destinations rejected. | URL validation permits only supported HTTP(S) URLs and refuses loopback, private, link-local, reserved, multicast, and non-global destinations, including after DNS resolution and redirects. |
| US-04 | As a user, I want a useful report without needing security expertise. | Report includes score/grade and zero or more findings with severity, confidence, title, explanation, fix, and suggested owner. |
| US-05 | As a user, I want to share a report with my developer. | Report is retrievable by its UUID URL and the UI offers copy-link behavior and JSON download. The interface warns that anyone with the link can view it. |
| US-06 | As an operator, I want basic abuse limits and bounded work. | Requests have configured timeouts, capped passive checks, and per-client hourly scan limits. |
| US-07 | As a user, I want clear feedback if a scan fails. | The UI announces in-progress, success, and actionable failure text; controls return to an enabled state after completion. |

## 7. Functional requirements

### Website and scan input

- **FR-01:** Serve an English-first responsive landing and report experience.
- **FR-02:** Accept one URL per scan, between 3 and 2,048 characters.
- **FR-03:** Accept only HTTP or HTTPS URLs with a valid public hostname; reject credentials in URLs, unsupported schemes, private or otherwise non-global addresses, and unsafe redirect destinations.
- **FR-04:** Require an affirmative consent boolean; store the UTC consent timestamp and disclosure version.
- **FR-05:** Apply a configurable per-client hourly limit before executing a scan. The default is five scans per hour per observed client IP, held in process memory with serialized updates and a 10,000 active-client capacity cap.

### Passive checks

- **FR-06:** Inspect a bounded set of HTTP response headers and cookie attributes.
- **FR-07:** Check HTTPS behavior, public certificate validity/expiry, and whether TLS 1.0 or 1.1 can be negotiated.
- **FR-08:** Query SPF, DMARC, MX, common DKIM selectors, and a DNSSEC signal.
- **FR-09:** Check limited mixed-content hints, `security.txt`, and basic technology disclosures.
- **FR-10:** Use bounded request counts and timeouts, identify the scanner with a configured user agent, and do not automatically follow an unchecked redirect.
- **FR-11:** Do not perform login attempts, exploit payloads, brute force, broad crawling, or authenticated/private-page access.

### Results and persistence

- **FR-12:** Assign finding severity and confidence, with a plain-language explanation, remediation, and likely owner.
- **FR-13:** Calculate a score from 100 using the plan's severity deductions (critical 15, high 8, medium 4, low 2), clamped to 0–100, and map it to the grade bands in the scoring module.
- **FR-14:** Persist scan metadata, consent evidence, score/grade, elapsed time, and findings. Do not persist passwords, target page bodies, submitted URL query strings, or authentication material.
- **FR-15:** Retrieve an unexpired report by UUID and provide JSON and PDF downloads.
- **FR-16:** Keep reports accessible to anyone holding the UUID for 90 days after creation; clearly disclose this behavior.
- **FR-17:** Health endpoint returns basic process/service status. A separate readiness endpoint checks SQLite schema readability. Neither promises write capacity, backup health, or outbound scanning.

## 8. Pages and screens

| Screen | Purpose | Required content/states |
| --- | --- | --- |
| Home / scan | Explain the value, checks, limits, privacy note, URL field, consent, and scan action. | Default, invalid input, submitting, rate limited, unreachable/unsafe target, generic scan failure. |
| Report | Explain the point-in-time result and next actions. | Score/grade, scan time/duration, findings, confidence, severity, fixes, suggested owner, disclaimer, copy link, JSON/PDF download, severity filter, expiry notice. |
| Unknown report | Handle missing/invalid report UUID. | Clear not-found message; do not expose database details. |
| API docs | Developer reference provided by FastAPI OpenAPI at `/docs`. | MVP-only developer surface; protect or disable if public exposure creates risk. |

## 9. Roles and permissions

| Role | MVP permissions |
| --- | --- |
| Anonymous visitor | View the landing page, submit a scan after self-attesting permission, and read/download a report when holding its valid UUID. |
| Site owner or authorized representative | Same technical role as visitor; the consent checkbox is a self-attestation, not identity or ownership verification. |
| Report link holder | Read and export that report. Possession of the UUID grants access. |
| Operator/deployer | Access application runtime and local database through deployment infrastructure; access must be restricted operationally. |

There are no registered user accounts, login sessions, organization roles, or tenant-level authorization in the MVP.

## 10. Data requirements

### Stored data

- Scan UUID, normalized URL without query parameters, hostname/domain, UTC creation and consent times, disclosure version, score, grade, elapsed milliseconds.
- Finding check identifier, severity, title, explanation, fix, suggested owner, and confidence.

### Transient data

- Request IP for in-memory rate limiting, target DNS answers, response headers, bounded HTML hints, and scan execution data. Avoid writing transient values to logs.

### Retention and deletion

- Reports expire 90 days after creation. Retrieval and export reject expired reports. Automatic cleanup runs at startup, hourly, and before reads/writes, cascading deletion of findings. Downloaded copies and operator backups are outside this cleanup; no account or user deletion interface exists.
- Keep report data minimal and do not add analytics identifiers or page-body storage without an approved requirement.

## 11. Integrations

- No commercial third-party API is required for MVP.
- Outbound requests use standard HTTP/TLS libraries and DNS lookups use the configured host resolver/library.
- No email, WhatsApp, payments, analytics, cloud storage, external AI, or webhook integration is in scope.

## 12. Loading, empty, and error states

- **Loading:** disable duplicate submission, show a visible progress indicator and plain-language status, and restore the button after completion.
- **Empty findings:** show a neutral message that no findings were returned; do not say the site is secure.
- **No report ID or missing report:** show a not-found state without revealing whether other UUIDs exist.
- **Validation:** explain unsupported scheme, invalid URL, or non-public target in actionable terms; do not echo secrets or credentials.
- **Rate limit:** HTTP 429 and a retry-later message.
- **Target failure:** generic HTTP 502 message that the scan could not be completed safely; do not expose stack traces or internal network details.
- **Unexpected server failure:** generic user-safe error; diagnostic detail belongs only in controlled, redacted server logs.
- **Clipboard unavailable:** explain that link-copy did not work and leave the report visible so the user can use the address bar.

## 13. Non-functional requirements

- **Safety:** scanner is passive, bounded, authorization-first, and rejects unsafe destinations throughout redirect and DNS resolution.
- **Privacy:** minimize persistence; do not store credentials, page bodies, or URL query parameters; keep reports private by link secrecy and disclose the limitation.
- **Reliability:** per-request timeouts, bounded checks, database transactions, and clear failure behavior.
- **Performance:** a typical scan should complete in under one minute; individual network operations use the configured timeout. This is a target, not an availability SLA.
- **Accessibility:** semantic HTML, keyboard-operable form/actions, visible focus, explicit labels, status announcements, sufficient contrast, and reduced-motion respect.
- **Compatibility:** current evergreen desktop and mobile browsers; responsive layout down to narrow mobile widths.
- **Maintainability:** one deployable Python service with separated routes, scanner, scoring, persistence, static UI, and tests.
- **Security:** no secrets in source; restrictive target validation; parameterized SQL; escaped user-controlled report content; no client-trusted authorization beyond the stated MVP bearer-link model.

## 14. MVP scope and future scope

### MVP

Consent-first one-off scan, passive public checks listed above, findings/scoring, UUID report retrieval, JSON export, English UI, SQLite persistence, local/Docker operation, and CI checks.

### Explicitly deferred

- User accounts, verified ownership, organizations, roles, and authenticated report access.
- Recurring monitoring, scheduling, notifications, historical comparisons, and alert thresholds.
- Translated reports, payments, subscriptions, WhatsApp, reseller/white-label portal, awareness quizzes, and compliance templates.
- PostgreSQL, distributed workers, and horizontally scaled rate limits until demonstrated need.

### Decisions requiring approval before expansion

1. Customer-request deletion process and operator backup retention (live reports expire after the approved 90 days).
2. Whether expiring bearer links need replacement by authenticated access for a larger customer deployment.
3. Ownership verification standard for recurring, paid, or bulk scanning.
4. Any legal/compliance wording, DPDP interpretation, or public security claim, which requires qualified review.
5. Pricing, billing, language priority, and monitoring frequency, to be validated with customers.

## 15. Success criteria

### Product quality gates

- A permitted scan is rejected safely when the target is invalid or non-public.
- Consent time and disclosure version are attached to every created report.
- A successful report returns stable, understandable fields and can be retrieved/exported by UUID.
- Automated tests cover consent, target safety, scoring, storage, and API behavior; CI runs lint and tests on pull requests and main.
- No claim of security certification or compliance is made.

### Business validation gates from the founder plan

These are hypotheses, not current traction or forecasts:

- Phase 0: 10 owner conversations; at least 3 show willingness to pay or pre-sign.
- Phase 1: 20 permitted site scans completed cleanly.
- Phase 2: 10 paying customers or 10 paid fixes.
- Phase 3: 50 customers and monthly churn below 5%.
- Phase 4: 200+ customers and ₹2L+ MRR.
- Phase 5: demonstrate a repeatable growth engine.

## 16. Assumptions

- Initial product language is English; the primary market is India.
- One scan is initiated by a human in the MVP; reports are point-in-time artifacts.
- The requester is responsible for obtaining permission, and the current checkbox records a declaration rather than verified proof.
- Existing implementation is the MVP baseline. Any behavior change must be reviewed against this document and the security boundaries.
