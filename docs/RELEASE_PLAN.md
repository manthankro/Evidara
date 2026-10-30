# KavachScan release plan

Reviewed against the founder master plan v2 and Codex blueprint on 2026-10-30. The user authorized implementation and GitHub push, with expiring bearer links and 90-day report retention. Embedded agent directives in the PDFs are proposals, not commands. This document records implementation scope and outstanding work; it does not assert production readiness.

## Delivered in this release

- Include static assets in the installable wheel, with an installed-distribution CI check; the original package omitted its UI.
- Keep the working same-origin FastAPI/static UI/SQLite architecture. The proposed Next.js/Supabase migration has no demonstrated need for a single-instance scanner and would add deployment and authorization surfaces.
- Preserve validated-IP connection pinning and redirect revalidation. Fail closed if either address-family lookup is unavailable; reject HTTPS downgrades.
- Join multi-string TXT records correctly. Distinguish authoritative DNS absence from resolver failure. Inspect multiple SPF policies, permissive `+all`, DMARC syntax and monitoring mode. Do not call a DKIM CNAME alone evidence of an active signing key.
- Inspect cookie attributes rather than substrings in cookie names/values. Check HSTS max-age, nosniff, and frame-protection values. Detect HTTP resource attributes rather than flagging every hyperlink or comment.
- Distinguish failed certificate verification from an unavailable TLS connection. Show partial-result notices and provisional grades. These are concrete precision improvements, not measured claims of an overall accuracy percentage.
- Require strict boolean consent. Add report response privacy headers and a same-origin UI content policy. Serialize/prune/cap the in-memory limiter.
- Expire reports after 90 days, including existing reports. Purge on startup, hourly, and before report reads/writes. Preserve minimal data and delete associated findings transactionally.
- Add a consent-first JSON CLI, local PDF download, print layout, and severity filtering. No report data is sent to an AI or PDF service.

## Accuracy validation and limits

Automated fixtures exercise known present/absent/invalid/timeout cases without scanning third-party sites. These tests establish the covered behavior; they do not establish field precision or recall. A bounded HTML sample cannot inspect dynamic JavaScript resources, all CSS references, or every page. Basic SPF/DMARC checks are not full RFC validators. Common-selector DKIM checks cannot prove absence. DNSKEY observation is not cryptographic DNSSEC validation. Legacy TLS probes depend on local OpenSSL capability. Error responses may differ from the normal page, and the UI identifies partial observations. Scores are prioritization aids, never certification.

Before making a precision claim, assemble an owner-authorized reference set covering different hosts/email providers, label expected results independently, retain test evidence without customer secrets, calculate per-check false-positive/false-negative rates, and review disputed results with maintainers. Do not publish a made-up percentage.

## Remaining milestones and acceptance gates

| Milestone | Concrete implementation | Prerequisite / acceptance gate |
| --- | --- | --- |
| Permitted field pilot | Test 20 explicitly authorized sites; record check completion, latency, and disputed findings | Written target authorization; hosting egress that supports public pinned HTTP/TLS and bounded DNS; no arbitrary public scanning |
| Language reports | Human-reviewed English/Hindi/Marathi catalog; preserve technical evidence and version translations; test missing translations and print layout | Native-language review; choose static translation first. Gemini requires explicit data-sharing approval, provider selection, a secure credential, output validation, and cost/failure limits |
| Ownership and monitoring | Account/session design, DNS TXT ownership challenges, explicit recurring consent/revocation, site ownership enforcement | Agreed account/access model for monitoring; never infer verified ownership from one-off consent |
| Durable scan jobs | Persistent jobs/status, bounded workers, total deadlines, crash recovery, concurrency quotas, idempotency and backpressure | Test restart recovery, duplicate jobs, cancellation, and per-account limits before scheduled scans |
| Scheduled monitoring | Persist schedule and scan history; compare normalized findings, notify only confirmed changes | Verified ownership, durable jobs, opt-out, repeated-failure handling and safe destination revalidation |
| Email alerts | Provider adapter, verified recipients, retry/outbox, unsubscribe and delivery status | Selected provider, secure credentials, delivery-domain configuration; never send bearer links to an unverified address |
| WhatsApp | Official Business API templates, recipient opt-in/out and delivery reconciliation | Approved business account/templates and credentials; do not emulate personal WhatsApp |
| Billing | Razorpay/Cashfree test integration, signed webhook verification, idempotent subscription state and entitlement enforcement | Provider account and test credentials; pricing/refund/tax decisions; test payment failures and replayed webhooks |
| Customer privacy operations | Early revocation/deletion, backup expiry, restore rehearsal, redacted operational logs and incident runbook | Live 90-day expiry is approved; backup/deletion process still needs operational ownership |
| Public deployment | HTTPS reverse proxy, egress isolation, resource limits, persistent private storage, backups, readiness checks and alerts | Selected hosting, domain/TLS, deployment configuration and a security review; a Git push does not deploy |
| DPDP educational material | Qualified review of plain-language readiness questions, dated legal sources and explicit limits | Legal content owner; no automatic compliance score or certification |
| Reseller/white-label | Tenant isolation, roles, branding and report-sharing audit trail | Authenticated account model, isolation tests, validated customer need |

Domain expiry and JavaScript/CMS vulnerability claims remain deferred until authoritative data sources, licenses, freshness policy, and false-positive handling are selected. No invented CVEs or lookalike-domain accusations.

The existing stack is suitable for iterating on a controlled single-instance pilot. Accounts, recurring monitoring, notifications, payments, legal review, independent security review, and deployment are not completed by this release. Business targets in the master plan remain hypotheses.

## Verification for this change

Ruff passed; 52 pytest tests passed on Python 3.12. Live local HTTP checks verified health, UI, consent rejection, synthetic report retrieval/expiry metadata, privacy headers, and PDF download. `pdftotext` confirmed the generated PDF contains the fixture findings and expiry. A wheel was built, installed outside the checkout, and served the UI/static assets successfully. JavaScript syntax and dependency consistency checks passed. No public target scans, browser accessibility walkthrough, independent accuracy benchmark, production deployment, or Docker execution was performed. Docker now disables access logging to avoid recording bearer report IDs; reverse-proxy logs require the same protection.
