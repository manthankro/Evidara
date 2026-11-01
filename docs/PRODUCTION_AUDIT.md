# KavachScan production readiness audit

**Reviewed:** 2026-10-31  
**Launch verdict:** NOT READY for an unrestricted public customer launch. The implemented one-off scanner supports local development and controlled evaluation. This is an engineering review, not an independent penetration test, legal opinion, or security certification.

The supplied “Important Vibecoding Prompts” were applied as an inspection, implementation, QA, and launch-review workflow. Placeholder services, authentication systems, and MCP servers were not treated as specified requirements. Existing architecture, the user's 90-day retention choice, and passive scan boundaries remain in force.

## Defects reproduced and fixed

| Priority | Finding and evidence | Fix and verification |
| --- | --- | --- |
| High, availability | No process-wide scan admission cap; per-client limits alone allow concurrent expensive scans | Two active scans per process; excess work gets 503/Retry-After before network work. Admission test passes. Distributed controls and whole-scan deadlines remain open. |
| High, availability | Read timeouts could reset for each trickled chunk, while retries applied timeout separately to every address | Check elapsed transfer time between chunks; use a shared connection budget across validated addresses. Deterministic slow-stream and retry-budget tests pass. This is not a hard deadline covering every scan operation. |
| Medium, reliability/accuracy | Private pinned transport can raise httpcore exceptions that were not caught by the HTTP check; connection failures could abort the report | Handle core network/timeout errors as informational partial results; correctly retry alternate validated addresses on core errors. Targeted tests pass without weakening TLS or destination validation. |
| Medium, failure handling | Injected SQLite failure on report read/JSON/PDF yielded plain 500 without privacy headers | Shared report loader maps SQLite/filesystem failures to generic JSON 503, retaining no-store/no-referrer headers. All three routes are tested. |
| Medium, resource handling | SQLite context management committed/rolled back but did not explicitly close connections | A transaction context closes connections on normal and exceptional exits. Closure and rollback tests pass. |
| Medium, information handling | Invalid-port parsing could echo submitted port text through ValueError | Return a fixed validation message and reject embedded control characters. Malformed URL tests pass without DNS/network work. |
| Medium, build/test supply chain | PyPI advisory lookup flagged installed pip 25.0.1 and pytest 8.4.2 | Upgraded pip to 26.2.2 and pytest to 9.2.0; minimum versions updated in build/CI and dev requirements. Full suite passes. Follow-up audit reports no known advisories among audited packages. |
| Medium, usability | Chromium reproduced horizontal overflow at 320px | Shrinkable grid tracks/children and wrapping for long report text. Browser checks pass at 320, 768, and 1280px. |
| Medium, correctness | Changing the report fragment within the same page did not load the new report | Hash navigation reloads report state, clears stale state, and ignores outdated loads. Missing-report browser check passes. |
| Low, build hygiene | No Docker context exclusion file existed | Exclude local credentials/config, databases, virtual environments, caches, build outputs, and Git metadata. Optional BuildKit CA mount preserves verified TLS in the managed environment. |
| Low, documentation | Core docs still described reports with no expiry, no cleanup, and no dedicated storage errors | Reconciled architecture, API, database, implementation plan, and UX notes with current behavior; added operations runbook. |

No application data or secrets were migrated, no tables/columns changed, and no accounts, external AI, payment, or notification integrations were added.

## Verification evidence

- `ruff check .`: passed.
- `pytest -q`: **67 passed**, including consent, SSRF/redirect safety, scoring, report persistence/expiry, PDF generation, storage errors, rollback/connection closure, readiness, capacity, bounded response/retry behavior, and backup/restore.
- `python -m pip check`: passed after tooling upgrades.
- `node --check kavachscan/static/app.js`: passed.
- `python tests/browser_smoke.py`: passed against a local server with synthetic API replies. Covers consent gating, loading, empty/partial results, escaping, PDF link, filtering, print visibility, three viewport widths, focus, rate-limit recovery, and missing report navigation. It does not scan an external target.
- Dependency advisory audit: pip-audit 2.10.1 with PyPI service examined 35 package entries in the development virtual environment. Initial output contained 14 entries across pip/pytest, including duplicate identifiers; seven unique advisory IDs. After upgrades, zero vulnerability entries. Local editable `kavachscan` was skipped because it is not a PyPI distribution. Advisory lookup is time-specific and does not prove absence of vulnerabilities or audit container OS packages.
- Container: built with the managed CA supplied as a temporary secret and TLS verification enabled. Ran as a non-root user; readiness and installed landing/static UI requests passed. No published public port or production deployment was created.
- Recovery: synthetic report and finding rows were backed up with SQLite's backup API, restored into an isolated store, checked with `quick_check` and `foreign_key_check`, and read back through application storage. This does not establish production backup scheduling/encryption or an RPO/RTO.
- No live-site scans, public deployment, independent accuracy benchmark, contrast audit, screen-reader walkthrough, 200% zoom walkthrough, load benchmark, or production alert/backup delivery test was performed.

## Open launch gates

| Priority | Required work | Evidence needed to close |
| --- | --- | --- |
| High | Select hosting, HTTPS domain/reverse proxy, protected persistent storage, and independent network egress restrictions | Staging configuration and an end-to-end scan of expressly authorized fixtures over actual HTTP/TLS/DNS routes |
| High | Limit request/body size and fleet-wide work; enforce a hard whole-scan deadline and reliable deployment resource limits | Adversarial slow-target, multi-address, many-client, concurrent PDF/report-read, restart, and load tests; per-process cap is already implemented |
| High | Configure encrypted off-machine backups, backup retention, and restore ownership | Selected RPO/RTO, backup freshness checks, restored production-like dataset, and tested rollback without overwriting the original |
| High | Configure private operational alerts and incident response | Verified readiness/error/resource/cleanup/backup alert delivery to a selected operator; no bearer IDs or target data in logs |
| Medium | Validate scanner precision on owned/authorized fixtures | Per-check reference labels, completion and false-positive/false-negative results, and documented scope limits; test count is not a precision percentage |
| Medium | Validate accessibility and information presentation | Contrast, full keyboard, screen-reader, zoom, and print review; the synthetic browser checks are only a subset |
| Medium | Validate startup configuration and reverse-proxy identity handling | Positive bounded numeric values, meaningful scanner contact, trusted proxy settings, safe handling of configuration failures |
| Product gate | Define early report deletion/revocation and backup data handling for customers | Operator process and customer-facing privacy wording; live reports already expire after the accepted 90 days |

The local runtime cannot supply an unselected hosting provider, public domain, alert recipient/service, backup destination, or permission to scan a third-party site. Those prerequisites are needed for deployment validation, not for local unit tests. No external service or MCP capability was named in the pasted placeholders, so no credentials were requested or fabricated.

## Application of the 20 prompts

| Prompts | Disposition |
| --- | --- |
| 1–6: PRD, design, architecture, database, API, agent rules | Existing documents inspected; corrected conflicting statements while preserving product scope and agent rules. No generic replacement documents. |
| 7: Implementation planning | Existing dependency plan updated with completed work and the next deployment/validation gate. |
| 8: Setup | Existing Python/FastAPI/SQLite setup retained; patched tools, isolated test storage, and Docker build verified. |
| 9–10: Features/backend | Fixed demonstrated reliability/safety issues; no unrelated product expansion or schema churn. |
| 11: Authentication/authorization | Verified the approved strict-consent and expiring-bearer-link model. Accounts are not an approved current requirement; no fictitious login added. |
| 12: MCP | No MCP server/purpose specified; no extra tools connected. |
| 13: External integration | No service named; no speculative API integration or credential request. |
| 14–17: QA, debugging, security, review | Reproduced defects, applied focused fixes, ran regression/browser/dependency checks; remaining risks listed above. |
| 18: Deployment | Prepared and tested a non-root image and documented production prerequisites; no public deployment URL or HTTPS claim. |
| 19: Monitoring/maintenance | Added readiness and a privacy-conscious runbook; performed synthetic restore verification. External monitoring, offsite backups, and alert delivery remain unconfigured. |
| 20: Final audit | NOT READY for unrestricted public launch; evidence and closure criteria recorded in this document. |

Recommended next task: select a controlled staging environment and authorized test targets, then implement and validate egress isolation, hard scan deadlines, deployment resource limits, and private operational monitoring before onboarding customers.

## Follow-up reliability pass

The code-level whole-scan deadline and request-byte gates are now implemented: see [RELIABILITY_PASS.md](RELIABILITY_PASS.md). Earlier tables describe the original audit state. Independent egress restrictions, fleet-wide resource controls, deployment/accuracy/accessibility and backup/alert acceptance remain open.
