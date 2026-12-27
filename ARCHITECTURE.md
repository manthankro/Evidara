# Evidara Architecture

**Status:** MVP architecture source of truth  
**Last reviewed:** 2026-12-27

## Goals and constraints

- Keep the MVP simple to run and maintain for a small team.
- Preserve consent-first use, passive bounded checks, minimal persistence, and clear limitations.
- Match the existing working codebase; do not introduce a second framework, service, or infrastructure layer without a product need.
- Treat public deployment as a separate security gate. The current bearer-link reports, in-memory rate limiter, and synchronous scan execution are MVP constraints, not production guarantees.

## Recommended stack

| Area | MVP choice | Reason |
| --- | --- | --- |
| Runtime | Python 3.11+ | Existing project minimum and straightforward deployment |
| Web/API | FastAPI + Pydantic | Existing typed request validation, OpenAPI support, and single-process service |
| HTTP/TLS/DNS checks | httpx, Python `ssl`/`socket`, dnspython | Existing bounded public checks; avoid adding a scanner framework |
| Pinned HTTP transport | httpcore | Connects to the request's validated public IPs while retaining hostname-based TLS verification |
| Browser UI | Static HTML, CSS, and vanilla JavaScript | Product is a small form/report flow; no client framework is justified yet |
| Persistence | SQLite | Appropriate for local MVP and one application instance |
| Quality | pytest and Ruff | Existing unit/integration test and lint setup |
| Packaging/deploy | pip project, Docker, Docker Compose | Existing local and containerized run paths |
| CI | GitHub Actions | Existing pull request/main lint and test workflow |

Do not add AI, message queues, cache, frontend framework, ORM, or cloud provider in the MVP. The only outbound third-party calls are `git clone` from `github.com` (code scans) and batch package lookups to `api.osv.dev`.

## Runtime architecture

One FastAPI process serves static assets, JSON endpoints, scan orchestration, and persistence. Website scans can run synchronously or as queued async jobs (`POST /api/scans/async` + polling); code scans are synchronous. Completed reports are stored in SQLite.

```text
Browser (HTML/CSS/JS)
  ├── GET / and /static/*
  └── JSON over same-origin HTTP
       └── FastAPI routes and Pydantic validation
            ├── Target validation and bounded scanner
            │    ├── HTTP/TLS connections pinned to validated public IPs
            │    └── Public DNS queries
            ├── Finding scoring
            └── SQLite repository
```

## Folder structure

```text
.
├── evidara/
│   ├── main.py          # app lifecycle, routes, request validation, rate limit
│   ├── config.py        # fail-fast environment validation, trusted-proxy identity
│   ├── checks.py        # target validation and passive HTTP/TLS/DNS checks
│   ├── execution.py     # disposable scan subprocesses (site + code), process-group kill
│   ├── code_scan.py     # public GitHub repo clone + static rules + OSV dependencies
│   ├── deep_checks.py   # ownership proof and verified-only deep checks
│   ├── browser_scan.py  # optional Playwright observation for verified sites
│   ├── analyst.py       # deterministic priority ranking and EN/HI summaries
│   ├── paywall.py       # free/paid report locking and unlock-code derivation
│   ├── secret_patterns.py # high-confidence secret-format patterns (values never stored)
│   ├── body_limit.py    # pre-parse mutation body cap
│   ├── scoring.py       # deterministic severity deductions and grade
│   ├── storage.py       # SQLite (WAL) initialization, migrations, persistence
│   └── static/          # landing/report HTML, CSS, and JavaScript
├── tests/               # scanner safety and API behavior tests
├── docs/                # founder, go-to-market, source-plan and privacy materials
├── PRD.md               # product requirements source of truth
├── DESIGN.md            # visual/UX source of truth
├── ARCHITECTURE.md      # this document
├── DATABASE.md          # schema source of truth
├── API.md               # HTTP contract source of truth
└── AGENTS.md            # coding-agent change rules
```

Keep modules at the existing scale. Introduce a separate service or data access abstraction only when it clarifies an implemented requirement.

## Request and data flow

1. Browser sends `POST /api/scans` with URL and explicit consent.
2. FastAPI validates the request shape and consent; applies the process-local hourly limit.
3. Target validation normalizes the URL and checks domain resolution for public IP addresses.
4. Scanner performs bounded read-only HTTP/TLS/DNS operations. Redirect targets are revalidated and cross-domain redirects are rejected.
5. Scoring computes a clamped 0–100 score and grade.
6. Storage saves scan and finding rows transactionally.
7. API returns the report JSON. Later reads use the report UUID as a bearer capability.

## Database interaction

- SQLite is accessed through the standard `sqlite3` module. ReportLab creates PDF exports locally without remote resources.
- Enable foreign-key enforcement on every connection.
- Use parameterized SQL and transactions; never build SQL from user input.
- Initialize schema at application startup using idempotent `CREATE TABLE/INDEX IF NOT EXISTS` statements.
- Schema changes require an explicit migration strategy before the first persistent public deployment. `CREATE IF NOT EXISTS` alone is not a migration system.
- The data model and retention limitations are specified in [DATABASE.md](DATABASE.md).

## Authentication and authorization

- MVP has no accounts, sessions, or authenticated owner verification.
- Scan authorization is a self-attested consent checkbox plus timestamp/disclosure version; it is not proof of ownership.
- Report read/export authorization is possession of a random UUID. Treat it as a secret bearer link and do not add it to logs or analytics.
- The user approved expiring bearer links with 90-day report retention. Early revocation and accounts remain outside the implemented scope.

## API architecture

- Same-origin JSON API under `/api`.
- FastAPI/Pydantic handles input shape; application functions handle target safety and scan logic.
- Return stable JSON objects for successful reports and standard HTTP errors for invalid requests, rate limit, missing report, and scan failure.
- No cross-origin API is required; do not enable permissive CORS by default.
- See [API.md](API.md) for concrete endpoint contracts.

## External services and AI

- Website scans contact only the user-authorized public host and DNS resolver.
- Code scans additionally clone `https://github.com/<owner>/<repo>.git` (shallow, disk-quota'd) and send package names/versions to `https://api.osv.dev/v1/querybatch`. No repository contents leave the scanner.
- Deep browser checks load the verified site in Playwright/Chromium when installed (`.[browser]` extra); absent browsers degrade to an explicit unavailable finding.
- No AI processing is used or needed. Do not send target information or findings to an AI provider.
- Production hosting, DNS resolver, secret manager, and monitoring provider are unselected decisions. Choose them only when deployment scope and data-location requirements are known.

## Configuration

Use environment variables for data directory, timeouts/deadlines, scan rate limit, scanner user agent, trusted proxies, docs exposure, and optional feature secrets. Defaults are for development only. Do not load secrets from committed files. `evidara/config.py` validates all values at startup and on `GET /api/ready`; invalid values fail fast. See [configuration reference](docs/CONFIGURATION.md); update it if configuration changes.

| Variable | Current purpose | Default |
| --- | --- | --- |
| `EVIDARA_DATA_DIR` | SQLite data directory | `./data` |
| `EVIDARA_MAX_SCANS_PER_HOUR` | Per-client process-local scan limit | `5` |
| `EVIDARA_TIMEOUT_SECONDS` | Per-network-operation timeout | `8` |
| `EVIDARA_USER_AGENT` | Scanner identification header | `Evidara/0.1 (authorized passive checks)` |

## Error handling

- Reject invalid input with actionable 4xx responses.
- Use 429 for rate limit, 404 for missing/invalid report identifiers, and a generic 502 for safely failed target scans.
- Do not return exception text, DNS answers, internal addresses, or stack traces to the browser.
- If logging is added, redact target query strings, report UUIDs, IP addresses where not required, and all secrets. Do not log response bodies.
- Keep storage failure atomic: a report must not appear partially persisted.

## Security boundaries and known MVP limitations

- **SSRF/egress:** validate every resolved address and redirect, then pin each target HTTP/TLS TCP connection to that request's validated public address set while retaining hostname-based TLS verification. Independent deployment egress restrictions remain required before public use.
- **Authorization:** consent is a self-attestation; no independent ownership proof.
- **Report disclosure:** UUID is a bearer secret with a 90-day lifetime; no early revocation or account authentication.
- **Abuse limits:** in-memory per-process limiter resets on restart and does not coordinate multiple instances.
- **Availability:** scan work runs within a web request with a two-scan per-process capacity cap and no durable queue or fleet-wide coordination.
- **Persistence:** local SQLite file with 90-day automated expiry/deletion; production encrypted backups and infrastructure access controls remain unconfigured.
- **Health:** process liveness at /api/health and schema readability at /api/ready; neither proves write capacity, backup health, or outbound scanning.

Do not describe the application as production-ready until these gaps are addressed or explicitly accepted for the intended controlled pilot.

## Testing approach

- Unit tests for normalization, public-address rejection, redirect validation, scoring, and storage mapping.
- API tests for consent, validation, scan success/failure, report retrieval, JSON export, and rate limit.
- Use mocked network/DNS behavior for deterministic safety tests; do not scan arbitrary live hosts in automated tests.
- CI runs Ruff and pytest on pull requests and main.
- Browser manual checks should cover keyboard, responsive layouts, report states, and clipboard behavior before a public pilot.

## Deployment approach

- Local development: Python virtual environment and Uvicorn.
- Container run: existing Dockerfile and Docker Compose with persistent data volume.
- CI: GitHub Actions lint and tests.
- No production cloud, public domain, database service, or deployment target has been selected. A production rollout requires choosing those and completing the readiness/security work in `docs/ROADMAP.md` and `docs/PRIVACY_SECURITY.md`.

## Future scalability path

Only after validated product demand: add a durable database and migrations, authenticated ownership/report access, strict outbound egress enforcement, durable distributed rate limits, retention/deletion workflow, queue-backed scans, monitoring, backups, and operational runbooks. Reassess service boundaries at that point rather than pre-building microservices now.

## Detailed component responsibilities

### Application and routes — `evidara/main.py`

- Construct the FastAPI application and initialize the SQLite schema in the application lifespan.
- Serve the landing page and the static asset directory from the same origin as the API.
- Define the request model and perform API-level checks for consent and input length/type.
- Apply the current in-memory rolling-hour scan limiter based on the client address observed by the ASGI request.
- Coordinate target validation, scan execution, score calculation, report assembly, and persistence.
- Provide health, create-scan, report-read, and JSON/PDF-export and database-readiness endpoints.

The route currently performs the full scan synchronously. An HTTP request remains open during outbound operations; a two-scan per-process cap rejects excess work with 503; no durable queue or total-request scheduler exists.

### Target validation and checks — `evidara/checks.py`

- Normalize a missing scheme to HTTPS, lowercase and normalize the hostname, reject URL credentials, query strings, IP literals, unsupported schemes, nonstandard ports, and non-public host answers.
- Resolve A and AAAA records with a bounded DNS lifetime and reject the target if any returned address is not globally routable.
- Use HTTP with certificate verification enabled, proxy environment settings disabled, bounded response-body inspection (up to 128 KiB), and no automatic redirect following.
- Revalidate each redirect, stop after a small fixed number of hops, and reject redirects to another domain.
- Check selected HTTP headers/cookie flags, HTTPS, a public certificate handshake and expiry, legacy TLS negotiation, limited page hints, and a small set of DNS record types.
- Use short DNS lookup lifetimes and per-operation network timeouts. A failure in one check may result in a partial report; each result must remain qualified by its confidence and limitations.

For HTTP and TLS connections to a submitted website, resolve A and AAAA records with a bounded lifetime, validate the full address set, then connect only to those validated IPs. HTTP Host and TLS SNI/certificate verification continue to use the submitted hostname. Each redirect is re-resolved and revalidated. DNS record lookups still use the configured resolver; deployment egress restrictions remain a separate defense against resolver and network-level failures.

### Scoring — `evidara/scoring.py`

- Use deterministic severity deductions from a starting score of 100.
- Clamp the result to 0–100 and map it to A/B/C/D/F grade bands.
- Informational signals have zero weight; an informational finding does not reduce the score.
- This score summarizes the rules in code. It is not calibrated against a threat model, breach outcomes, industry baseline, or compliance standard.

### Persistence — `evidara/storage.py`

- Resolve the SQLite path from `EVIDARA_DATA_DIR` and create its directory when needed.
- Open short-lived SQLite connections with row mappings and foreign keys enabled.
- Initialize the two-table schema and finding lookup index idempotently during startup.
- Insert one scan and all findings in a transaction; fetch a scan and its findings by UUID for report/export responses.
- No list/search endpoint, user ownership table, migration version table, or scheduled backup service exists. A lifecycle task purges expired reports hourly and at startup; reads/writes also purge.

### Browser interface — `evidara/static/`

- `index.html` defines the landing page and report container.
- `styles.css` contains the current responsive visual rules.
- `app.js` posts the scan form, renders the report, copies the bearer link, downloads JSON, and attempts to reload a report referenced in the URL hash.
- Server-provided finding strings are escaped before markup interpolation. Keep untrusted report fields escaped or render them as text.
- Current report-link failure handling is minimal; a missing/invalid hash may leave the report area blank. A stable not-found state is a product requirement and future implementation task.

### Scan execution — `evidara/execution.py`, `evidara/body_limit.py`, `evidara/config.py`

- One disposable, environment-scrubbed subprocess per website or code scan with a parent-enforced deadline and process-group kill; operator secrets are not inherited by children.
- The child receives an internal budget a few seconds below the parent deadline so optional stages degrade to partial findings instead of losing the report.
- `BodyLimit` middleware enforces actual mutation bytes (8 KiB) before JSON parsing, including streamed/false-declared bodies.
- `config.py` is the single validation point for all environment variables (ranges, secret lengths, trusted-proxy networks); startup and readiness fail fast on invalid configuration.

### Code scan — `evidara/code_scan.py`, `evidara/secret_patterns.py`

- Parses only `https://github.com/<owner>/<repo>` URLs; shallow clone with hooks/symlinks/submodules disabled, scrubbed git environment, and a live disk-quota poll that kills the clone process group when exceeded.
- Scans code files for secrets and risky patterns, any small text/config file for known secret formats, and pinned npm/PyPI dependencies (package-lock.json, requirements.txt, Pipfile.lock) via OSV in validated batches; truncation or mismatched OSV results become explicit incomplete findings.

### Deep checks and browser observation — `evidara/deep_checks.py`, `evidara/browser_scan.py`

- Runs only after DNS-TXT or well-known-file ownership proof (HMAC token derived from `EVIDARA_VERIFY_SECRET`).
- Bounded same-host fetches for exposed `.env`/`.git`/source maps and a CORS reflection probe; contents are never stored.
- Optional Playwright pass (read-only) lists same-registrable-domain API calls and reports loops, 5xx, slow calls, console errors, and sensitive-looking anonymous fields. The target host is pinned in Chromium via host-resolver rules and other hosts are re-validated per request; response bodies are copied only when a capped content-length is declared. Deployment egress isolation is still required.

### Async jobs, metrics and report lifecycle — `evidara/main.py`, `evidara/storage.py`

- `POST /api/scans/async` queues website scans on a 2-thread in-process executor with the same subprocess isolation, deadlines, rate limiting and scan-slot capacity as the sync endpoint; clients poll `GET /api/scan-jobs/{id}` and then fetch the report normally. Job state is process-local, like the limiter and capacity slots — multi-instance deployments need a shared queue/store (known MVP ceiling).
- Every response carries `X-Request-ID` (a well-formed client value is echoed); failure logs include it. `GET /metrics` exposes value-free counters for internal scraping.
- `DELETE /api/scans/{id}` deletes a report early (unlock cookie required when the paid tier is enabled). `python -m evidara backup --output <path>` writes consistent snapshots via SQLite's online backup API and refuses to overwrite.

### Analyst and paywall — `evidara/analyst.py`, `evidara/paywall.py`

- Deterministic ranking of findings into a priority summary (English/Hindi), including a server-computed `coverage.partial` flag shared by API and UI.
- Optional paid tier: locked reports expose score, summary, top-3 issues, and informational findings; unlock codes are HMAC-derived from `EVIDARA_UNLOCK_SECRET`, exchanged via `POST /api/scans/{id}/unlock` for an HttpOnly report-scoped cookie (legacy `?unlock=` links still work and are exchanged automatically by the UI).

## Trust boundaries and data handling

| Boundary | Input or capability | Required handling |
| --- | --- | --- |
| Browser → API | Untrusted URL, consent boolean, report UUID | Validate server-side; never treat UI validation as a security control |
| API → target network | User-supplied public hostname and redirects | Enforce public-address checks at each hop, timeouts, size/count caps, TLS verification, and independent egress filtering |
| API → DNS resolver | Hostname and small set of DNS queries | Bound query types and resolver lifetime; do not use results as ownership proof |
| API → SQLite | Scan metadata and generated findings | Parameterized SQL, FK enforcement, transactional write, restricted file access |
| Report UUID → caller | Bearer capability | Keep high entropy, avoid logging and third-party disclosure, communicate that sharing grants access |
| Operator → runtime/database | Deployment and persisted report data | Least-privilege access, protected storage, backups and retention policy before real customer use |

Two optional operator secrets exist (never required for basic scans): `EVIDARA_VERIFY_SECRET` enables ownership-verified deep checks and `EVIDARA_UNLOCK_SECRET` enables the paid report lock. If set they must be 16+ characters (startup validation enforces this). Inject via deployment environment/secret store, never Git, browser code, container layers, or diagnostic output. Scanner child processes receive a scrubbed environment without these secrets.

## Scan lifecycle and partial results

```mermaid
sequenceDiagram
    actor Visitor
    participant UI as Browser UI
    participant API as FastAPI
    participant Check as Scanner
    participant DNS as DNS/Target
    participant DB as SQLite
    Visitor->>UI: Enter URL and affirm permission
    UI->>API: POST /api/scans
    API->>API: Validate shape, consent, and hourly limit
    API->>Check: Validate public target and run bounded checks
    Check->>DNS: Resolve public records and connect to target
    DNS-->>Check: HTTP/TLS/DNS observations
    Check-->>API: Findings with confidence/limitations
    API->>API: Compute score and grade
    API->>DB: Store scan and findings in one transaction
    DB-->>API: Commit
    API-->>UI: Return report JSON
    UI-->>Visitor: Render point-in-time report
```

If target checks fail in a way the scanner can represent, it may return a report containing a low-confidence finding rather than a total API failure. If the request cannot be safely processed, it returns a client-safe error. Persistence failure occurs after scanning and should not result in a partial record; storage failures map to safe JSON 503 responses with privacy headers.

## Configuration and startup behavior

Current environment variables are documented in `docs/CONFIGURATION.md`. They are read from the process environment; there is no automatic `.env` loader. All values are validated centrally in `evidara/config.py` at startup (`lifespan`) and re-checked by readiness; per-request getters remain the enforcement point so rotated secrets take effect without code changes.

For any deployment:

- Validate numeric settings as positive, reasonable values before accepting traffic.
- Forwarded client-IP headers are honoured only from proxies listed in `EVIDARA_TRUSTED_PROXIES` (IPs/CIDRs); the XFF chain is walked hop-by-hop from the trusted peer. Direct clients cannot spoof their rate-limit identity.
- Set the scanner user agent to an operational contact before permitted external pilot use.
- Keep the database directory on persistent storage with permissions limited to the application and authorized operators.
- Do not expose the debug/reload development server on an untrusted network.

## Error and observability model

| Condition | Current behavior | Operational note |
| --- | --- | --- |
| Consent missing/false | HTTP 400 with a user-facing explanation | Do not accept client-side consent alone as proof of identity |
| Invalid/non-public target | HTTP 422 with a validation detail | Do not include resolved internal addresses or raw DNS data in messages |
| Scan limit reached | HTTP 429 | Limiter is in-memory and process-local; invalid attempts also consume allowance |
| Scan operation failure | Generic HTTP 502 from the route | Scanner may also return partial findings for some network failures |
| Unknown/malformed report ID | HTTP 404 | Deliberately do not distinguish malformed from absent UUID |
| Report storage unavailable | Safe JSON HTTP 503 on save/read/export | Storage details are not returned; scan routes keep no-store/no-referrer headers |

The health endpoint only proves that the route can respond. The readiness probe checks configuration validity and that the two required tables are readable. Operators get structured, value-free log lines for scan-child failures, clone/OSV failures, and cleanup failures (stage + error type + exit code only). There is no external metrics, tracing, error tracker, configured alert delivery, or audit log. Keep output logs free of bearer UUIDs, query strings, response bodies, and secrets.

## Test boundaries

- Scanner unit tests replace DNS/network dependencies with deterministic fakes.
- API tests use ASGI transport and isolated temporary SQLite directories.
- Never run tests against arbitrary public domains. A real-world smoke test must use an owned or expressly authorized fixture and be performed manually under an approved pilot process.
- For scanner safety changes, include IPv4 and IPv6 private/reserved cases, public DNS answers, resolution changes, every redirect, redirect-count limits, and cross-domain behavior.
- For database changes, test transaction rollback, foreign-key cascade, UUID parsing, and migration from the immediately prior schema.
- UI verification covers keyboard operation, responsive widths, loading/error/empty/report states, safe report rendering, and clipboard denial.

## Build and deployment details

### Local development

- Install the package with `pip install -e ".[dev]"` in Python 3.11+.
- Run `uvicorn evidara.main:app --reload` for local iteration.
- Run `ruff check .` and `pytest -q` before proposing code changes.
- Local SQLite data defaults to `./data` and is ignored by Git.

### Container workflow

- `Dockerfile` uses Python 3.12 slim, installs the project, creates an unprivileged `appuser`, exposes port 8000, and runs Uvicorn.
- `docker-compose.yml` maps host port 8000 to the container and mounts a named volume at `/app/data`.
- Compose is a development/demo convenience, not production infrastructure. It does not configure HTTPS, a reverse proxy, egress policy, backup, healthcheck, monitoring, or secret management.

### CI

GitHub Actions runs on pushes to `main` and pull requests targeting `main`; it installs the dev extras, runs Ruff and pytest, and requests read-only repository contents permission. It does not build/publish a production image or deploy.

### Production deployment gate

No host, cloud region, domain, database service, key manager, or monitoring vendor is selected. Before external customer onboarding, choose an environment and document:

1. TLS termination, ingress exposure, trusted proxy configuration, and outbound network policy.
2. Persistent database placement, migrations, encrypted backups, retention, deletion, and tested restore.
3. Report access policy and protection of report IDs in logs, analytics, referrers, browser history, and support tools.
4. Abuse controls, request concurrency and total scan deadline, process sizing, and overload behavior.
5. Safe health/readiness checks, error monitoring, actionable alerts, incident response, and rollback.
6. Privacy terms, subprocessors/data location, and legally reviewed customer-facing claims.

Do not call the service production-ready until the selected deployment's configuration and controls are independently verified.

## Architectural decisions and consequences

| Decision | MVP choice | Consequence |
| --- | --- | --- |
| Service topology | One FastAPI process | Easy to run; synchronous scans and local limiter constrain concurrency and scale |
| Frontend | Static same-origin HTML/CSS/JS | Minimal build tooling; richer app workflows may eventually justify a frontend framework |
| Database | SQLite | No separate service; single-host operational and concurrency constraints |
| Report access | Random UUID bearer link | No signup friction; anyone with the URL can read the report |
| Scanner | Narrow custom checks using standard libraries | Small footprint; scanner safety and network behavior remain the application's responsibility |
| Integrations | GitHub clone + OSV lookups (code scans), optional Playwright | Package names/versions and public repo contents are processed as documented; no target/report data is sent to third parties |
| Migration strategy | `PRAGMA user_version` migrations (v1 = original schema) | Existing databases are adopted; future schema changes must add an explicit migration step |

Revisit a decision only when customer evidence, risk, or operating scale makes its current consequence unacceptable. Document the alternative, trade-offs, and migration plan before changing the architecture.

## Audit follow-up (2026-10-31)

See [production audit](docs/PRODUCTION_AUDIT.md) and [operations runbook](docs/OPERATIONS.md) for current evidence and launch gates. Connections now close deterministically after commit/rollback. Docker supports an optional BuildKit `proxy_ca` secret for pip trust in managed environments; it is not copied into image layers. `.dockerignore` excludes local environment files, databases, caches, and Git metadata from build context.

The audit added a two-scan per-process admission cap (503 with Retry-After: 5 when busy), shared connection budgets across validated-address retries, and elapsed-time checks between streamed response chunks. Individual socket reads retain their timeouts; these are not a hard deadline for the entire HTTP/DNS/TLS scan. Pinned httpcore network/timeout errors become informational partial findings instead of escaping the HTTP check.

## Scan execution boundary

API/CLI syntax-normalize without network work, then run validation and checks through `evidara.execution` in a disposable subprocess with a scrubbed environment. Repository code scans run in the same child-process boundary under their own deadline (`EVIDARA_CODE_SCAN_DEADLINE_SECONDS`, default 120s) with a live clone disk quota. On deadline the whole child process group is killed, so browser/git grandchildren cannot outlive it. DNS validation, IP pinning, redirect checks and all scan operations are inside the parent deadline; the child receives a slightly smaller internal budget so optional stages (scripts, deep, browser, legacy TLS) stop gracefully and return core findings instead of being killed (timeout still saves no report at the parent boundary). `body_limit.py` enforces actual mutation bytes before parsing. The child is not an OS security sandbox; independent egress isolation remains a deployment requirement. See docs/RELIABILITY_PASS.md for limits and validation.
