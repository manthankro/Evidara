# KavachScan Architecture

**Status:** MVP architecture source of truth  
**Last reviewed:** 2026-10-28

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
| Browser UI | Static HTML, CSS, and vanilla JavaScript | Product is a small form/report flow; no client framework is justified yet |
| Persistence | SQLite | Appropriate for local MVP and one application instance |
| Quality | pytest and Ruff | Existing unit/integration test and lint setup |
| Packaging/deploy | pip project, Docker, Docker Compose | Existing local and containerized run paths |
| CI | GitHub Actions | Existing pull request/main lint and test workflow |

Do not add AI, message queues, cache, frontend framework, ORM, cloud provider, or managed third-party integration in the MVP.

## Runtime architecture

One FastAPI process serves static assets, JSON endpoints, scan orchestration, and persistence. A scan is synchronous in the request lifecycle and stores the completed report in SQLite.

```text
Browser (HTML/CSS/JS)
  ├── GET / and /static/*
  └── JSON over same-origin HTTP
       └── FastAPI routes and Pydantic validation
            ├── Target validation and bounded scanner
            │    ├── Public HTTP/TLS requests
            │    └── Public DNS queries
            ├── Finding scoring
            └── SQLite repository
```

## Folder structure

```text
.
├── kavachscan/
│   ├── main.py          # app lifecycle, routes, request validation, rate limit
│   ├── checks.py        # target validation and passive HTTP/TLS/DNS checks
│   ├── scoring.py       # deterministic severity deductions and grade
│   ├── storage.py       # SQLite initialization and report persistence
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

- SQLite is accessed through the standard `sqlite3` module.
- Enable foreign-key enforcement on every connection.
- Use parameterized SQL and transactions; never build SQL from user input.
- Initialize schema at application startup using idempotent `CREATE TABLE/INDEX IF NOT EXISTS` statements.
- Schema changes require an explicit migration strategy before the first persistent public deployment. `CREATE IF NOT EXISTS` alone is not a migration system.
- The data model and retention limitations are specified in [DATABASE.md](DATABASE.md).

## Authentication and authorization

- MVP has no accounts, sessions, or authenticated owner verification.
- Scan authorization is a self-attested consent checkbox plus timestamp/disclosure version; it is not proof of ownership.
- Report read/export authorization is possession of a random UUID. Treat it as a secret bearer link and do not add it to logs or analytics.
- Before a real customer pilot, decide whether to keep bearer links, add expiration/revocation, or require authenticated access. Adding accounts is out of current scope until approved.

## API architecture

- Same-origin JSON API under `/api`.
- FastAPI/Pydantic handles input shape; application functions handle target safety and scan logic.
- Return stable JSON objects for successful reports and standard HTTP errors for invalid requests, rate limit, missing report, and scan failure.
- No cross-origin API is required; do not enable permissive CORS by default.
- See [API.md](API.md) for concrete endpoint contracts.

## External services and AI

- No third-party SaaS integration is required.
- Outbound requests are made to the user-authorized public host and DNS resolver for the specified checks.
- No AI processing is used or needed. Do not send target information or findings to an AI provider.
- Production hosting, DNS resolver, secret manager, and monitoring provider are unselected decisions. Choose them only when deployment scope and data-location requirements are known.

## Configuration

Use environment variables for data directory, request timeout, scan rate limit, and scanner user agent. Defaults are for development only. Do not load secrets from committed files. See existing [configuration reference](docs/CONFIGURATION.md); update it if configuration changes.

| Variable | Current purpose | Default |
| --- | --- | --- |
| `KAVACHSCAN_DATA_DIR` | SQLite data directory | `./data` |
| `KAVACHSCAN_MAX_SCANS_PER_HOUR` | Per-client process-local scan limit | `5` |
| `KAVACHSCAN_TIMEOUT_SECONDS` | Per-network-operation timeout | `8` |
| `KAVACHSCAN_USER_AGENT` | Scanner identification header | `KavachScan/0.1 (authorized passive checks)` |

## Error handling

- Reject invalid input with actionable 4xx responses.
- Use 429 for rate limit, 404 for missing/invalid report identifiers, and a generic 502 for safely failed target scans.
- Do not return exception text, DNS answers, internal addresses, or stack traces to the browser.
- If logging is added, redact target query strings, report UUIDs, IP addresses where not required, and all secrets. Do not log response bodies.
- Keep storage failure atomic: a report must not appear partially persisted.

## Security boundaries and known MVP limitations

- **SSRF/egress:** validate domain resolution and each redirect. Current code does not pin the validated address to the eventual connection; DNS rebinding and compromised resolver paths require network-level egress controls before public use.
- **Authorization:** consent is a self-attestation; no independent ownership proof.
- **Report disclosure:** UUID is a bearer secret; no expiry, revocation, or authentication.
- **Abuse limits:** in-memory per-process limiter resets on restart and does not coordinate multiple instances.
- **Availability:** scan work runs within a web request, with no queue or concurrency cap beyond request/rate limits.
- **Persistence:** local SQLite file; production backup, encryption, retention, deletion, and access controls are not yet implemented.
- **Health:** basic process health only; it does not test database or outbound dependencies.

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
