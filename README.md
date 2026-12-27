<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="public/brand/logo-dark.svg">
    <img src="public/brand/logo-primary.svg" alt="Evidara" width="480">
  </picture>
</p>

<h1 align="center">Understand your website security. Fix what matters.</h1>

<p align="center">Consent-first, read-only website checks for small businesses in India.<br>Public signals, clear explanations, and practical next steps.</p>

<p align="center">
  <img alt="Python 3.11 or newer" src="https://img.shields.io/badge/Python-3.11%2B-101B2B?logo=python&amp;logoColor=white">
  <img alt="FastAPI backend" src="https://img.shields.io/badge/API-FastAPI-101B2B">
  <img alt="SQLite storage" src="https://img.shields.io/badge/Storage-SQLite-101B2B">
</p>

<p align="center"><a href="#quick-start">Quick start</a> · <a href="PROJECT_STATUS.md">Project status</a> · <a href="docs/SCANNER_METHODOLOGY.md">Methodology</a> · <a href="API.md">API</a> · <a href="docs/BRAND_GUIDELINES.md">Brand</a></p>

> **Working MVP for controlled evaluation.** Local Python and Docker workflows are tested. This is not a deployed or independently audited customer service. Read the [production audit](docs/PRODUCTION_AUDIT.md) before public use.

## See it running in two minutes

```bash
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\Activate.ps1
python -m pip install -e '.[dev]'
python demo.py                                       # then open http://127.0.0.1:8000
```

Demo mode shows the full interface with **sample findings**; nothing real is scanned. For real scans use `uvicorn evidara.main:app --no-access-log`.

## Why Evidara

A clinic, coaching institute, CA office, shop, agency, or independent website owner may rely on an outside developer without a security team of their own. Technical reports and limited budgets make it difficult to decide what to fix first.

Evidara turns selected public website and email settings into a plain-language snapshot: what was observed, how confident the check is, what to review, and who can help. *Evidara* comes from "evidence": every finding shows what was observed, how confident the check is, and how to verify it. Recurring monitoring is a future step, not a service running today.

## How it works

```mermaid
flowchart LR
    A[Enter a public website] --> B[Confirm ownership or permission]
    B --> C[Validate destination and redirects]
    C --> D[Read public HTTP, TLS and DNS signals]
    D --> E[Score observed findings]
    E --> F[Review explanations and next steps]
    F --> G[Share privately or export JSON / PDF]
```

Consent is a self-attestation, not verified ownership. Only assess sites you own or have explicit permission to check.

## Capabilities and status

| Area | Available today | Status / boundary |
| --- | --- | --- |
| Website security | Selected headers, cookie attributes, HTTP redirects and public page hints | **Implemented**; selected response only |
| TLS certificates | Trusted certificate verification, expiry observation, TLS 1.0/1.1 handshake probes | **Implemented**; one-off checks, no expiry monitoring |
| Email safeguards | SPF, DMARC, MX, common DKIM selector lookups, CAA, MTA-STS and TLS-RPT presence | **Partial**; basic policy analysis, not complete RFC validation |
| DNS and domain hygiene | Public A/AAAA validation, DNSKEY observation, security.txt presence and RFC 9116 contents (Contact/Expires) | **Partial**; no cryptographic DNSSEC validation or domain-expiry check |
| Scoring | Deterministic severity deductions and A/B/C/D/F grades | **Implemented**; prioritization, not certification |
| Reports | English explanations, confidence, fixes, suggested contact, filtering, JSON/PDF and print | **Implemented**; bearer links expire after 90 days |
| CLI | Consent-first JSON output without database persistence | **Implemented** |
| DPDP readiness | Educational guidance/checklist | **Planned; not implemented**; legal review required |
| Monitoring and alerts | Scheduled checks, change detection, email/WhatsApp | **Planned; not started in code** |
| Languages | Rule-based English, Hindi and Marathi priority summary; EN/HI/MR UI chrome | **Partial**; summaries and UI chrome implemented (needs native-speaker review), finding texts remain English |
| Commercial workflows | Billing, reseller tools, optional hardening services | **Planned; not implemented or offered by this repository** |

See [project status](PROJECT_STATUS.md) for launch gates and [release plan](docs/RELEASE_PLAN.md) for the founder-plan crosswalk.

## What the scanner checks

| Check group | Evidence inspected |
| --- | --- |
| HTTPS and headers | Redirect chain; HSTS presence/max-age; CSP presence; X-Frame-Options or CSP frame-ancestors; X-Content-Type-Options/nosniff; Referrer-Policy and Permissions-Policy presence |
| Cookies | Observable Set-Cookie attributes: Secure, HttpOnly, SameSite |
| TLS | Certificate verification and expiry; whether a legacy-protocol handshake succeeds |
| Email | SPF presence/multiplicity/+all, basic DMARC tags and enforcement mode, MX, nine common DKIM selectors, CAA presence, MTA-STS/TLS-RPT presence when MX exists |
| DNS and page hints | DNSKEY presence, selected insecure HTML resource references, WordPress hints, server/framework disclosure, bounded GET of /.well-known/security.txt with Contact/Expires validation |

A missing header is not proof of exploitation. Resolver and connection failures can produce incomplete results. A DKIM selector miss does not establish DKIM absence. Read the [methodology and false-positive limits](docs/SCANNER_METHODOLOGY.md).

### Scoring

Start at **100**, subtract the weights below, and clamp to **0–100**.

| Severity | Critical | High | Medium | Low | Informational |
| --- | --- | --- | --- | --- | --- |
| Deduction | 15 | 8 | 4 | 2 | 0 |

Grades: **A 90–100 · B 80–89 · C 70–79 · D 60–69 · F 0–59**. There is no E grade. Scores reflect observed findings only; unavailable checks are not passes. The browser marks recognized partial results with a provisional grade. A high score never guarantees security.

## Quick start

Requirements: **Python 3.11+**, Git, and appropriate network access when scanning an authorized target. No SaaS account or API key is required. Docker/Compose are optional.

```bash
git clone https://github.com/manthankro/Evidara.git
cd Evidara
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade 'pip>=26.2,<27'
python -m pip install -e '.[dev]'
uvicorn evidara.main:app --reload --no-access-log
```

On Windows, activate with `.venv\Scripts\Activate.ps1`. Open `http://127.0.0.1:8000` locally. FastAPI serves the frontend and API together; there is no separate frontend build or Node runtime requirement. SQLite initializes automatically at `./data/evidara.db`.

For container development:

```bash
docker compose up --build
```

The image includes `git` (required for code scans); build with `--build-arg INSTALL_BROWSER=1` to also install Playwright/Chromium for deep browser checks. Compose retains data in the named `evidara-data` volume. **`docker compose down --volumes` deletes that data.** For a distributable image, use `docker build -t evidara .`; for a wheel, use `python -m pip wheel --no-deps . --wheel-dir dist`. An image or wheel build is not a production deployment. Managed-proxy CA setup and deployment prerequisites are in the [operations runbook](docs/OPERATIONS.md).

### Configuration

All variables are optional for local use. The application **does not load .env files automatically**. [.env.example](.env.example) documents defaults; export values in your shell or set them through your deployment environment.

| Variable | Default | Purpose |
| --- | --- | --- |
| `EVIDARA_DATA_DIR` | `./data` | SQLite directory; use protected persistent storage in deployment |
| `EVIDARA_MAX_SCANS_PER_HOUR` | `5` | Per-client rolling-hour limit, in process memory |
| `EVIDARA_TIMEOUT_SECONDS` | `8` | Individual network-operation timeout, separate from the parent-enforced whole-scan deadline |
| `EVIDARA_USER_AGENT` | `Evidara/0.1 (authorized passive checks)` | Outbound HTTP scanner identification |
| `EVIDARA_CODE_SCAN_DEADLINE_SECONDS` | `120` | Repository code-scan deadline (30–300) |
| `EVIDARA_ENABLE_DOCS` | `true` locally, `0` in Docker | Serve `/docs`, `/redoc`, OpenAPI |
| `EVIDARA_TRUSTED_PROXIES` | _(unset)_ | IPs/CIDRs of trusted reverse proxies; only their `X-Forwarded-For` is honoured for rate limiting |

All values are validated at startup and on `/api/ready`; invalid values (including a too-short verify/unlock secret) fail fast instead of silently disabling features.

The service allows two simultaneous scans per process. Limits reset on restart and do not coordinate across replicas. [Configuration details](docs/CONFIGURATION.md).

### Verify locally

```bash
ruff check .
pytest -q
python -m pip check
```

Tests use fixtures and mocks, not arbitrary public targets. Optional browser QA requires Playwright and Chromium: with the local server running, run `python tests/browser_smoke.py --base-url http://127.0.0.1:8000`. See the [audit evidence](docs/PRODUCTION_AUDIT.md) for checks actually run and remaining manual verification. No dedicated type-checker is configured.

CLI syntax: `python -m evidara.cli YOUR_AUTHORIZED_URL --consent`. Use `--help` for options; this executes real checks and requires authorization.

## Architecture

```mermaid
flowchart TD
    UI[Browser: static HTML / CSS / JavaScript] --> API[FastAPI: consent, validation and limits]
    API --> Scanner[Disposable scanner process with deadline]
    Scanner --> Web[HTTPX / httpcore: validated IP pinning]
    Scanner --> TLS[Python ssl / socket: public TLS]
    Scanner --> DNS[dnspython: bounded DNS lookups]
    Scanner --> Score[Deterministic scoring]
    Score --> Store[SQLite: reports, findings and consent metadata]
    Store --> Report[UUID report / JSON / local ReportLab PDF]
    Report --> UI
```

Current stack: Python, FastAPI/Pydantic, Uvicorn, HTTPX/httpcore, dnspython, SQLite, ReportLab, static HTML/CSS/JavaScript, pytest, Ruff, Docker and GitHub Actions. No Next.js, Supabase, queue, LLM, or notification service is installed. [Canonical architecture](ARCHITECTURE.md) · [Database](DATABASE.md).

| Endpoint | Purpose |
| --- | --- |
| `GET /api/health` | Process liveness |
| `GET /api/ready` | SQLite table readability; not write/network/backup health |
| `POST /api/scans` | Strict consent, target validation, one-off scan and persistence |
| `GET /api/scans/{scan_id}` | Unexpired bearer report |
| `GET /api/scans/{scan_id}/export.json` | JSON download |
| `GET /api/scans/{scan_id}/export.pdf` | Locally generated English PDF |
| `POST /api/scans/async` | Queue a website scan (202 + job id); poll the job endpoint |
| `GET /api/scan-jobs/{job_id}` | Async job status and resulting report id |
| `DELETE /api/scans/{scan_id}` | Delete a report early (unlock cookie required when the paid tier is on) |
| `GET /metrics` | Value-free Prometheus counters for operators (trusted networks only) |

[Full API contract](API.md); development OpenAPI UI is at `/docs` when running.

## Repository map

```text
evidara/       API, scanner, scoring, SQLite, CLI, PDF renderer and static UI
tests/           Deterministic unit/integration tests and optional browser smoke
public/brand/    Vector logo family and social-preview artwork
docs/            Methodology, brand, operations, audit and product planning
assets/          Preserved earlier brand asset
.github/         Lint, test and installed-wheel CI workflow
```

[PRD.md](PRD.md), [DESIGN.md](DESIGN.md), [ARCHITECTURE.md](ARCHITECTURE.md), [DATABASE.md](DATABASE.md), [API.md](API.md) and [AGENTS.md](AGENTS.md) define the product and engineering boundaries.

## Security, privacy and limits

- **Permission first:** explicit consent is required before scanning. No login attempts, exploit payloads, brute force, broad crawling, or private-page access.
- **Destination safety:** reject IP literals, URL credentials/query strings, unsupported ports/schemes and non-public addresses. Validate A/AAAA results; pin HTTP/TLS connections to validated public IPs. Revalidate redirects, refuse cross-domain redirects (the common `www.` ↔ apex canonical pair is allowed and re-pinned) and HTTPS downgrades; redirect query strings are stripped rather than failing the scan. Infrastructure egress isolation remains a launch gate.
- **Bounded work:** a response-size cap, per-operation timeouts, transfer checks, address-retry budgets and per-process rate/capacity limits. The parent process now additionally enforces a whole-scan deadline; fleet-wide abuse protection remains external.
- **Minimal persistence:** store report metadata, consent time/disclosure version, findings and scores. Do not store passwords, target bodies, cookies, raw headers or request IPs. No third-party AI processing.
- **Private by link secrecy:** anyone holding a report UUID can read/export it for 90 days. Reports then expire and are purged. No authenticated account or early revocation exists. Downloaded files and operator backups do not automatically expire.
- **Operational care:** access logs are disabled in documented startup commands; keep report IDs and customer targets out of proxy logs and public issues. Stored consent metadata is not a comprehensive audit-log service. Configure encrypted storage/backups, alerts and recovery before a pilot.

A passive snapshot cannot find every vulnerability or reveal a site's internal security posture. DNSSEC key observation is not DNSSEC validation, common-selector searches are incomplete, and limited HTML inspection misses dynamic resources. No overall precision percentage has been established.

**DPDP disclaimer:** the intended readiness guidance is general education, not legal advice or certification. The current application has no DPDP checklist or compliance assessment. Any future material requires qualified legal review.

## Roadmap

| Phase | Direction | Current status |
| --- | --- | --- |
| 0 | Customer validation | Founder interviews and willingness-to-pay evidence not established here |
| 1 | Scanner MVP | Working local foundation; public-pilot gates remain |
| 2 | First paying customers | Planned; no verified customer/revenue claims |
| 3 | Monitoring and product fit | Scheduled scans, alerts and language support planned |
| 4 | Reseller and regional growth | Planned; no reseller portal implemented |
| 5 | Expansion | Future direction, not a delivery commitment |

[Detailed roadmap](docs/ROADMAP.md) · [Release plan](docs/RELEASE_PLAN.md) · [Production audit](docs/PRODUCTION_AUDIT.md) · [Changelog](CHANGELOG.md).

## Contributing, license and contact

Read [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) before proposing changes. Use synthetic fixtures and include relevant tests; report security issues privately according to [SECURITY.md](SECURITY.md).

Evidara is **proprietary; all rights reserved**. The existing [LICENSE](LICENSE) does not grant an open-source license. No licensing change is made by this presentation update.

Project: [manthankro/Evidara](https://github.com/manthankro/Evidara) · Maintainer profile: [manthankro](https://github.com/manthankro). No support email or public deployment is advertised without a verified destination.

## Whole-scan execution budget

`EVIDARA_SCAN_DEADLINE_SECONDS` defaults to `90` (finite 5–180 seconds). API/CLI execute DNS validation and all checks in a disposable process terminated at that wall-clock deadline; API timeout returns 504 and stores no report. The per-operation `EVIDARA_TIMEOUT_SECONDS` remains separate (finite 1–30 seconds). Actual mutation bodies are limited to 8 KiB before parsing (413), even when streamed or falsely declared. Startup/host/proxy resource and independent egress controls are still required. See [reliability evidence](docs/RELIABILITY_PASS.md).

## Secret check and booking

The scanner reads the returned HTML and up to 8 same-host HTTPS scripts (1 MiB each) for likely secret formats. Matched values are not stored or tested. Third-party scripts are not read, and no match does not mean no secrets. Set `EVIDARA_BOOKING_EMAIL` to show a booking button on reports.

Deep checks (`.env`, `.git`, source maps, CORS) run only when the owner proves control through a DNS TXT record or a well-known file. Set `EVIDARA_VERIFY_SECRET` (16+ characters) to enable them. They are fixed read-only requests to the same site; contents are never stored.

## Code scan and browser checks

`POST /api/code-scans` clones a public GitHub repo temporarily (shallow, size-capped) and checks for committed `.env` files, likely secrets, risky code patterns (SQL built by joining text, `eval`, unsafe HTML insertion, disabled TLS checks, debug mode, wildcard CORS) and known vulnerable npm, PyPI, RubyGems, crates.io, Go and Maven packages through the OSV database. Findings cite file and line, never the matched value. It cannot find access-control or business-logic flaws. Ownership-verified deep scans also load the page once in a Playwright browser (read-only: no clicks, forms or logins) to list endpoints and report repeated-request loops, server errors, slow calls, console errors and sensitive-looking fields returned to an anonymous visitor. Install with `pip install -e '.[browser]' && playwright install chromium` (or build Docker with `INSTALL_BROWSER=1`); without it the report says the browser checks did not run. Browser collection pins the target host in Chromium and re-validates other hosts per request, but run the scanner on a host with egress isolation for defense in depth.

## Priority summary

Every report includes an `analysis` block (computed on read, not stored): risk level, an English, Hindi and Marathi summary, the top five fixes ranked by severity, confidence and urgency, who to contact, and what could not be checked. It is rule-based; no AI model or API is used. The Hindi and Marathi texts should be reviewed by native speakers before customer use.

## Free and paid report view

Set `EVIDARA_UNLOCK_SECRET` (16+ characters) to turn on the paid tier. Without it every report is shown in full.

- **Free view:** score, grade, priority summary, the top 3 issues in full, and all informational context. Other findings show only a title and severity. JSON and PDF downloads are refused (HTTP 402).
- **Paid view:** after you receive payment (UPI, transfer or invoice), run `python -m evidara.unlock REPORT_ID` and send the customer the code. They enter it on the report page, which then shows everything and enables downloads.
- The code is derived from the report ID and your secret, so nothing extra is stored. Changing the secret invalidates all issued codes. Wrong guesses are limited to 30 per hour per client. Entering a code posts it to `POST /api/scans/{id}/unlock`, which sets an HttpOnly report-scoped cookie — the code no longer needs to travel in download URLs.
- The customer sends you the report ID by email so you can issue the code. Treat it as confidential. Anyone with a report's code can unlock that report.
