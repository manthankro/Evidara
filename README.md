# KavachScan

<p align="center">
  <img src="assets/kavachscan-logo-v2.svg" alt="KavachScan — the armor that sees" width="520">
</p>

<p align="center">
  <strong>Clear, practical website security guidance for India's small businesses.</strong><br>
  A permission-first snapshot of selected public website and email settings.
</p>

<p align="center">
  <a href="PRD.md">Product</a> ·
  <a href="DESIGN.md">Design</a> ·
  <a href="ARCHITECTURE.md">Architecture</a> ·
  <a href="API.md">API</a> ·
  <a href="docs/ROADMAP.md">Roadmap</a>
</p>

---

> **Project status — MVP foundation**<br>
> KavachScan runs locally and in Docker. This repository is not a deployed or independently audited production service. Customer demand, pricing, revenue, market size, and roadmap targets remain unvalidated hypotheses.

## At a glance

| 🛡️ Permission first | 🔎 Passive checks | 💬 Plain language | 🔐 Minimal storage |
| --- | --- | --- | --- |
| The requester must own the site or have explicit permission. | Checks selected public HTTP, TLS, and DNS signals only. | Findings explain what was observed and what to do next. | No target page bodies, passwords, or URL query strings are stored. |

KavachScan helps a business owner or authorized developer spot basic public configuration signals and decide what to review with the site's maintainer. It is designed to make a first security conversation easier—not to replace a security professional.

<details>
  <summary><strong>Contents</strong></summary>

- [What it checks](#what-it-checks)
- [Run it locally](#run-it-locally)
- [Configure it](#configure-it)
- [How a scan works](#how-a-scan-works)
- [Score and report](#score-and-report)
- [API](#api)
- [Project structure](#project-structure)
- [Development and verification](#development-and-verification)
- [Safety, privacy, and current limits](#safety-privacy-and-current-limits)
- [Product documents](#product-documents)
- [License](#license)
</details>

## What it checks

| Area | Signals checked | Important limitation |
| --- | --- | --- |
| Web response | HTTPS behavior, selected security headers, cookie flags, server/framework disclosure | Missing headers are configuration signals, not proof of a breach. |
| TLS | Public certificate handshake, validity and expiry, TLS 1.0/1.1 negotiation | A point-in-time handshake does not establish complete transport security. |
| Email and domain | SPF, DMARC, MX, a short list of common DKIM selectors, DNSSEC key signal | Custom selectors and resolver behavior can make results incomplete. |
| Page hints | Limited mixed-content string check, `security.txt`, basic technology hints | No broad crawling; hints are not confirmed vulnerabilities. |

The scan is bounded and read-only. It does not log in, submit exploit payloads, brute-force credentials, crawl a site, or inspect private pages. Findings may be incomplete or incorrect and should be verified by the site's maintainer.

## Run it locally

### Requirements

- Python 3.11 or newer
- Network access for a user-authorized target when you run a scan
- Docker and Docker Compose only for the container workflow

### Python

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
uvicorn kavachscan.main:app --reload --no-access-log
```

Open <http://127.0.0.1:8000>. Use a site you own or have explicit permission to assess. The app creates `data/kavachscan.db` by default.

### Docker

```bash
docker compose up --build
```

Open <http://127.0.0.1:8000>. Compose stores SQLite data in the named `kavachscan-data` volume. `docker compose down` removes the container but keeps the volume; `docker compose down --volumes` also removes the local database and reports.

## Configure it

The app reads these optional environment variables. It does not load `.env` files automatically. Defaults are for local development; they are not security or capacity commitments.

| Variable | Default | Purpose |
| --- | --- | --- |
| `KAVACHSCAN_DATA_DIR` | `./data` | Directory containing `kavachscan.db` |
| `KAVACHSCAN_MAX_SCANS_PER_HOUR` | `5` | Per-client hourly limit, held in process memory |
| `KAVACHSCAN_TIMEOUT_SECONDS` | `8` | Timeout for an individual network operation |
| `KAVACHSCAN_USER_AGENT` | `KavachScan/0.1 (authorized passive checks)` | Scanner identification sent with HTTP requests |

Example:

```bash
export KAVACHSCAN_DATA_DIR="./data"
export KAVACHSCAN_TIMEOUT_SECONDS="8"
uvicorn kavachscan.main:app --reload --no-access-log
```

## How a scan works

1. Read the scope and report-privacy notes on the landing page.
2. Enter a public website address. Scheme-less hostnames are interpreted as HTTPS.
3. Confirm that you own the site or have explicit permission and understand the scan limits.
4. KavachScan validates the URL and public DNS results, then performs a small number of timed, read-only checks.
5. Review the point-in-time report and share it with the site's maintainer only when appropriate.

URL credentials, query parameters, IP literals, unsupported schemes, nonstandard ports, and non-public destinations are rejected. Redirects are revalidated and cross-domain redirects are refused. The current implementation performs scans synchronously in the API request.

### Score and report

The score starts at 100 and deducts severity weights: **critical 15**, **high 8**, **medium 4**, **low 2**, and **informational 0**. It is clamped to 0–100. Grade bands are A (90–100), B (80–89), C (70–79), D (60–69), and F (below 60). This is a prioritization aid, not a security rating or certification.

Each finding includes its severity, confidence, title, explanation, suggested fix, and likely owner. A report can be retrieved by its UUID and downloaded as JSON or PDF. **Anyone with the report link can read it**, because the UUID is a bearer secret. Links expire after 90 days and expired reports are automatically deleted. The MVP has no login, early revocation, or user deletion interface. Downloaded copies do not expire.

## API

The full request/response and error contract is in [API.md](API.md). FastAPI's interactive OpenAPI page is at `/docs` while the application is running.

| Method and path | Purpose |
| --- | --- |
| `GET /` | Landing page and report interface |
| `GET /api/health` | Basic process response; does not test database or outbound network health |
| `POST /api/scans` | Validate consent and target, run a scan, persist it, return a report (`200 OK`) |
| `GET /api/scans/{scan_id}` | Retrieve a report using its UUID bearer link |
| `GET /api/scans/{scan_id}/export.json` | Download the report as JSON |
| `GET /api/scans/{scan_id}/export.pdf` | Download a locally generated PDF |
| `GET /docs` | Development OpenAPI UI |

Example request—use only for a site you are authorized to assess:

```json
{
  "url": "https://example.in",
  "consent": true
}
```

## Project structure

```text
.
├── assets/
│   └── kavachscan-logo-v2.svg  # Repository brand asset
├── kavachscan/
│   ├── main.py                 # FastAPI app, routes, request validation, rate limit
│   ├── checks.py               # Public target validation and HTTP/TLS/DNS checks
│   ├── scoring.py              # Severity deductions and grade bands
│   ├── storage.py              # SQLite schema setup and report persistence
│   └── static/                 # Landing/report UI, styles, browser behavior
├── tests/                      # API and scanner-safety tests
├── docs/                       # Investor, founder, privacy, and roadmap material
├── PRD.md                      # Product requirements and MVP scope
├── DESIGN.md                   # Visual and UX rules
├── ARCHITECTURE.md             # System design and trust boundaries
├── DATABASE.md                 # Data model and operations
├── API.md                      # HTTP contract
├── AGENTS.md                   # Coding-agent and contributor rules
└── IMPLEMENTATION_PLAN.md      # Ordered engineering phases
```

## Development and verification

Install the development dependencies with `pip install -e ".[dev]"`, then run:

```bash
ruff check .
pytest -q
```

Tests use local fixtures and mocks; do not point them at arbitrary third-party sites. GitHub Actions runs Ruff and pytest on pull requests and pushes to `main`.

Before changing code, read [AGENTS.md](AGENTS.md) and the relevant product/design/architecture/data/API documents. Keep implementation aligned with those files and update them when scope, API behavior, or data changes.

## Safety, privacy, and current limits

KavachScan is a local MVP foundation for controlled evaluation, not a public customer service or independently audited production scanner.

| Area | Current state | Before a customer pilot |
| --- | --- | --- |
| Target safety | HTTP and TLS connections are pinned to validated public DNS answers; redirects are revalidated. | Configure independent outbound network restrictions for deployment. |
| Authorization | Consent is a self-attestation; ownership is not verified. | Decide how to verify targets for paid, recurring, or higher-volume scans. |
| Report privacy | Anyone with the UUID can read and export for 90 days; no early revocation. | Choose bearer links, expiring links, or authenticated access. |
| Abuse control | Five scans per client IP per hour in a process-local in-memory limiter. | Define concurrency limits and durable/shared rate limits for the selected hosting setup. |
| Data operations | Local SQLite; 90-day expiry and automatic cleanup; no user deletion or verified backup/restore. | Approve retention/deletion policy and rehearse protected backups and recovery. |
| Operations | Basic process health endpoint; no production monitoring or alerts configured. | Select hosting, health checks, redacted logs, alerts, incident response, and rollback. |
| Legal/privacy | Founder-plan notes are not legal advice. | Ask qualified counsel to review privacy terms and applicable Indian requirements. |

No report is a penetration test, compliance assessment, legal opinion, or guarantee that a site is secure. Do not claim certification, compliance, uptime, traction, or production readiness without evidence and appropriate review.

Recurring monitoring, billing, WhatsApp, reseller/white-label tools, translated reports and compliance templates are roadmap candidates, not implemented features. Business goals and proposed prices in the founder plan are unvalidated hypotheses.

## Product documents

- [Investor overview](docs/INVESTOR_OVERVIEW.md)
- [Source-plan traceability](docs/SOURCE_PLAN.md)
- [Codex blueprint review](docs/BLUEPRINT_REVIEW.md)
- [Roadmap and phase gates](docs/ROADMAP.md)
- [Go-to-market validation playbook](docs/GO_TO_MARKET.md)
- [Privacy and security notes](docs/PRIVACY_SECURITY.md)
- [Configuration reference](docs/CONFIGURATION.md)
- [Founder workbook](docs/FOUNDER_WORKBOOK.md)
- [Security policy](SECURITY.md)

## Safe use and security reports

Only scan a website you own or have explicit written permission to assess. Do not place real customer domains, report links, credentials, or personal data in public issues. Report suspected vulnerabilities privately to the repository owner as described in [SECURITY.md](SECURITY.md).

## License

KavachScan is proprietary and all rights reserved. See [LICENSE](LICENSE).

## Command line and release scope

Run `python -m kavachscan.cli https://your-authorized-site.example --consent` for JSON on stdout without database persistence. The consent flag is mandatory; `--timeout` accepts 1–30 seconds per operation. CLI execution requires the same network access as web scans.

See [release plan](docs/RELEASE_PLAN.md) for the PDF crosswalk, implemented improvements, accuracy limits, and the remaining customer-product work.

For the latest launch verdict and evidence, read the [production audit](docs/PRODUCTION_AUDIT.md). Deployment checks, backup/restore, and monitoring guidance are in the [operations runbook](docs/OPERATIONS.md).
