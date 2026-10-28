# KavachScan

**Plain-language website security checks for small businesses in India.**

KavachScan is an early product built from the supplied master plan. It gives a business owner a consent-based, passive snapshot of selected public web and email security signals, then explains practical next steps. This MVP is not a certification, penetration test, legal opinion, or guarantee of security.

> **Status:** runnable MVP foundation. Checks include web security headers, TLS certificate expiry and legacy protocol negotiation, SPF, DMARC, MX, common DKIM selectors, a DNSSEC signal, mixed-content hints, security.txt, and basic technology exposure. Monitoring, billing, WhatsApp, reseller tools, localized reports, and PDF export remain roadmap work.

## Run locally

Requires Python 3.11 or newer.

    python -m venv .venv
    source .venv/bin/activate
    pip install -e ".[dev]"
    uvicorn kavachscan.main:app --reload

Open http://127.0.0.1:8000. Confirm scan permission and use only a site you own or are authorized to assess. Reports and consent metadata are stored in SQLite at data/kavachscan.db. The app does not store passwords or target page bodies.

Docker is also supported with docker compose up --build.

## What the MVP does

- Requires affirmative consent and records its time with the report.
- Accepts public HTTP/HTTPS targets and rejects private, loopback, link-local, reserved, multicast, and non-global addresses.
- Makes a small number of read-only requests with timeouts, a scanner user agent, redirect checks, and a per-client rate limit.
- Checks common headers and cookie flags, HTTPS behavior, TLS certificate validity and expiry, legacy TLS negotiation, SPF, DMARC, MX, common DKIM selectors, a DNSSEC signal, mixed content hints, security.txt, and technology disclosures.
- Scores from 100 using severity deductions: critical 15, high 8, medium 4, low 2. The score is clamped to 0–100.
- Gives each finding a plain-language explanation, fix, likely owner, and confidence.

## Product principles

1. Scan only sites the requester owns or has explicit permission to assess.
2. Keep checks passive. No logins, exploit payloads, brute force, or private page access.
3. Store minimal data: consent record, scan metadata, and findings.
4. Treat findings as signals, not proof of exploitability or compliance.
5. Validate the customer and willingness to pay before investing in scale.

## Architecture

    Browser UI → FastAPI app → passive HTTP/TLS/DNS checks
                         └── SQLite report store

The MVP is one deployable service. The code is organized so checks and storage can later move behind a queue and PostgreSQL.

## Materials

- Investor overview: docs/INVESTOR_OVERVIEW.md
- Product requirements: PRD.md
- UX and design system: DESIGN.md
- Architecture and threat model: ARCHITECTURE.md
- Database model and operations: DATABASE.md
- HTTP API contract: API.md
- Coding agent rules: AGENTS.md
- Ordered implementation plan: IMPLEMENTATION_PLAN.md
- Gated roadmap: docs/ROADMAP.md
- Validation and sales playbook: docs/GO_TO_MARKET.md
- Privacy and security notes: docs/PRIVACY_SECURITY.md
- Configuration: docs/CONFIGURATION.md
- Founder workbook: docs/FOUNDER_WORKBOOK.md
- Source plan interpretation: docs/SOURCE_PLAN.md

## API

- GET /api/health — service health.
- POST /api/scans — create a scan; request must include consent: true.
- GET /api/scans/{scan_id} — retrieve a report.
- GET /api/scans/{scan_id}/export.json — download report data.
- GET /docs — interactive API documentation.

## Legal and security

Review SECURITY.md before use. Obtain permission, keep reports private, and verify current Indian legal and tax obligations with qualified professionals. The DPDP references in the plan are not legal conclusions. No scan result establishes compliance.

## License

Proprietary and all rights reserved; see LICENSE.
