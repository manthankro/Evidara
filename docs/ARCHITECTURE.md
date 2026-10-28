# Architecture

## Current deployment

One FastAPI process serves a responsive UI, JSON API, scanner, and SQLite persistence. This keeps setup simple for a founder MVP.

## Request flow

1. Client submits a URL and affirmative consent.
2. API normalizes the URL and validates its host.
3. Host DNS answers are checked for non-public addresses.
4. Scanner performs bounded HTTP/TLS and DNS checks.
5. Findings receive severity, confidence, explanation, remediation, and owner.
6. Score and grade are calculated; consent and result metadata are stored.
7. Client receives a report identifier and loads the report.

## Components

- kavachscan/main.py: app setup, routes, input/output models, rate limit.
- kavachscan/checks.py: target safety validation and read-only HTTP, TLS (including legacy handshake checks), and DNS checks.
- kavachscan/scoring.py: severity deductions and grades.
- kavachscan/storage.py: SQLite schema and CRUD.
- kavachscan/static/: landing and report experience.

## Data model

- scans: ID, normalized URL, domain, creation time, consent time, disclosure version, score, grade, elapsed time.
- findings: scan ID, check ID, severity, title, explanation, remediation, owner, confidence.

No target page body, password, query parameters, or authentication material is stored. The scanner reads limited response metadata and HTML hints in memory. Reports use unguessable UUID URLs; anyone with a URL can view the report, so production requires authentication and access controls.

## Safety boundaries

- Public HTTP(S) only; reject IP addresses and DNS results that are private, local, reserved, or otherwise non-global.
- Redirects are not followed automatically; each destination is checked before a request.
- Requests have timeouts and an hourly in-memory rate limit.
- Only a small set of public paths and DNS record types are queried.
- No exploit payloads, login attempts, brute force, or crawling.
- DNS is revalidated before requests. DNS rebinding and network-level egress controls still need production hardening.

## Production evolution

Before real customer onboarding: move to PostgreSQL; add authentication, tenant isolation, encrypted backups, retention/deletion controls, managed secrets, outbound egress policy, a worker queue, alerting, structured audit logs, monitoring, incident response, and independent security review. Review any provider's current terms, region, and security setup before adoption.

## Threat model

| Threat | MVP control | Remaining work |
| --- | --- | --- |
| SSRF to local services | Public-address and redirect validation | Pin DNS at connection layer; production egress firewall |
| Unauthorized scanning | Consent disclosure and timestamp | Verify ownership for paid/recurring scans |
| Resource exhaustion | Timeout and in-memory rate limit | Distributed queue and durable rate limiting |
| Report disclosure | UUID report ID | Authentication, expiry, and deletion |
| Sensitive data retention | Findings and metadata only | Retention automation and encryption policy |
| False positives | Confidence labels and limitations | Validate on owned fixtures and collect feedback |
| Secret leakage | No secrets in app config | Secret scanning and managed vault |

## Request sequence

    Owner → UI: enter site and confirm authority
    UI → API: submit scan request
    API → API: validate URL and public target
    API → Scanner: run bounded checks
    Scanner → DNS: query public records
    Scanner → API: return findings
    API → SQLite: store consent and report metadata
    API → UI: return report
