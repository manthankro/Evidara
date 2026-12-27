# Evidara API Specification

**Status:** MVP HTTP contract source of truth  
**Base path:** same-origin `/api`  
**Format:** JSON, except static pages and PDF download
**Last reviewed:** 2026-12-27

## 1. Conventions

- API is served by the same FastAPI application and origin as the browser UI.
- Successful API objects use JSON with `Content-Type: application/json`.
- The MVP has no API key, login, cookie session, or user account. Creating a scan requires a consent declaration; report retrieval requires the UUID bearer link.
- Do not enable permissive CORS; cross-origin clients are not an MVP requirement.
- `GET /docs` and OpenAPI schemas are developer surfaces. Review whether they should be disabled or access restricted before public production.

## 2. Endpoints

### `GET /api/health`

Returns basic process status. It does not confirm database write ability or outbound scan availability.

**200 response**

```json
{"status":"ok","service":"evidara"}
```

### `GET /api/ready`

Returns `200 {"status":"ready","service":"evidara"}` when both required SQLite tables are readable. Returns safe JSON 503 if storage is unavailable. Responses use `Cache-Control: no-store`. This checks neither database writes/free disk space nor outbound scanning, backups, or alert delivery. `/api/health` remains process liveness.

### `POST /api/scans`

Create and persist a one-off scan.

**Request**

```json
{
  "url": "https://example.in",
  "consent": true
}
```

| Field | Type | Rules |
| --- | --- | --- |
| `url` | string | Required; 3–2,048 characters. HTTP/HTTPS only; public hostname; no URL credentials, query parameters, IP literal, or nonstandard port. A scheme-less domain is interpreted as HTTPS by the current implementation. |
| `consent` | boolean | Required and must be `true`; represents self-attestation that the caller owns the site or has explicit permission and understands scan limits. |

The service applies the per-client hourly limiter before target scanning. It validates DNS resolution and redirect destinations and rejects cross-domain redirects. Checks are passive and bounded.

**Success status:** `200 OK` in the current implementation.

**200 response**

```json
{
  "id": "00000000-0000-4000-8000-000000000000",
  "url": "https://example.in",
  "domain": "example.in",
  "created_at": "2026-10-28T12:00:00+00:00",
  "consented_at": "2026-10-28T12:00:00+00:00",
  "disclosure_version": "2026-10-28-v1",
  "score": 92,
  "grade": "A",
  "elapsed_ms": 840,
  "findings": [
    {
      "check_id": "header_content-security-policy",
      "severity": "medium",
      "title": "No Content Security Policy was found",
      "explanation": "This response did not include a common browser protection header.",
      "fix": "Ask the developer to define a Content Security Policy that fits the site.",
      "owner": "Website developer",
      "confidence": "high"
    }
  ]
}
```

Score weights: critical 15, high 8, medium 4, low 2, info 0; score is clamped to 0–100. Grades: A ≥90, B ≥80, C ≥70, D ≥60, otherwise F. Results are signals and not proof of exploitability or compliance.

**Errors**

| Status | Meaning |
| --- | --- |
| `400` | Consent is not `true` |
| `422` | Invalid request fields, invalid URL, or unsafe/non-public destination |
| `429` | Per-client hourly scan limit reached |
| `402` | Report is locked; unlock cookie/code required for downloads |
| `403` | Ownership proof missing for a deep scan |
| `502` | Scan could not complete safely; internal exception detail is not returned |
| `503` | Capacity busy, storage unavailable, or server configuration invalid |
| `504` | Whole-scan deadline exceeded; no report was saved |

FastAPI request validation errors use its standard 422 JSON validation body. Application errors use `{"detail":"..."}`. Clients should not rely on exact prose for branching.

### `POST /api/scans/async`

Queues the same website scan as `POST /api/scans` (identical consent, rate-limit and capacity rules; a full queue refunds the rate token and returns 503).

**202 response:** `{"job_id": "...", "status": "queued"}`. Poll the job endpoint; on `done`, fetch the report with `GET /api/scans/{report_id}`.

### `GET /api/scan-jobs/{job_id}`

**200 response:** `{"job_id", "status": "queued|running|done|failed", "report_id", "error"}`. Job state is process-local. Unknown jobs return 404. Failed jobs carry a generic user-facing error only.

### `DELETE /api/scans/{scan_id}`

Deletes a report early. When the paid tier is enabled, a valid unlock cookie is required (402 otherwise). Rate-limited to 30 attempts per hour per client.

**204** on success; 404 when the report is unknown, expired, or already deleted.

## GET /metrics

Prometheus-style value-free counters: `evidara_scans_total`, `evidara_scans_failed`, `evidara_code_scans_total`, `evidara_code_scans_failed`, `evidara_jobs_total`, `evidara_unlock_success`, `evidara_unlock_failed`, `evidara_deletions_total`. Scrape only from trusted networks. Every response also carries an `X-Request-ID` header (a well-formed client value is echoed, otherwise one is generated); failure logs include it.

### `GET /api/scans/{scan_id}`

Retrieve a report. `scan_id` must be a UUID string. Possession of the UUID grants access; no user identity is checked.

**200 response:** same shape as `POST /api/scans` success.

**404 response** for malformed or unknown UUID:

```json
{"detail":"Report not found."}
```

### `GET /api/scans/{scan_id}/export.json`

Download the same report JSON. Response includes an attachment filename `evidara-{scan_id}.json`. It uses the same UUID bearer-link access rule and 404 behavior as report retrieval.

## 3. Pagination and filtering

No report listing, search, pagination, or filtering endpoint exists in MVP.

## 4. External services, webhooks, and AI

- No commercial external API is integrated.
- Scanner makes bounded outbound requests to the authorized public target and uses DNS resolution for public records.
- No webhook, payment, email, WhatsApp, analytics, or AI endpoint exists.
- Do not add an integration without an approved product requirement, provider review, configuration/secret plan, and failure behavior.

## 5. Rate limiting and resource bounds

- `POST /api/scans` default limit: five scans per observed client IP per rolling hour.
- Current implementation stores counters in process memory; counts reset on restart and are not shared across replicas.
- Network-operation timeout default: eight seconds, configurable by environment.
- HTTP response body inspection is capped; redirects are limited and revalidated. Target HTTP/TLS TCP connections are pinned to that request's validated public DNS addresses while hostname-based TLS verification remains enabled. DNS lookups have bounded resolver lifetimes.
- Invalid attempts may consume rate-limit allowance because the current limiter runs before target validation.
- Do not expose a multi-instance public service until durable rate limiting, concurrency caps, and egress controls are designed.

## 6. Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `EVIDARA_DATA_DIR` | `./data` | SQLite directory |
| `EVIDARA_MAX_SCANS_PER_HOUR` | `5` | Per-client process-local scan limit |
| `EVIDARA_TIMEOUT_SECONDS` | `8` | Per-network-operation timeout |
| `EVIDARA_USER_AGENT` | `Evidara/0.1 (authorized passive checks)` | Scanner identification |
| `EVIDARA_CODE_SCAN_DEADLINE_SECONDS` | `120` | Repository code-scan child deadline (30-300) |
| `EVIDARA_ENABLE_DOCS` | `true` local / `false` in Docker | Serve `/docs`, `/redoc`, OpenAPI |
| `EVIDARA_TRUSTED_PROXIES` | _(unset)_ | Comma-separated proxy IPs/CIDRs; only their `X-Forwarded-For` is honoured for rate limiting |
| `EVIDARA_VERIFY_SECRET` | _(unset)_ | Enables ownership-verified deep checks (16+ chars if set) |
| `EVIDARA_UNLOCK_SECRET` | _(unset)_ | Enables paid report lock (16+ chars if set) |

No secret is required for basic scans. Values are read from the process environment (no automatic `.env` loading) and validated at startup/readiness in `evidara/config.py`; invalid values fail fast.

## 7. Privacy and failure behavior

- Do not send URL query strings; current validation rejects them to avoid private URL data.
- Do not store target page bodies, passwords, or authentication headers.
- Treat `scan_id` as a secret. Avoid logging it, adding analytics, or embedding it in third-party resources.
- Do not return stack traces, internal IP addresses, DNS answers, or unredacted exception messages to callers.
- Network and DNS failures may produce partial findings or a generic 502, depending on whether the overall scan can complete.
- A 404 intentionally does not distinguish malformed IDs from unknown reports.

## 8. Versioning

There is no version prefix beyond `/api` in MVP. Preserve existing response fields where possible. Any breaking contract change requires updating this document, UI, tests, and OpenAPI output together. Add an explicit version prefix only when a real compatibility need appears.

## Release additions (2026-10-30)

Consent requires an actual JSON boolean `true`; string and numeric coercion are rejected with 422. Report responses include derived ISO-8601 UTC `expires_at` (90 days after creation). Expired and nonexistent reports return the same 404 for reads and exports. Reports can also be deleted early with `DELETE /api/scans/{id}` (see above). `GET /api/scans/{scan_id}/export.pdf` downloads an English PDF with `application/pdf` and an attachment filename. No report data is sent to a PDF provider. JSON and PDF downloads can outlive link expiry.

All scan API responses carry `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. A 429 scan limit response includes `Retry-After: 3600`. The process-local limiter prunes old clients, serializes updates, and caps active client buckets at 10,000 (503 when capacity is exhausted).

Findings distinguish resolver failures (`dns_lookup_incomplete`, informational) from absent records. TLS connectivity failures are informational `tls`; a trusted verifier rejecting a certificate produces high-severity `tls_certificate_invalid`. A score reflects observed findings only; incomplete checks are not passes. Basic DMARC syntax/enforcement checks do not constitute complete SPF/DMARC validation.

## Failure handling audit (2026-10-31)

Report creation, async job creation, retrieval, deletion, and both exports translate SQLite/filesystem unavailability into generic JSON 503 responses. Error responses retain report privacy headers. Malformed URL parser messages do not echo submitted port text. JSON attachment filenames use the canonical stored UUID.

At most two scans execute concurrently in a process. Excess submissions return 503 with `Retry-After: 5` before outbound work; attempts still consume the per-client allowance. This cap is not shared across instances. HTTP transport failures produce informational partial findings and do not reduce the score as a confirmed website defect.

## Whole-scan execution budget

`EVIDARA_SCAN_DEADLINE_SECONDS` defaults to `90` (finite 5–180 seconds). API/CLI execute DNS validation and all checks in a disposable process terminated at that wall-clock deadline; API timeout returns 504 and stores no report. The per-operation `EVIDARA_TIMEOUT_SECONDS` remains separate (finite 1–30 seconds). Actual mutation bodies are limited to 8 KiB before parsing (413), even when streamed or falsely declared. Startup/host/proxy resource and independent egress controls are still required. See [reliability evidence](docs/RELIABILITY_PASS.md).

## GET /api/config

Returns `{"booking_email": string | null}` from `EVIDARA_BOOKING_EMAIL`.

## POST /api/verification

Body as for `/api/scans`. Returns DNS and file ownership-proof instructions with `Cache-Control: no-store`. `POST /api/scans` also accepts `deep: true`; a missing proof returns 403 and whole-scan deadline timeout returns 504.

## POST /api/code-scans

Body `{"repo_url": "https://github.com/owner/repo", "consent": true}`. Returns a report in the same shape as `/api/scans` with `Cache-Control: no-store`; `domain` is `github.com/owner/repo` and `url` is canonicalized to `https://github.com/owner/repo`. Clones the public GitHub repository temporarily and sends pinned package names/versions to `https://api.osv.dev/v1/querybatch` for advisory lookup. Private or oversized repositories return 422. Large scans can take over a minute; prefer the async variant below.

### `POST /api/scans/{scan_id}/fix-pack`

For GitHub code-scan reports only. Re-clones the public repo into a temporary directory, applies templated auto-fixes to the copy (never the original), re-scans to verify, and returns `{"patch", "applied[]", "verified", "score_before", "score_after", "remaining_auto", "truncated"}`. The patch is a unified diff for `git apply`. Gated by the same unlock rules as exports (402 when the paid tier is on and locked), rate-limited to 10/hour per client, and counted in `evidara_fixpacks_total`. Website reports return 422.

### `POST /api/scans/{scan_id}/fix-pack/pr`

Requires the Evidara GitHub App (`EVIDARA_GITHUB_APP_ID` + `EVIDARA_GITHUB_APP_PRIVATE_KEY`) installed on the repository; returns 503 when unconfigured. Body `{"installation_id": "12345", "consent": true}`. Generates the verified fix pack, commits each changed file to a new `evidara/fixes-*` branch, and opens a pull request — never pushes to the default branch. Returns `{"pr_url", "branch", "files_changed", "score_before", "score_after"}`.

### Recurring monitors

`POST /api/monitors` (`{"target", "kind"?: "code"|"website", "consent": true, "webhook_url"?}`) — consent-based recurring scans with a one-time manage token. `GET`/`DELETE /api/monitors/{id}?token=` read or deactivate. Score-drop webhooks fire on score regression (public https URLs only).

### `POST /api/code-scans/async`

Queues the same repository scan (identical consent, rate-limit and capacity rules). **202 response:** `{"job_id": "...", "status": "queued"}`. Poll `GET /api/scan-jobs/{job_id}`; on `done`, fetch the report with `GET /api/scans/{report_id}`.

## Report language (`lang`)

Scan requests accept an optional `"lang": "en" | "hi" | "mr"` (default `en`), and report reads/exports accept `?lang=hi|mr`. For Hindi/Marathi, finding titles, explanations and fixes — plus the analyst `fix_first` titles — are returned translated, with evidence details (file lists, counts, package and cipher names) preserved. Reports are stored in English; translation happens on read, so the same report link works in all three languages. Locked findings stay locked in every language.

## Report `analysis` field

All report responses add `analysis`: `risk_level`, `headline_en/hi`, `summary_en/hi`, `fix_first[]`, `by_owner`, `coverage{complete,notes}`, `limits`. Derived on read; no schema change.

## Paid tier

When `EVIDARA_UNLOCK_SECRET` is set, report responses include `locked`, and locked ones also `locked_count`, `free_issue_count` and per-finding `locked`. Preferred unlock flow: `POST /api/scans/{id}/unlock` with `{"code": "..."}` exchanges the code for an HttpOnly, report-scoped cookie (subsequent reads/downloads need no secret in the URL; wrong codes return 402 and are rate-limited). `GET /api/scans/{id}?unlock=CODE` remains supported for compatibility and also returns the full report for a valid code (`unlock_invalid: true` on a wrong one). `export.json` and `export.pdf` accept the cookie or `?unlock=CODE` and return 402 otherwise.

All report responses also carry a server-computed top-level `partial` boolean (true when any selected check could not complete) plus `analysis.coverage.partial` with the same value, so clients need not duplicate the incomplete-check list.
