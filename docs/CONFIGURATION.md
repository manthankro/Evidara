# Configuration

Environment variables are optional for local development.

| Variable | Default | Purpose |
| --- | --- | --- |
| EVIDARA_DATA_DIR | ./data | Directory for SQLite storage |
| EVIDARA_MAX_SCANS_PER_HOUR | 5 | Per-client in-memory scan limit |
| EVIDARA_TIMEOUT_SECONDS | 8 | Per-request scanner timeout |
| EVIDARA_USER_AGENT | Evidara/0.1 (authorized passive checks) | Scanner identification string |

The app does not load an .env file automatically. Export variables in your shell or deployment environment. Set the scanner user agent to an operational contact before public deployment. All values are validated at startup and on `/api/ready` (`evidara/config.py`); invalid values fail fast instead of failing per-request.

## Whole-scan execution budget

`EVIDARA_SCAN_DEADLINE_SECONDS` defaults to `90` (finite 5–180 seconds). API/CLI execute DNS validation and all checks in a disposable process terminated at that wall-clock deadline; API timeout returns 504 and stores no report. The per-operation `EVIDARA_TIMEOUT_SECONDS` remains separate (finite 1–30 seconds). Actual mutation bodies are limited to 8 KiB before parsing (413), even when streamed or falsely declared. Startup/host/proxy resource and independent egress controls are still required. See [reliability evidence](RELIABILITY_PASS.md).

## Code scans and docs exposure

| Variable | Purpose |
| --- | --- |
| `EVIDARA_CODE_SCAN_DEADLINE_SECONDS` | Repository code-scan child deadline (30-300, default 120) |
| `EVIDARA_ENABLE_DOCS` | Serve `/docs`, `/redoc`, OpenAPI (default true; Docker image defaults to 0) |
| `EVIDARA_TRUSTED_PROXIES` | Comma-separated IPs/CIDRs of trusted reverse proxies; only their `X-Forwarded-For` is honoured for per-client rate limiting |

## Browser scan

| Variable | Purpose |
| --- | --- |
| `EVIDARA_CHROMIUM_PATH` | Use this Chromium instead of the one Playwright manages (useful in Docker) |
| `EVIDARA_BROWSER_ARGS` | Extra Chromium flags, for example `--no-sandbox` when running as root in a container |

Prove it works on your server with `python tests/browser_scan_smoke.py`.

## Optional features

| Variable | Purpose |
| --- | --- |
| `EVIDARA_BOOKING_EMAIL` | Valid email address shown on the booking button in reports |
| `EVIDARA_VERIFY_SECRET` | Secret (16+ characters) enabling ownership verification and deep checks |
| `EVIDARA_UNLOCK_SECRET` | Secret (16+ characters) enabling the free/paid report gate and `evidara.unlock` codes |
