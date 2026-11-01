# Configuration

Environment variables are optional for local development.

| Variable | Default | Purpose |
| --- | --- | --- |
| KAVACHSCAN_DATA_DIR | ./data | Directory for SQLite storage |
| KAVACHSCAN_MAX_SCANS_PER_HOUR | 5 | Per-client in-memory scan limit |
| KAVACHSCAN_TIMEOUT_SECONDS | 8 | Per-request scanner timeout |
| KAVACHSCAN_USER_AGENT | KavachScan/0.1 (authorized passive checks) | Scanner identification string |

The app does not load an .env file automatically. Export variables in your shell or deployment environment. Replace the user-agent contact placeholder before public deployment.

## Whole-scan execution budget

`KAVACHSCAN_SCAN_DEADLINE_SECONDS` defaults to `90` (finite 5–180 seconds). API/CLI execute DNS validation and all checks in a disposable process terminated at that wall-clock deadline; API timeout returns 504 and stores no report. The per-operation `KAVACHSCAN_TIMEOUT_SECONDS` remains separate (finite 1–30 seconds). Actual mutation bodies are limited to 8 KiB before parsing (413), even when streamed or falsely declared. Startup/host/proxy resource and independent egress controls are still required. See [reliability evidence](RELIABILITY_PASS.md).
