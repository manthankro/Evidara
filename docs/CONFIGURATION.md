# Configuration

Environment variables are optional for local development.

| Variable | Default | Purpose |
| --- | --- | --- |
| KAVACHSCAN_DATA_DIR | ./data | Directory for SQLite storage |
| KAVACHSCAN_MAX_SCANS_PER_HOUR | 5 | Per-client in-memory scan limit |
| KAVACHSCAN_TIMEOUT_SECONDS | 8 | Per-request scanner timeout |
| KAVACHSCAN_USER_AGENT | KavachScan/0.1 (authorized passive checks) | Scanner identification string |

The app does not load an .env file automatically. Export variables in your shell or deployment environment. Replace the user-agent contact placeholder before public deployment.
