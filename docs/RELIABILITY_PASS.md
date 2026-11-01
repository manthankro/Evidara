# Reliability pass — 1 November 2026

## Implemented

- Scan execution, including public DNS validation, runs in a disposable child process. The API and CLI enforce a whole-scan wall-clock budget (default 90 seconds, configurable from 5 to 180 seconds). Timeout kills/waits for the child, returns a safe API 504 and stores no partial success report. Existing HTTP/TLS address pinning and redirect validation remain mandatory inside the child.
- Actual POST/PUT/PATCH bodies are capped at 8 KiB before JSON parsing, including chunked bodies or a false Content-Length. Rejection returns private/no-store JSON 413.
- Per-operation timeout must be finite and between 1 and 30 seconds. Child output is generated under a 256 KiB budget. Target contents, raw DNS and stderr are not retained.

## Local evidence

Ruff passes; 76 Python tests pass; dependency consistency passes. Tests kill a genuinely sleeping subprocess, reject invalid targets in the real scanner child without network access, exercise streamed body limits, check invalid/NaN deadlines and verify timed-out scans cannot save a report or hold a capacity slot. Existing scanner safety/precision/storage/API regressions remain enabled. Synthetic browser QA also passed consent/loading/partial/error/report checks at narrow and wide viewports. No arbitrary public website was scanned.

## Boundaries still open

The subprocess is a resource/time boundary, not an OS security sandbox or independent egress firewall. Admission/rate controls remain per process. Body-upload arrival time, persistence and PDF generation are outside the scan execution deadline; reverse-proxy body/idle timeouts and host resource limits remain required. Independent network egress restrictions, selected HTTPS hosting, offsite backups, monitoring delivery, authenticated report policies, early deletion and real owned-target accuracy/load acceptance remain launch gates. No recurring monitoring or notification service is represented as implemented.
