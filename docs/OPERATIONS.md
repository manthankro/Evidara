# Evidara operations runbook

This runbook prepares a single-instance controlled pilot. It does not provision hosting, HTTPS, backup storage, or an alert provider. Use the existing checkout and approved 90-day report policy. No accounts, payment integration, or external AI service is required for the current release.

## Build and start

From the checkout, upgrade build tooling with `python -m pip install --upgrade 'pip>=26.2,<27'`, then install `python -m pip install -e '.[dev]'` in a Python 3.11+ virtual environment, then run `ruff check .` and `pytest -q`. Use `uvicorn evidara.main:app --host 127.0.0.1 --port 8000 --no-access-log` for local validation. Do not run reload mode publicly. Set `EVIDARA_DATA_DIR` to a persistent private directory before deployment.

Docker: `docker build -t evidara .`. In a managed proxy environment, supply a trusted combined CA bundle with `docker build --secret id=proxy_ca,src=/etc/ssl/certs/ca-certificates.crt -t evidara .`. Pip TLS verification stays enabled. The CA is mounted only during installation, not saved in image layers. The runtime uses a non-root user; Compose keeps data in its named volume. Do not use `compose down --volumes` on retained data.

The build context excludes local `.env` files, database directory, virtual environments, Git metadata, caches, and build outputs. Never add production secrets through build arguments or image files. The production container must remain behind an HTTPS reverse proxy with independent outbound network controls. Configure the proxy to avoid logging bearer report paths and reject untrusted forwarded client-IP headers.

## Health and monitoring

- `/api/health` is process liveness. A 200 does not prove the database works.
- `/api/ready` reads the required SQLite tables; a storage failure gives 503. Use it for load-balancer readiness. It does not test writes, free disk, outbound HTTP/TLS/DNS, backup freshness, or alert delivery. `GET /metrics` exposes value-free counters (scans, failures, jobs, unlocks, deletions) for internal scraping — never expose it publicly. Every response carries `X-Request-ID`, which also appears in failure logs.
- Monitor filesystem capacity, read-only/permission errors, 5xx rates, worker occupancy and scan duration, restarts, and the safe scheduled-cleanup error message. Do not persist request bodies, report IDs, target URLs, or page contents in monitoring.
- Suggested initial alert rule: repeated readiness failure across multiple consecutive checks rather than a single transient failure. Assign an operator and test notification delivery before launch. No alert receiver or schedule is configured by this repository.
- Test outbound connectivity only against expressly authorized fixtures. Package registry access does not prove that the pinned scanner transport works in the deployment.
- Rate limits are process-local and reset on restart. Do not add multiple workers/replicas and assume limits coordinate. Two scans may run concurrently per process. Excess work is rejected with 503 and Retry-After: 5. Whole-scan checks now run under a parent-enforced subprocess deadline. Fleet-wide admission controls, request-upload deadlines and host resource limits remain deployment work.

## Backup and restore

Live report expiry is fixed at 90 days. Choose encrypted backup storage, backup frequency, backup retention, access controls, recovery point objective (RPO), and recovery time objective (RTO) before a pilot. Backups contain bearer IDs and findings; downloaded/exported copies and historical backups do not expire automatically with a live link.

Use `python -m evidara backup --output <path>` (SQLite's online `Connection.backup()` API) to create a consistent snapshot of an active database; it refuses to overwrite an existing destination. Do not copy an open SQLite file with filesystem copy commands. Run the following from the activated development environment as an authorized operator. Provide `EVIDARA_DATA_DIR` and a new `EVIDARA_BACKUP_FILE` outside the checkout in an access-controlled backup directory. The destination must not exist.

```python
import os
import sqlite3
from contextlib import closing
from pathlib import Path

source = (Path(os.environ['EVIDARA_DATA_DIR']) / 'evidara.db').resolve()
destination = Path(os.environ['EVIDARA_BACKUP_FILE']).resolve()
fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
os.close(fd)
with closing(sqlite3.connect(source.as_uri() + '?mode=ro', uri=True)) as src:
    with closing(sqlite3.connect(destination)) as backup:
        src.backup(backup)
        assert backup.execute('PRAGMA quick_check').fetchall() == [('ok',)]
        assert backup.execute('PRAGMA foreign_key_check').fetchall() == []
```

The backup is a local plaintext snapshot until moved into protected encrypted storage. A failed operation may leave an incomplete file; mark it unusable and create a new destination on retry. Do not overwrite the original database.

Restore rehearsal:

1. Keep the original database and backup intact. Stop any process writing to the proposed restore destination.
2. Restore the completed snapshot into a new private data directory using SQLite's backup API, or copy the completed offline snapshot there. Do not copy the live source database.
3. Run `PRAGMA quick_check` and `PRAGMA foreign_key_check` on the restored database. Verify a known synthetic report and its findings through the application before using real customer data.
4. Start an isolated instance with the new `EVIDARA_DATA_DIR`. Startup purges reports older than 90 days. Verify readiness and a known unexpired report/export without logging its bearer ID.
5. Measure recovery time and compare it to the selected RPO/RTO. Only then switch the serving process to the restored directory; preserve rollback access to the previous directory.

The test suite executes a synthetic report/findings roundtrip and integrity checks. No off-machine backup schedule, encryption infrastructure, production restore, or RPO/RTO has been verified.

## Browser and release verification

With the local server running, `python tests/browser_smoke.py --base-url http://127.0.0.1:8000` uses Playwright and Chromium to test synthetic report states without scanning a target. Install those optional QA tools separately if unavailable; they are not runtime dependencies. The default Chromium path is `/usr/bin/chromium` and can be overridden with `--chromium`.

The browser smoke covers responsive widths, focus, escaping, filter/print behavior, error recovery, and fragment report navigation. Perform a separate screen-reader, contrast, and 200% zoom review. Consult the production audit before declaring a launch ready.
