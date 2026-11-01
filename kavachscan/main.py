"""KavachScan web app and JSON API."""

from __future__ import annotations

import asyncio
import logging
import os
import sqlite3
from collections import defaultdict, deque
from contextlib import asynccontextmanager, suppress
from datetime import UTC, datetime
from pathlib import Path
from threading import BoundedSemaphore, Lock
from time import monotonic
from urllib.parse import urlparse
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, StrictBool

from .body_limit import BodyLimit
from .checks import validate_target
from .execution import ScanDeadlineExceeded, run_checks
from .pdf_report import render_pdf
from .scoring import score_findings
from .storage import (
    check_storage,
    get_report,
    initialize,
    purge_expired,
    report_expiry,
    save_report,
)

DISCLOSURE_VERSION = "2026-10-28-v1"
STATIC = Path(__file__).parent / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    initialize()
    purge_expired()

    async def cleanup():
        while True:
            await asyncio.sleep(3600)
            try:
                await asyncio.to_thread(purge_expired)
            except (sqlite3.Error, OSError):
                logging.getLogger(__name__).error("Scheduled report cleanup failed; will retry next hour.")

    task = asyncio.create_task(cleanup())
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


app = FastAPI(title="KavachScan", version="0.1.0",
              description="Consent-based passive public website security checks.", lifespan=lifespan)
app.add_middleware(BodyLimit)

@app.middleware("http")
async def privacy_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    if request.url.path in ("/docs", "/redoc"):
        del response.headers["Content-Security-Policy"]
    if request.url.path.startswith("/api/scans") or request.url.path == "/api/ready":
        response.headers["Cache-Control"] = "no-store"
    return response


app.mount("/static", StaticFiles(directory=STATIC), name="static")
_requests: dict[str, deque[float]] = defaultdict(deque)
_rate_lock = Lock()
_scan_slots = BoundedSemaphore(2)


class ScanRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)
    consent: StrictBool


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "service": "kavachscan"}


@app.get("/api/ready")
def ready() -> dict:
    try:
        check_storage()
    except (sqlite3.Error, OSError) as exc:
        raise HTTPException(503, "Report storage is unavailable.") from exc
    return {"status": "ready", "service": "kavachscan"}


def _load_report(scan_id: str) -> dict:
    try:
        report = get_report(scan_id)
    except (sqlite3.Error, OSError) as exc:
        raise HTTPException(503, "Report storage is unavailable. Please try again later.") from exc
    if report is None:
        raise HTTPException(404, "Report not found.")
    return report


def _rate_limit(key: str) -> None:
    now = monotonic()
    with _rate_lock:
        for old_key in list(_requests):
            bucket = _requests[old_key]
            while bucket and now - bucket[0] > 3600:
                bucket.popleft()
            if not bucket:
                del _requests[old_key]
        maximum = int(os.getenv("KAVACHSCAN_MAX_SCANS_PER_HOUR", "5"))
        bucket = _requests[key]
        if len(bucket) >= maximum:
            raise HTTPException(429, "Scan limit reached. Please try again later.", headers={"Retry-After": "3600"})
        if len(_requests) > 10000:
            del _requests[key]
            raise HTTPException(503, "Scan capacity is busy. Please try again later.")
        bucket.append(now)


@app.post("/api/scans")
def create_scan(payload: ScanRequest, request: Request) -> dict:
    if payload.consent is not True:
        raise HTTPException(400, "Please confirm that you own this site or have permission to scan it.")
    client_ip = request.client.host if request.client else "unknown"
    _rate_limit(client_ip)
    if not _scan_slots.acquire(blocking=False):
        raise HTTPException(503, "Scan capacity is busy. Please try again later.", headers={"Retry-After": "5"})
    try:
        return _create_report(payload)
    finally:
        _scan_slots.release()


def _create_report(payload: ScanRequest) -> dict:
    try:
        url = validate_target(payload.url, resolve=False)
        started = monotonic()
        findings = run_checks(url, float(os.getenv("KAVACHSCAN_TIMEOUT_SECONDS", "8")),
                              os.getenv("KAVACHSCAN_USER_AGENT", "KavachScan/0.1 (authorized passive checks)"))
    except ScanDeadlineExceeded as exc:
        raise HTTPException(504, "Scan time budget exceeded. No complete report was saved. Try again later.") from exc
    except ValueError as exc:
        raise HTTPException(422, "Enter a valid public website; destination validation must complete safely.") from exc
    except Exception as exc:
        raise HTTPException(502, "The site could not be scanned safely. Check the URL and try again.") from exc
    score, grade = score_findings(findings)
    now = datetime.now(UTC).isoformat()
    report = {"id": str(uuid4()), "url": url, "domain": urlparse(url).hostname,
              "created_at": now, "consented_at": now, "disclosure_version": DISCLOSURE_VERSION,
              "score": score, "grade": grade, "elapsed_ms": round((monotonic()-started)*1000),
              "findings": findings}
    try:
        save_report(report)
    except (sqlite3.Error, OSError) as exc:
        raise HTTPException(503, "The report could not be saved. Please try again later.") from exc
    return report_expiry(report)


@app.get("/api/scans/{scan_id}")
def read_scan(scan_id: str) -> dict:
    report = _load_report(scan_id)
    return report


@app.get("/api/scans/{scan_id}/export.json")
def export_scan(scan_id: str) -> JSONResponse:
    report = _load_report(scan_id)
    return JSONResponse(report, headers={"Content-Disposition": f'attachment; filename="kavachscan-{report["id"]}.json"'})


@app.get("/api/scans/{scan_id}/export.pdf")
def export_pdf(scan_id: str) -> Response:
    report = _load_report(scan_id)
    return Response(render_pdf(report), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="kavachscan-{report["id"]}.pdf"'})
