"""Evidara web app and JSON API."""

from __future__ import annotations

import asyncio
import logging
import os
import re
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

from .analyst import analyze
from .body_limit import BodyLimit
from .checks import validate_target
from .code_scan import scan_repository
from .deep_checks import ownership_token, proof_instructions, verification_secret
from .execution import ScanDeadlineExceeded, run_checks
from .paywall import code_is_valid, lock, unlock_secret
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

DISCLOSURE_VERSION = "2026-12-22-v3"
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


app = FastAPI(title="Evidara", version="0.1.0",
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
    if (request.url.path.startswith(("/api/scans", "/api/code-scans"))
            or request.url.path in ("/api/ready", "/api/verification")):
        response.headers["Cache-Control"] = "no-store"
    return response


app.mount("/static", StaticFiles(directory=STATIC), name="static")
_requests: dict[str, deque[float]] = defaultdict(deque)
_rate_lock = Lock()
_scan_slots = BoundedSemaphore(2)


class ScanRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)
    consent: StrictBool
    deep: StrictBool = False


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "service": "evidara"}


class CodeScanRequest(BaseModel):
    repo_url: str = Field(min_length=10, max_length=300)
    consent: StrictBool


@app.post("/api/code-scans")
def create_code_scan(payload: CodeScanRequest, request: Request) -> dict:
    if payload.consent is not True:
        raise HTTPException(400, "Please confirm that you own this repository or have permission to scan it.")
    _rate_limit(request.client.host if request.client else "unknown")
    if not _scan_slots.acquire(blocking=False):
        raise HTTPException(503, "Scan capacity is busy. Please try again later.", headers={"Retry-After": "5"})
    try:
        started = monotonic()
        try:
            domain, findings = scan_repository(payload.repo_url)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        score, grade = score_findings(findings)
        now = datetime.now(UTC).isoformat()
        report = {"id": str(uuid4()), "url": f"https://{domain}", "domain": domain, "created_at": now,
                  "consented_at": now, "disclosure_version": DISCLOSURE_VERSION, "score": score, "grade": grade,
                  "elapsed_ms": round((monotonic() - started) * 1000), "findings": findings}
        try:
            save_report(report)
        except (sqlite3.Error, OSError) as exc:
            raise HTTPException(503, "The report could not be saved. Please try again later.") from exc
        return _present(report_expiry(report))
    finally:
        _scan_slots.release()


@app.get("/api/config")
def config() -> dict:
    email = os.getenv("EVIDARA_BOOKING_EMAIL", "").strip()
    valid = re.fullmatch(r"[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", email)
    return {"booking_email": email if valid else None}


@app.post("/api/verification")
def start_verification(payload: ScanRequest) -> dict:
    secret = verification_secret()
    if not secret:
        raise HTTPException(400, "Deep checks are not enabled on this server.")
    try:
        host = urlparse(validate_target(payload.url, resolve=False)).hostname or ""
    except ValueError as exc:
        raise HTTPException(422, "Enter a valid public website.") from exc
    return proof_instructions(host, ownership_token(host, secret))


@app.get("/api/ready")
def ready() -> dict:
    try:
        check_storage()
    except (sqlite3.Error, OSError) as exc:
        raise HTTPException(503, "Report storage is unavailable.") from exc
    return {"status": "ready", "service": "evidara"}


def _with_analysis(report: dict) -> dict:
    report["analysis"] = analyze(report["findings"], report["score"], report["grade"])
    return report


def _present(report: dict) -> dict:
    """Public view of a report: locked when the paid tier is enabled and no valid code was shown."""
    report = _with_analysis(report)
    return {**lock(report)} if unlock_secret() else {**report, "locked": False}


def _is_unlocked(scan_id: str, code: str | None, request: Request) -> bool:
    secret = unlock_secret()
    if not secret:
        return True
    if not code:
        return False
    if code_is_valid(scan_id, code, secret):
        return True
    _rate_limit("unlock:" + (request.client.host if request.client else "unknown"), 30)
    return False


def _load_report(scan_id: str) -> dict:
    try:
        report = get_report(scan_id)
    except (sqlite3.Error, OSError) as exc:
        raise HTTPException(503, "Report storage is unavailable. Please try again later.") from exc
    if report is None:
        raise HTTPException(404, "Report not found.")
    return _with_analysis(report)


def _rate_limit(key: str, limit: int | None = None) -> None:
    now = monotonic()
    with _rate_lock:
        for old_key in list(_requests):
            bucket = _requests[old_key]
            while bucket and now - bucket[0] > 3600:
                bucket.popleft()
            if not bucket:
                del _requests[old_key]
        maximum = limit or int(os.getenv("EVIDARA_MAX_SCANS_PER_HOUR", "5"))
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
        arguments = [float(os.getenv("EVIDARA_TIMEOUT_SECONDS", "8")),
                     os.getenv("EVIDARA_USER_AGENT", "Evidara/0.1 (authorized passive checks)")]
        if payload.deep:
            secret = verification_secret()
            if not secret:
                raise HTTPException(400, "Deep checks are not enabled on this server.")
            arguments.append(ownership_token(urlparse(url).hostname or "", secret))
        findings = run_checks(url, *arguments)
    except HTTPException:
        raise
    except PermissionError as exc:
        raise HTTPException(403, "We could not find the ownership proof. Add it, wait for DNS to update and retry.") from exc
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
    return _present(report_expiry(report))


@app.get("/api/scans/{scan_id}")
def read_scan(scan_id: str, request: Request, unlock: str | None = None) -> dict:
    report = _load_report(scan_id)
    if _is_unlocked(scan_id, unlock, request):
        return {**report, "locked": False}
    return {**lock(report), "unlock_invalid": bool(unlock)}


def _require_unlock(scan_id: str, code: str | None, request: Request) -> dict:
    report = _load_report(scan_id)
    if not _is_unlocked(scan_id, code, request):
        raise HTTPException(402, "Unlock the full report to download it.")
    return report


@app.get("/api/scans/{scan_id}/export.json")
def export_scan(scan_id: str, request: Request, unlock: str | None = None) -> JSONResponse:
    report = _require_unlock(scan_id, unlock, request)
    return JSONResponse(report, headers={"Content-Disposition": f'attachment; filename="evidara-{report["id"]}.json"'})


@app.get("/api/scans/{scan_id}/export.pdf")
def export_pdf(scan_id: str, request: Request, unlock: str | None = None) -> Response:
    report = _require_unlock(scan_id, unlock, request)
    return Response(render_pdf(report), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="evidara-{report["id"]}.pdf"'})
