"""Evidara web app and JSON API."""

from __future__ import annotations

import asyncio
import ipaddress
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

from . import __version__, config
from .analyst import analyze
from .body_limit import BodyLimit
from .checks import validate_target
from .config import ConfigError
from .deep_checks import ownership_token, proof_instructions, verification_secret
from .execution import ScanDeadlineExceeded, run_checks
from .execution import run_code_scan as scan_repository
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

log = logging.getLogger(__name__)

DISCLOSURE_VERSION = "2026-12-22-v3"
STATIC = Path(__file__).parent / "static"
UNLOCK_COOKIE = "evidara_unlock"

try:
    _DOCS_ENABLED = config.docs_enabled()
except ConfigError:
    _DOCS_ENABLED = False


@asynccontextmanager
async def lifespan(_app: FastAPI):
    try:
        config.validate_config()
    except ConfigError as exc:
        log.error("invalid server configuration error=%s", exc)
        raise RuntimeError("Invalid server configuration.") from exc
    initialize()
    purge_expired()

    async def cleanup():
        while True:
            await asyncio.sleep(3600)
            try:
                await asyncio.to_thread(purge_expired)
            except (sqlite3.Error, OSError):
                log.error("Scheduled report cleanup failed; will retry next hour.")

    task = asyncio.create_task(cleanup())
    try:
        yield
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


app = FastAPI(title="Evidara", version=__version__,
              description="Consent-based passive public website security checks.", lifespan=lifespan,
              docs_url="/docs" if _DOCS_ENABLED else None,
              redoc_url="/redoc" if _DOCS_ENABLED else None,
              openapi_url="/openapi.json" if _DOCS_ENABLED else None)
app.add_middleware(BodyLimit)


def _peer_is_trusted_proxy(request: Request) -> bool:
    peer = request.client.host if request.client else ""
    try:
        addr = ipaddress.ip_address(peer)
        return any(addr in net for net in config.trusted_proxy_networks())
    except (ValueError, ConfigError):
        return False


def _request_is_https(request: Request) -> bool:
    if request.url.scheme == "https":
        return True
    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return forwarded_proto == "https" and _peer_is_trusted_proxy(request)


@app.middleware("http")
async def privacy_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    if _DOCS_ENABLED and request.url.path in ("/docs", "/redoc"):
        del response.headers["Content-Security-Policy"]
    if _request_is_https(request):
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if (request.url.path.startswith(("/api/scans", "/api/code-scans"))
            or request.url.path in ("/api/ready", "/api/verification")):
        response.headers["Cache-Control"] = "no-store"
    return response


app.mount("/static", StaticFiles(directory=STATIC), name="static")
_requests: dict[str, deque[float]] = defaultdict(deque)
_rate_lock = Lock()
_scan_slots = BoundedSemaphore(2)


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "unknown"
    return config.client_identity(peer, request.headers.get("x-forwarded-for"))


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
    client_ip = _client_ip(request)
    _rate_limit(client_ip)
    if not _scan_slots.acquire(blocking=False):
        _refund_rate_limit(client_ip)
        raise HTTPException(503, "Scan capacity is busy. Please try again later.", headers={"Retry-After": "5"})
    try:
        started = monotonic()
        try:
            domain, findings = scan_repository(payload.repo_url)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        except ScanDeadlineExceeded as exc:
            raise HTTPException(504, "Code scan time budget exceeded. No report was saved. Try again later.") from exc
        except RuntimeError as exc:
            log.warning("code scan failed stage=execution error_type=%s", type(exc).__name__)
            raise HTTPException(502, "The repository could not be scanned safely. Try again later.") from exc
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
def get_config() -> dict:
    email = os.getenv("EVIDARA_BOOKING_EMAIL", "").strip()
    valid = re.fullmatch(r"[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", email)
    return {"booking_email": email if valid else None, "docs_enabled": _DOCS_ENABLED}


@app.post("/api/verification")
def start_verification(payload: ScanRequest, request: Request) -> dict:
    if payload.consent is not True:
        raise HTTPException(400, "Please confirm that you own this site or have explicit permission to scan it.")
    secret = verification_secret()
    if not secret:
        raise HTTPException(400, "Deep checks are not enabled on this server.")
    _rate_limit("verify:" + _client_ip(request), 30)
    try:
        host = urlparse(validate_target(payload.url, resolve=False)).hostname or ""
    except ValueError as exc:
        raise HTTPException(422, "Enter a valid public website.") from exc
    return proof_instructions(host, ownership_token(host, secret))


@app.get("/api/ready")
def ready() -> dict:
    try:
        config.validate_config()
        check_storage()
    except ConfigError as exc:
        log.error("readiness config invalid error=%s", exc)
        raise HTTPException(503, "Report storage is unavailable.") from exc
    except (sqlite3.Error, OSError) as exc:
        raise HTTPException(503, "Report storage is unavailable.") from exc
    return {"status": "ready", "service": "evidara", "config_valid": True}


def _with_analysis(report: dict) -> dict:
    report["analysis"] = analyze(report["findings"], report["score"], report["grade"])
    report["partial"] = bool(report["analysis"]["coverage"].get("partial"))
    return report


def _present(report: dict) -> dict:
    """Public view of a report: locked when the paid tier is enabled and no valid code was shown."""
    report = _with_analysis(report)
    return {**lock(report)} if unlock_secret() else {**report, "locked": False}


def _is_unlocked(scan_id: str, code: str | None, request: Request, *, allow_cookie: bool = True) -> bool:
    secret = unlock_secret()
    if not secret:
        return True
    candidate = code
    if not candidate and allow_cookie:
        candidate = request.cookies.get(UNLOCK_COOKIE)
    if not candidate:
        return False
    if code_is_valid(scan_id, candidate, secret):
        return True
    _rate_limit("unlock:" + _client_ip(request), 30)
    return False


def _load_report(scan_id: str) -> dict:
    try:
        report = get_report(scan_id)
    except (sqlite3.Error, OSError) as exc:
        raise HTTPException(503, "Report storage is unavailable. Please try again later.") from exc
    if report is None:
        raise HTTPException(404, "Report not found.")
    return _with_analysis(report)


def _prune_bucket(key: str, now: float) -> deque[float]:
    bucket = _requests[key]
    while bucket and now - bucket[0] > 3600:
        bucket.popleft()
    if not bucket and key in _requests:
        # Keep the (now empty) bucket object via the defaultdict; caller decides.
        pass
    return bucket


def _refund_rate_limit(key: str) -> None:
    """Undo one allowance token (used when capacity rejects before any work)."""
    with _rate_lock:
        bucket = _requests.get(key)
        if bucket:
            bucket.pop()
            if not bucket:
                del _requests[key]


def _rate_limit(key: str, limit: int | None = None) -> None:
    now = monotonic()
    try:
        maximum = limit if limit is not None else config.max_scans_per_hour()
    except ConfigError as exc:
        raise HTTPException(503, "Server configuration is unavailable. Please try again later.") from exc
    with _rate_lock:
        if key not in _requests and len(_requests) >= 10000:
            # Occasional full sweep only when the table is actually full;
            # then evict the least-recently-active client rather than
            # locking every new client out for an hour.
            for old_key in list(_requests):
                old = _requests[old_key]
                while old and now - old[0] > 3600:
                    old.popleft()
                if not old:
                    del _requests[old_key]
            if len(_requests) >= 10000:
                oldest = min(_requests, key=lambda k: _requests[k][-1] if _requests[k] else 0)
                del _requests[oldest]
        bucket = _prune_bucket(key, now)
        if len(bucket) >= maximum:
            raise HTTPException(429, "Scan limit reached. Please try again later.", headers={"Retry-After": "3600"})
        bucket.append(now)


@app.post("/api/scans")
def create_scan(payload: ScanRequest, request: Request) -> dict:
    if payload.consent is not True:
        raise HTTPException(400, "Please confirm that you own this site or have permission to scan it.")
    client_ip = _client_ip(request)
    _rate_limit(client_ip)
    if not _scan_slots.acquire(blocking=False):
        _refund_rate_limit(client_ip)
        raise HTTPException(503, "Scan capacity is busy. Please try again later.", headers={"Retry-After": "5"})
    try:
        return _create_report(payload)
    finally:
        _scan_slots.release()


def _create_report(payload: ScanRequest) -> dict:
    try:
        url = validate_target(payload.url, resolve=False)
        started = monotonic()
        arguments = [config.timeout_seconds(), config.user_agent()]
        if payload.deep:
            secret = verification_secret()
            if not secret:
                raise HTTPException(400, "Deep checks are not enabled on this server.")
            arguments.append(ownership_token(urlparse(url).hostname or "", secret))
        findings = run_checks(url, *arguments)
    except HTTPException:
        raise
    except ConfigError as exc:
        log.error("scanner configuration invalid error=%s", exc)
        raise HTTPException(503, "Server configuration is unavailable. Please try again later.") from exc
    except PermissionError as exc:
        raise HTTPException(403, "We could not find the ownership proof. Add it, wait for DNS to update and retry.") from exc
    except ScanDeadlineExceeded as exc:
        raise HTTPException(504, "Scan time budget exceeded. No complete report was saved. Try again later.") from exc
    except ValueError as exc:
        raise HTTPException(422, "Enter a valid public website; destination validation must complete safely.") from exc
    except Exception as exc:
        log.warning("website scan failed stage=execution error_type=%s", type(exc).__name__)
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


class UnlockRequest(BaseModel):
    code: str = Field(min_length=1, max_length=64)


@app.post("/api/scans/{scan_id}/unlock")
def unlock_report(scan_id: str, payload: UnlockRequest, request: Request) -> JSONResponse:
    """Exchange an unlock code (posted, not a URL) for a report-scoped cookie."""
    report = _load_report(scan_id)
    if not unlock_secret():
        return JSONResponse({"unlocked": True, "locked": False})
    if not _is_unlocked(scan_id, payload.code, request, allow_cookie=False):
        raise HTTPException(402, "That code did not match this report.")
    response = JSONResponse({"unlocked": True, "locked": False})
    response.set_cookie(UNLOCK_COOKIE, payload.code.strip().upper(), max_age=90 * 24 * 3600,
                        path=f"/api/scans/{report['id']}", httponly=True, samesite="lax",
                        secure=_request_is_https(request))
    return response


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
    try:
        content = render_pdf(report)
    except Exception as exc:
        log.warning("pdf render failed stage=export error_type=%s", type(exc).__name__)
        raise HTTPException(502, "The PDF could not be generated. Try the JSON export.") from exc
    return Response(content, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="evidara-{report["id"]}.pdf"'})
