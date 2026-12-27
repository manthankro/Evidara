"""Evidara web app and JSON API."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import logging
import os
import re
import sqlite3
import tempfile
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, suppress
from contextvars import ContextVar
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import BoundedSemaphore, Lock
from time import monotonic
from urllib.parse import urlparse
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, StrictBool

from . import __version__, config
from .analyst import analyze
from .body_limit import BodyLimit
from .checks import validate_target
from .code_scan import clone as _git_clone
from .code_scan import parse_repo as _parse_repo
from .config import ConfigError
from .deep_checks import ownership_token, proof_instructions, verification_secret
from .execution import ScanDeadlineExceeded, run_checks
from .execution import run_code_scan as scan_repository
from .fixpack import generate as _generate_fixpack
from .github_app import GitHubAppError
from .github_app import config_from_env as _github_config
from .github_app import create_fix_pr as _create_github_pr
from .i18n import localized_findings
from .paywall import code_is_valid, lock, unlock_code, unlock_secret
from .pdf_report import render_pdf
from .scoring import score_findings
from .storage import (
    check_storage,
    create_monitor,
    deactivate_monitor,
    delete_report,
    due_monitor_ids,
    get_monitor,
    get_report,
    initialize,
    purge_expired,
    record_monitor_run,
    report_expiry,
    save_report,
)

log = logging.getLogger(__name__)

DISCLOSURE_VERSION = "2026-12-22-v3"
STATIC = Path(__file__).parent / "static"
UNLOCK_COOKIE = "evidara_unlock"

_request_id_ctx: ContextVar[str] = ContextVar("evidara_request_id", default="-")


def _rid() -> str:
    return _request_id_ctx.get()


_METRICS = {"scans_total": 0, "scans_failed": 0, "code_scans_total": 0, "code_scans_failed": 0,
            "jobs_total": 0, "unlock_success": 0, "unlock_failed": 0, "deletions_total": 0,
            "fixpacks_total": 0, "fixpacks_failed": 0, "fixprs_total": 0, "fixprs_failed": 0,
            "monitors_total": 0}
_METRICS_LOCK = Lock()


def _bump(name: str) -> None:
    with _METRICS_LOCK:
        _METRICS[name] = _METRICS.get(name, 0) + 1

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

    async def monitor_loop():
        while True:
            await asyncio.sleep(60)
            try:
                await asyncio.to_thread(_run_due_monitors)
            except Exception as exc:  # noqa: BLE001  # keep the loop alive; details in log type only
                log.warning("monitor loop failed error_type=%s", type(exc).__name__)

    task = asyncio.create_task(cleanup())
    monitor_task = asyncio.create_task(monitor_loop())
    try:
        yield
    finally:
        task.cancel()
        monitor_task.cancel()
        with suppress(asyncio.CancelledError):
            await task
        with suppress(asyncio.CancelledError):
            await monitor_task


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
    incoming = request.headers.get("x-request-id", "")
    request_id = incoming if re.fullmatch(r"[A-Za-z0-9-]{8,64}", incoming) else uuid4().hex
    token = _request_id_ctx.set(request_id)
    try:
        response = await call_next(request)
    finally:
        _request_id_ctx.reset(token)
    response.headers["X-Request-ID"] = request_id
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    if _DOCS_ENABLED and request.url.path in ("/docs", "/redoc"):
        del response.headers["Content-Security-Policy"]
    if _request_is_https(request):
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if (request.url.path.startswith(("/api/scans", "/api/code-scans", "/api/scan-jobs"))
            or request.url.path in ("/api/ready", "/api/verification")):
        response.headers["Cache-Control"] = "no-store"
    elif request.url.path == "/" or request.url.path.startswith("/static/"):
        # Page and assets must revalidate so updates (e.g. frontend fixes)
        # reach returning visitors immediately instead of stale browser cache.
        response.headers["Cache-Control"] = "no-cache"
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
    lang: str | None = Field(default=None, max_length=8)


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "service": "evidara"}


class CodeScanRequest(BaseModel):
    repo_url: str = Field(min_length=10, max_length=300)
    consent: StrictBool
    lang: str | None = Field(default=None, max_length=8)


class MonitorRequest(BaseModel):
    target: str = Field(min_length=3, max_length=2048)
    kind: str | None = Field(default=None, pattern=r"^(code|website)$")
    consent: StrictBool
    webhook_url: str | None = Field(default=None, max_length=2048)


class FixPrRequest(BaseModel):
    installation_id: str = Field(min_length=1, max_length=20, pattern=r"^\d+$")
    consent: StrictBool


def _create_code_report(payload: CodeScanRequest) -> dict:
    """Run a repository scan, save the report, and return its presented view."""
    started = monotonic()
    try:
        domain, findings = scan_repository(payload.repo_url)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except ScanDeadlineExceeded as exc:
        raise HTTPException(504, "Code scan time budget exceeded. No report was saved. Try again later.") from exc
    except RuntimeError as exc:
        log.warning("code scan failed stage=execution error_type=%s request_id=%s", type(exc).__name__, _rid())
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
    return _present(report_expiry(report), payload.lang)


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
        result = _create_code_report(payload)
        _bump("code_scans_total")
        return result
    except HTTPException:
        _bump("code_scans_failed")
        raise
    finally:
        _scan_slots.release()


@app.get("/api/config")
def get_config() -> dict:
    email = os.getenv("EVIDARA_BOOKING_EMAIL", "").strip()
    valid = re.fullmatch(r"[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", email)
    return {"booking_email": email if valid else None, "docs_enabled": _DOCS_ENABLED,
            "github_pr_enabled": _github_config() is not None}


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
        log.error("readiness config invalid error=%s request_id=%s", exc, _rid())
        raise HTTPException(503, "Report storage is unavailable.") from exc
    except (sqlite3.Error, OSError) as exc:
        raise HTTPException(503, "Report storage is unavailable.") from exc
    return {"status": "ready", "service": "evidara", "config_valid": True}


def _with_analysis(report: dict) -> dict:
    report["analysis"] = analyze(report["findings"], report["score"], report["grade"])
    report["partial"] = bool(report["analysis"]["coverage"].get("partial"))
    return report


def _lang(value: str | None) -> str:
    lang = (value or "").strip().lower()
    return lang if lang in ("hi", "mr") else "en"


def _localize(report: dict, lang: str) -> dict:
    """Translate findings (and analyst fix-first titles) for hi/mr; en is unchanged."""
    if lang == "en":
        return report
    localized = localized_findings(report.get("findings", []), lang)
    result = {**report, "findings": localized}
    analysis = report.get("analysis")
    if analysis:
        by_check: dict[str, dict] = {}
        for item in localized:
            by_check.setdefault(item.get("check_id", ""), item)
        steps = []
        for step in analysis.get("fix_first", []):
            localized_step = by_check.get(step.get("check_id", ""))
            steps.append({**step, "title": localized_step["title"]} if localized_step else step)
        by_title = {item.get("title", ""): item["title"] for item in localized}
        notes = [by_title.get(note, note) for note in analysis.get("coverage", {}).get("notes", [])]
        result["analysis"] = {**analysis, "fix_first": steps,
                              "coverage": {**analysis.get("coverage", {}), "notes": notes}}
    return result


def _present(report: dict, payload_lang: str | None = None) -> dict:
    """Public view of a report: locked when the paid tier is enabled and no valid code was shown."""
    report = _localize(_with_analysis(report), _lang(payload_lang))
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
        result = _create_report(payload)
        _bump("scans_total")
        return result
    except HTTPException:
        _bump("scans_failed")
        raise
    finally:
        _scan_slots.release()


def _create_report(payload: ScanRequest) -> dict:
    try:
        url = validate_target(payload.url, resolve=False)
        started = monotonic()
        scan_timeout = config.timeout_seconds()
        scanner_ua = config.user_agent()
        if payload.deep:
            secret = verification_secret()
            if not secret:
                raise HTTPException(400, "Deep checks are not enabled on this server.")
            findings = run_checks(url, scan_timeout, scanner_ua,
                                    ownership_token(urlparse(url).hostname or "", secret))
        else:
            findings = run_checks(url, scan_timeout, scanner_ua)
    except HTTPException:
        raise
    except ConfigError as exc:
        log.error("scanner configuration invalid error=%s request_id=%s", exc, _rid())
        raise HTTPException(503, "Server configuration is unavailable. Please try again later.") from exc
    except PermissionError as exc:
        raise HTTPException(403, "We could not find the ownership proof. Add it, wait for DNS to update and retry.") from exc
    except ScanDeadlineExceeded as exc:
        raise HTTPException(504, "Scan time budget exceeded. No complete report was saved. Try again later.") from exc
    except ValueError as exc:
        raise HTTPException(422, "Enter a valid public website; destination validation must complete safely.") from exc
    except Exception as exc:
        log.warning("website scan failed stage=execution error_type=%s request_id=%s", type(exc).__name__, _rid())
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
    return _present(report_expiry(report), payload.lang)


@app.get("/api/scans/{scan_id}")
def read_scan(scan_id: str, request: Request, unlock: str | None = None, lang: str | None = None) -> dict:
    report = _load_report(scan_id)
    if "analysis" not in report:
        report = _with_analysis(report)
    report = _localize(report, _lang(lang))
    if _is_unlocked(scan_id, unlock, request):
        return {**report, "locked": False}
    return {**lock(report), "unlock_invalid": bool(unlock)}


class UnlockRequest(BaseModel):
    code: str = Field(min_length=1, max_length=64)


@app.post("/api/scans/{scan_id}/unlock")
def unlock_report(scan_id: str, payload: UnlockRequest, request: Request) -> JSONResponse:
    """Exchange an unlock code (posted, not a URL) for a report-scoped cookie."""
    report = _load_report(scan_id)
    secret = unlock_secret()
    if not secret:
        return JSONResponse({"unlocked": True, "locked": False})
    if not _is_unlocked(scan_id, payload.code, request, allow_cookie=False):
        _bump("unlock_failed")
        raise HTTPException(402, "That code did not match this report.")
    response = JSONResponse({"unlocked": True, "locked": False})
    # Cookie value is re-derived server-side, never the client-supplied string.
    response.set_cookie(UNLOCK_COOKIE, unlock_code(report["id"], secret), max_age=90 * 24 * 3600,
                        path=f"/api/scans/{report['id']}", httponly=True, samesite="lax",
                        secure=_request_is_https(request))
    _bump("unlock_success")
    return response


def _require_unlock(scan_id: str, code: str | None, request: Request) -> dict:
    report = _load_report(scan_id)
    if not _is_unlocked(scan_id, code, request):
        raise HTTPException(402, "Unlock the full report to download it.")
    return report


@app.get("/api/scans/{scan_id}/export.json")
def export_scan(scan_id: str, request: Request, unlock: str | None = None, lang: str | None = None) -> JSONResponse:
    report = _localize(_require_unlock(scan_id, unlock, request), _lang(lang))
    return JSONResponse(report, headers={"Content-Disposition": f'attachment; filename="evidara-{report["id"]}.json"'})


@app.get("/api/scans/{scan_id}/export.pdf")
def export_pdf(scan_id: str, request: Request, unlock: str | None = None, lang: str | None = None) -> Response:
    report = _localize(_with_analysis(_require_unlock(scan_id, unlock, request)), _lang(lang))
    try:
        content = render_pdf(report)
    except Exception as exc:
        log.warning("pdf render failed stage=export error_type=%s request_id=%s", type(exc).__name__, _rid())
        raise HTTPException(502, "The PDF could not be generated. Try the JSON export.") from exc
    return Response(content, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="evidara-{report["id"]}.pdf"'})


def _generate_for_report(report: dict) -> tuple[dict, str, str]:
    """Clone the report's public repo (temp dir), generate a fix pack.

    Caller must hold a scan slot. Returns (fixpack_result, owner, repo).
    """
    domain = str(report.get("domain") or "")
    if not domain.startswith("github.com/"):
        raise HTTPException(422, "Fix packs are available for GitHub code scans only.")
    try:
        owner, repo = _parse_repo(f"https://{domain.removeprefix('https://')}")
    except ValueError as exc:
        raise HTTPException(422, "This report does not contain a valid public GitHub repository.") from exc
    with tempfile.TemporaryDirectory(prefix="evidara-fixpack-") as folder:
        try:
            _git_clone(owner, repo, Path(folder))
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        try:
            result = _generate_fixpack(Path(folder) / "repo", report.get("findings", []),
                                        int(report.get("score", 0)))
        except (OSError, RuntimeError) as exc:
            log.warning("fix-pack generation failed error_type=%s request_id=%s", type(exc).__name__, _rid())
            raise HTTPException(502, "The fix pack could not be generated safely. Try again later.") from exc
    return result, owner, repo


@app.post("/api/scans/{scan_id}/fix-pack")
def create_fix_pack(scan_id: str, request: Request) -> dict:
    """Generate a verified fix pack (.patch) for a GitHub code-scan report.

    Re-clones the public repo into a temporary directory, applies templated
    auto-fixes to the copy, re-scans to verify, and returns the unified diff
    plus before/after scores. The original repository is never modified.
    """
    report = _require_unlock(scan_id, None, request)
    client_ip = _client_ip(request)
    rate_key = "fixpack:" + client_ip
    _rate_limit(rate_key, 10)
    if not _scan_slots.acquire(blocking=False):
        _refund_rate_limit(rate_key)
        raise HTTPException(503, "Scan capacity is busy. Please try again later.", headers={"Retry-After": "5"})
    try:
        result, _owner, _repo = _generate_for_report(report)
        _bump("fixpacks_total")
        public_result = {key: value for key, value in result.items() if key != "files"}
        return {"report_id": report["id"], **public_result}
    except HTTPException:
        _bump("fixpacks_failed")
        raise
    finally:
        _scan_slots.release()


@app.post("/api/scans/{scan_id}/fix-pack/pr")
def create_fix_pack_pr(scan_id: str, payload: FixPrRequest, request: Request) -> dict:
    """Open a GitHub pull request containing the verified fix pack.

    Requires the Evidara GitHub App (EVIDARA_GITHUB_APP_ID +
    EVIDARA_GITHUB_APP_PRIVATE_KEY) installed on the repository. Fixes land
    on a new evidara/fixes-* branch only — never the default branch.
    """
    if payload.consent is not True:
        raise HTTPException(400, "Please confirm you own this repository or administer its GitHub App installation.")
    if _github_config() is None:
        raise HTTPException(503, "GitHub fix PRs are not configured on this server.")
    report = _require_unlock(scan_id, None, request)
    client_ip = _client_ip(request)
    rate_key = "fixpr:" + client_ip
    _rate_limit(rate_key, 5)
    if not _scan_slots.acquire(blocking=False):
        _refund_rate_limit(rate_key)
        raise HTTPException(503, "Scan capacity is busy. Please try again later.", headers={"Retry-After": "5"})
    try:
        result, owner, repo = _generate_for_report(report)
        files = result.get("files") or {}
        if not files:
            raise HTTPException(422, "No automatic fixes are available for this report to open a pull request.")
        branch = f"evidara/fixes-{uuid4().hex[:8]}"
        applied_lines = "\n".join(
            f"- `{entry['file']}` — {entry['summary']}" for entry in result.get("applied", []))
        guided_lines = "\n".join(
            f"- **{entry['title']}** ({', '.join(entry['locations'])})" for entry in result.get("guided", [])[:10])
        body = (
            "Evidara verified fix pack. Each change below was applied to a disposable copy "
            "and verified by re-scanning before this PR was opened.\n\n"
            f"**Score: {result['score_before']} → {result['score_after']}**"
            f"{' (all fixes verified)' if result.get('verified') else ' (verification partial — review carefully)'}\n\n"
            f"### Auto-fixes in this PR\n{applied_lines}\n\n"
            + (f"### Still needs your attention (guided)\n{guided_lines}\n\n" if guided_lines else "")
            + "Review every file before merging. Secrets were not included; values belong in environment variables."
        )
        try:
            pr_url = _create_github_pr(owner, repo, payload.installation_id, files, branch,
                                       f"Evidara fix pack ({len(files)} file(s), score {result['score_before']}→{result['score_after']})",
                                       body)
        except GitHubAppError as exc:
            log.warning("github fix PR failed error_type=%s request_id=%s", type(exc).__name__, _rid())
            raise HTTPException(502, "GitHub pull request creation failed. Check the Evidara GitHub App installation on this repository and try again.") from exc
        _bump("fixprs_total")
        return {"pr_url": pr_url, "branch": branch, "files_changed": sorted(files),
                "score_before": result["score_before"], "score_after": result["score_after"]}
    except HTTPException:
        _bump("fixprs_failed")
        raise
    finally:
        _scan_slots.release()


# ---------- recurring monitors ----------

def _monitor_interval() -> timedelta:
    try:
        hours = int(os.getenv("EVIDARA_MONITOR_INTERVAL_HOURS", "24"))
    except ValueError:
        hours = 24
    return timedelta(hours=max(1, min(720, hours)))


def _monitor_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _validated_webhook(url: str | None) -> str | None:
    if not url:
        return None
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if parsed.scheme != "https" or not host or host in ("localhost",) or host.endswith(".local"):
        raise HTTPException(422, "Webhook URL must be a public https URL.")
    try:
        addr = ipaddress.ip_address(host)
        if not addr.is_global:
            raise HTTPException(422, "Webhook URL must be a public https URL.")
    except ValueError:
        pass
    return url


def _load_monitor(monitor_id: str, token: str | None) -> dict:
    monitor = get_monitor(monitor_id)
    if monitor is None or not token or not hmac.compare_digest(_monitor_hash(token), monitor["manage_hash"]):
        raise HTTPException(404, "Monitor not found.")
    return monitor


@app.post("/api/monitors", status_code=201)
def create_monitor_endpoint(payload: MonitorRequest, request: Request) -> dict:
    """Register a recurring scan (website or GitHub repo) with consent."""
    if payload.consent is not True:
        raise HTTPException(400, "Please confirm you own this site/repository or have permission to monitor it.")
    _rate_limit("monitor:" + _client_ip(request), 20)
    target = payload.target.strip()
    kind = payload.kind
    if kind is None:
        kind = "code" if re.match(r"^(?:www\.)?github\.com/", target, re.IGNORECASE) or "github.com/" in target else "website"
    webhook = _validated_webhook(payload.webhook_url)
    if kind == "code":
        normalized = target if target.startswith("http") else "https://" + target.removeprefix("www.")
        try:
            _parse_repo(normalized)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        stored_target = normalized.removesuffix("/")
    else:
        try:
            stored_target = validate_target(target, resolve=False)
        except ValueError as exc:
            raise HTTPException(422, "Enter a valid public website to monitor.") from exc
    token = uuid4().hex
    monitor_id = str(uuid4())
    now = datetime.now(UTC)
    create_monitor({
        "id": monitor_id, "manage_hash": _monitor_hash(token), "kind": kind,
        "target": stored_target, "webhook_url": webhook,
        "consent_at": now.isoformat(), "created_at": now.isoformat(),
        "next_run_at": (now + _monitor_interval()).isoformat(),
    })
    _bump("monitors_total")
    return {"id": monitor_id, "manage_token": token, "kind": kind, "target": stored_target,
            "next_run_at": (now + _monitor_interval()).isoformat()}


@app.get("/api/monitors/{monitor_id}")
def read_monitor(monitor_id: str, token: str | None = None) -> dict:
    monitor = _load_monitor(monitor_id, token)
    return {"id": monitor["id"], "kind": monitor["kind"], "target": monitor["target"],
            "active": bool(monitor["active"]), "created_at": monitor["created_at"],
            "next_run_at": monitor["next_run_at"], "last_run_at": monitor["last_run_at"],
            "last_score": monitor["last_score"], "last_report_id": monitor["last_report_id"],
            "webhook_configured": bool(monitor["webhook_url"])}


@app.delete("/api/monitors/{monitor_id}", status_code=204)
def delete_monitor(monitor_id: str, token: str | None = None) -> Response:
    _load_monitor(monitor_id, token)
    deactivate_monitor(monitor_id)
    return Response(status_code=204)


def _run_due_monitors() -> None:
    """Run due recurring scans (called from the lifespan thread)."""
    now = datetime.now(UTC)
    for monitor_id in due_monitor_ids(now.isoformat(), limit=3):
        monitor = get_monitor(monitor_id)
        if monitor is None or not monitor["active"]:
            continue
        previous_score = monitor["last_score"]
        score: int | None = None
        report_id: str | None = None
        if _scan_slots.acquire(blocking=False):
            try:
                if monitor["kind"] == "code":
                    report = _create_code_report(CodeScanRequest(repo_url=monitor["target"], consent=True))
                else:
                    report = _create_report(ScanRequest(url=monitor["target"], consent=True))
                score = int(report.get("score", 0))
                report_id = str(report.get("id") or "") or None
            except Exception as exc:  # noqa: BLE001  # monitor must survive bad targets
                log.warning("monitor scan failed monitor_id=%s error_type=%s", monitor_id, type(exc).__name__)
            finally:
                _scan_slots.release()
        ran_at = datetime.now(UTC)
        record_monitor_run(monitor_id, score, report_id, ran_at.isoformat(),
                           (ran_at + _monitor_interval()).isoformat())
        if (monitor["webhook_url"] and score is not None and previous_score is not None
                and score < previous_score):
            try:
                httpx.post(monitor["webhook_url"], timeout=5, trust_env=False, json={
                    "event": "evidara_monitor_score_drop", "monitor_id": monitor_id,
                    "kind": monitor["kind"], "target": monitor["target"],
                    "previous_score": previous_score, "score": score, "report_id": report_id})
            except Exception as exc:  # noqa: BLE001  # webhooks are best-effort
                log.warning("monitor webhook failed error_type=%s", type(exc).__name__)


# ---------- asynchronous scan jobs ----------

_job_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="evidara-scan")
_jobs: dict[str, dict] = {}
_jobs_lock = Lock()
_MAX_ACTIVE_JOBS = 12
_MAX_STORED_JOBS = 200


def _prune_jobs_locked() -> None:
    if len(_jobs) <= _MAX_STORED_JOBS:
        return
    for job_id in [jid for jid, job in _jobs.items() if job["status"] in ("done", "failed")]:
        if len(_jobs) <= _MAX_STORED_JOBS:
            break
        del _jobs[job_id]


def _active_jobs_locked() -> int:
    return sum(1 for job in _jobs.values() if job["status"] in ("queued", "running"))


def _run_scan_job(job_id: str, payload: ScanRequest, request_id: str = "-") -> None:
    _request_id_ctx.set(request_id)
    with _jobs_lock:
        _jobs[job_id]["status"] = "running"
    _scan_slots.acquire()
    try:
        report = _create_report(payload)
        _bump("scans_total")
        outcome = {"status": "done", "report_id": report["id"], "error": None}
    except HTTPException as exc:
        _bump("scans_failed")
        outcome = {"status": "failed", "report_id": None,
                   "error": exc.detail if isinstance(exc.detail, str) else "The scan could not be completed."}
    except Exception as exc:  # noqa: BLE001  # worker safety net: convert any failure to a job outcome, never leak internals
        _bump("scans_failed")
        log.warning("async scan job failed stage=execution error_type=%s request_id=%s", type(exc).__name__, _rid())
        outcome = {"status": "failed", "report_id": None, "error": "The site could not be scanned safely. Try again later."}
    finally:
        _scan_slots.release()
    with _jobs_lock:
        _jobs[job_id].update(outcome)


@app.post("/api/scans/async", status_code=202)
def create_scan_async(payload: ScanRequest, request: Request) -> dict:
    """Queue a website scan; poll GET /api/scan-jobs/{id} for the report id."""
    if payload.consent is not True:
        raise HTTPException(400, "Please confirm that you own this site or have permission to scan it.")
    client_ip = _client_ip(request)
    _rate_limit(client_ip)
    job_id = str(uuid4())
    with _jobs_lock:
        _prune_jobs_locked()
        full = _active_jobs_locked() >= _MAX_ACTIVE_JOBS
        if not full:
            _jobs[job_id] = {"job_id": job_id, "status": "queued", "report_id": None, "error": None}
    if full:
        _refund_rate_limit(client_ip)
        raise HTTPException(503, "Scan capacity is busy. Please try again later.", headers={"Retry-After": "5"})
    _job_executor.submit(_run_scan_job, job_id, payload, _rid())
    _bump("jobs_total")
    return {"job_id": job_id, "status": "queued"}


def _run_code_scan_job(job_id: str, payload: CodeScanRequest, request_id: str = "-") -> None:
    _request_id_ctx.set(request_id)
    with _jobs_lock:
        _jobs[job_id]["status"] = "running"
    _scan_slots.acquire()
    try:
        report = _create_code_report(payload)
        _bump("code_scans_total")
        outcome = {"status": "done", "report_id": report["id"], "error": None}
    except HTTPException as exc:
        _bump("code_scans_failed")
        outcome = {"status": "failed", "report_id": None,
                   "error": exc.detail if isinstance(exc.detail, str) else "The scan could not be completed."}
    except Exception as exc:  # noqa: BLE001  # worker safety net: convert any failure to a job outcome, never leak internals
        _bump("code_scans_failed")
        log.warning("async code scan job failed stage=execution error_type=%s request_id=%s", type(exc).__name__, _rid())
        outcome = {"status": "failed", "report_id": None, "error": "The repository could not be scanned safely. Try again later."}
    finally:
        _scan_slots.release()
    with _jobs_lock:
        _jobs[job_id].update(outcome)


@app.post("/api/code-scans/async", status_code=202)
def create_code_scan_async(payload: CodeScanRequest, request: Request) -> dict:
    """Queue a repository scan; poll GET /api/scan-jobs/{id} for the report id."""
    if payload.consent is not True:
        raise HTTPException(400, "Please confirm that you own this repository or have permission to scan it.")
    client_ip = _client_ip(request)
    _rate_limit(client_ip)
    job_id = str(uuid4())
    with _jobs_lock:
        _prune_jobs_locked()
        full = _active_jobs_locked() >= _MAX_ACTIVE_JOBS
        if not full:
            _jobs[job_id] = {"job_id": job_id, "status": "queued", "report_id": None, "error": None}
    if full:
        _refund_rate_limit(client_ip)
        raise HTTPException(503, "Scan capacity is busy. Please try again later.", headers={"Retry-After": "5"})
    _job_executor.submit(_run_code_scan_job, job_id, payload, _rid())
    _bump("jobs_total")
    return {"job_id": job_id, "status": "queued"}


@app.get("/api/scan-jobs/{job_id}")
def read_scan_job(job_id: str) -> dict:
    with _jobs_lock:
        job = _jobs.get(job_id)
        snapshot = dict(job) if job is not None else None
    if snapshot is None:
        raise HTTPException(404, "Scan job not found.")
    return snapshot


@app.delete("/api/scans/{scan_id}", status_code=204)
def delete_scan(scan_id: str, request: Request) -> Response:
    """Delete a report early (requires unlock cookie when the paid tier is on)."""
    if not _is_unlocked(scan_id, None, request):
        raise HTTPException(402, "Unlock this report before deleting it.")
    _rate_limit("delete:" + _client_ip(request), 30)
    try:
        deleted = delete_report(scan_id)
    except (sqlite3.Error, OSError) as exc:
        log.warning("report delete failed stage=storage error_type=%s request_id=%s", type(exc).__name__, _rid())
        raise HTTPException(503, "The report could not be deleted. Please try again later.") from exc
    if not deleted:
        raise HTTPException(404, "Report not found.")
    _bump("deletions_total")
    return Response(status_code=204)


@app.get("/metrics")
def metrics() -> Response:
    """Value-free Prometheus-style counters for operators (scrape internally only)."""
    with _METRICS_LOCK:
        snapshot = dict(_METRICS)
    body = "".join(f"evidara_{name} {value}\n" for name, value in sorted(snapshot.items()))
    return Response(body, media_type="text/plain; version=0.0.4; charset=utf-8")
