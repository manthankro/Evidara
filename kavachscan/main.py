"""KavachScan web app and JSON API."""

from __future__ import annotations

import os
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic
from urllib.parse import urlparse
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .checks import run_checks, validate_target
from .scoring import score_findings
from .storage import get_report, initialize, save_report

DISCLOSURE_VERSION = "2026-10-28-v1"
STATIC = Path(__file__).parent / "static"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    initialize()
    yield


app = FastAPI(title="KavachScan", version="0.1.0",
              description="Consent-based passive public website security checks.", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC), name="static")
_requests: dict[str, deque[float]] = defaultdict(deque)


class ScanRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)
    consent: bool


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "service": "kavachscan"}


def _rate_limit(key: str) -> None:
    now = monotonic()
    bucket = _requests[key]
    while bucket and now - bucket[0] > 3600:
        bucket.popleft()
    maximum = int(os.getenv("KAVACHSCAN_MAX_SCANS_PER_HOUR", "5"))
    if len(bucket) >= maximum:
        raise HTTPException(429, "Scan limit reached. Please try again later.")
    bucket.append(now)


@app.post("/api/scans")
def create_scan(payload: ScanRequest, request: Request) -> dict:
    if payload.consent is not True:
        raise HTTPException(400, "Please confirm that you own this site or have permission to scan it.")
    client_ip = request.client.host if request.client else "unknown"
    _rate_limit(client_ip)
    try:
        url = validate_target(payload.url)
        started = monotonic()
        findings = run_checks(url, float(os.getenv("KAVACHSCAN_TIMEOUT_SECONDS", "8")),
                              os.getenv("KAVACHSCAN_USER_AGENT", "KavachScan/0.1 (authorized passive checks)"))
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except Exception as exc:
        raise HTTPException(502, "The site could not be scanned safely. Check the URL and try again.") from exc
    score, grade = score_findings(findings)
    now = datetime.now(UTC).isoformat()
    report = {"id": str(uuid4()), "url": url, "domain": urlparse(url).hostname,
              "created_at": now, "consented_at": now, "disclosure_version": DISCLOSURE_VERSION,
              "score": score, "grade": grade, "elapsed_ms": round((monotonic()-started)*1000),
              "findings": findings}
    save_report(report)
    return report


@app.get("/api/scans/{scan_id}")
def read_scan(scan_id: str) -> dict:
    report = get_report(scan_id)
    if report is None:
        raise HTTPException(404, "Report not found.")
    return report


@app.get("/api/scans/{scan_id}/export.json")
def export_scan(scan_id: str) -> JSONResponse:
    report = get_report(scan_id)
    if report is None:
        raise HTTPException(404, "Report not found.")
    return JSONResponse(report, headers={"Content-Disposition": f'attachment; filename="kavachscan-{scan_id}.json"'})
