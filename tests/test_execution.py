import asyncio
import sys
import time

import httpx
import pytest

from kavachscan.execution import ScanDeadlineExceeded, _execute, run_checks
from kavachscan.main import app


def test_whole_scan_deadline_stops_a_real_child_process():
    started = time.monotonic()
    with pytest.raises(ScanDeadlineExceeded):
        _execute([sys.executable, "-c", "import time; time.sleep(30)"], {}, .15)
    assert time.monotonic() - started < 3


def test_invalid_target_fails_in_real_subprocess_without_network():
    with pytest.raises(ValueError, match="public website"):
        run_checks("http://127.0.0.1", 1, "KavachScan fixture")


@pytest.mark.parametrize("value", ["nan", "inf", "0", "1000"])
def test_invalid_deadline_cannot_remove_bounds(monkeypatch, value):
    monkeypatch.setenv("KAVACHSCAN_SCAN_DEADLINE_SECONDS", value)
    with pytest.raises(RuntimeError, match="deadline"):
        run_checks("https://example.test", 8, "Fixture")


def test_timed_out_scan_never_saves_a_report_and_releases_capacity(monkeypatch):
    def timeout(*args):
        raise ScanDeadlineExceeded()

    from collections import defaultdict, deque
    monkeypatch.setattr("kavachscan.main._requests", defaultdict(deque))
    monkeypatch.setattr("kavachscan.main.run_checks", timeout)
    monkeypatch.setattr("kavachscan.main.save_report", lambda _: pytest.fail("No partial report may be saved"))

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            for _ in range(3):
                r = await client.post("/api/scans", json={"url": "https://example.test", "consent": True})
                assert r.status_code == 504
                assert r.headers["cache-control"] == "no-store"
    asyncio.run(exercise())


def test_actual_streamed_body_limit_and_privacy_headers():
    async def chunks():
        yield b'{"url":"'
        yield b"a" * 8192
        yield b'","consent":true}'

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            r = await client.post("/api/scans", content=chunks(), headers={"content-type": "application/json", "content-length": "1"})
            assert r.status_code == 413
            assert r.headers["cache-control"] == "no-store"
            assert r.headers["referrer-policy"] == "no-referrer"
            assert "a" * 20 not in r.text
    asyncio.run(exercise())


def test_worker_output_failure_is_not_a_success():
    with pytest.raises(RuntimeError):
        _execute([sys.executable, "-c", "raise SystemExit(1)"], {}, 2)
