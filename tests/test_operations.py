"""Operations tests: deletion, backup, metrics, request IDs, async jobs, CLIs."""

import sqlite3
import subprocess
import time
import uuid

import pytest
from fastapi.testclient import TestClient

from evidara import execution, main, storage
from evidara.checks import finding

SECRET = "h" * 20


@pytest.fixture()
def api_client(monkeypatch, tmp_path):
    monkeypatch.setenv("EVIDARA_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("EVIDARA_UNLOCK_SECRET", raising=False)
    monkeypatch.setattr("evidara.checks.public_addresses", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(main, "run_checks", lambda *a: [
        finding("spf", "high", "SPF missing", "why", "fix", "Email administrator", "high")])
    main._requests.clear()
    main._jobs.clear()
    with TestClient(main.app) as client:
        yield client
    main._requests.clear()
    main._jobs.clear()


def make_scan(client):
    response = client.post("/api/scans", json={"url": "example.com", "consent": True})
    assert response.status_code == 200
    return response.json()["id"]


def test_delete_report_bearer_flow(api_client):
    rid = make_scan(api_client)
    assert api_client.delete(f"/api/scans/{rid}").status_code == 204
    assert api_client.get(f"/api/scans/{rid}").status_code == 404
    assert api_client.delete(f"/api/scans/{rid}").status_code == 404
    assert api_client.delete("/api/scans/not-a-uuid").status_code == 404


def test_delete_requires_unlock_cookie_when_locked(api_client, monkeypatch):
    monkeypatch.setenv("EVIDARA_UNLOCK_SECRET", SECRET)
    from evidara.paywall import unlock_code

    rid = make_scan(api_client)
    assert api_client.delete(f"/api/scans/{rid}").status_code == 402
    code = unlock_code(rid, SECRET)
    assert api_client.post(f"/api/scans/{rid}/unlock", json={"code": code}).status_code == 200
    assert api_client.delete(f"/api/scans/{rid}").status_code == 204


def test_backup_roundtrip_and_refuses_overwrite(monkeypatch, tmp_path):
    monkeypatch.setenv("EVIDARA_DATA_DIR", str(tmp_path / "data"))
    storage.initialize()
    rid = str(uuid.uuid4())
    storage.save_report({"id": rid, "url": "https://example.com", "domain": "example.com",
                         "created_at": "2026-12-27T00:00:00+00:00", "consented_at": "2026-12-27T00:00:00+00:00",
                         "disclosure_version": "t", "score": 92, "grade": "A", "elapsed_ms": 1,
                         "findings": [finding("spf", "high", "SPF missing", "why", "fix", "Email administrator", "high")]})
    dest = tmp_path / "snapshots" / "backup.db"
    storage.backup_report(dest)
    assert dest.exists()
    with sqlite3.connect(dest) as db:
        assert db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1
    with pytest.raises(FileExistsError):
        storage.backup_report(dest)


def test_backup_cli(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("EVIDARA_DATA_DIR", str(tmp_path / "data"))
    storage.initialize()
    from evidara.__main__ import main as cli_main

    dest = tmp_path / "cli-backup.db"
    assert cli_main(["backup", "--output", str(dest)]) == 0
    assert dest.exists()
    capsys.readouterr()
    assert cli_main(["backup", "--output", str(dest)]) == 1


def test_unlock_cli(monkeypatch, capsys):
    import sys

    from evidara import unlock as unlock_cli
    from evidara.paywall import unlock_code

    monkeypatch.delenv("EVIDARA_UNLOCK_SECRET", raising=False)
    monkeypatch.setattr(sys, "argv", ["evidara.unlock", str(uuid.uuid4())])
    assert unlock_cli.main() == 1  # secret not configured

    monkeypatch.setenv("EVIDARA_UNLOCK_SECRET", SECRET)
    monkeypatch.setattr(sys, "argv", ["evidara.unlock", "not-a-uuid"])
    assert unlock_cli.main() == 2
    capsys.readouterr()

    rid = str(uuid.uuid4())
    monkeypatch.setattr(sys, "argv", ["evidara.unlock", rid])
    assert unlock_cli.main() == 0
    assert capsys.readouterr().out.strip() == unlock_code(rid, SECRET)


def test_execution_deadline_validation(monkeypatch):
    monkeypatch.setenv("EVIDARA_SCAN_DEADLINE_SECONDS", "abc")
    with pytest.raises(RuntimeError):
        execution._validated_deadline("EVIDARA_SCAN_DEADLINE_SECONDS", 90, 5, 180)
    monkeypatch.setenv("EVIDARA_SCAN_DEADLINE_SECONDS", "9999")
    with pytest.raises(RuntimeError):
        execution._validated_deadline("EVIDARA_SCAN_DEADLINE_SECONDS", 90, 5, 180)
    monkeypatch.setenv("EVIDARA_SCAN_DEADLINE_SECONDS", "30")
    assert execution._validated_deadline("EVIDARA_SCAN_DEADLINE_SECONDS", 90, 5, 180) == 30.0


def test_kill_group_terminates_child():
    proc = subprocess.Popen(["sleep", "30"], start_new_session=True)
    try:
        execution._kill_group(proc)
        assert proc.wait(timeout=10) is not None
    finally:
        if proc.poll() is None:
            proc.kill()


def _metric(client, name):
    for line in client.get("/metrics").text.splitlines():
        key, _, value = line.partition(" ")
        if key == f"evidara_{name}":
            return int(value)
    raise AssertionError(f"metric {name} missing")


def test_metrics_and_request_id(api_client):
    before = _metric(api_client, "scans_total")
    make_scan(api_client)
    assert _metric(api_client, "scans_total") == before + 1

    echoed = api_client.get("/api/health", headers={"x-request-id": "abc12345-test"})
    assert echoed.headers["x-request-id"] == "abc12345-test"
    generated = api_client.get("/api/health", headers={"x-request-id": "x"})
    assert len(generated.headers["x-request-id"]) >= 8
    assert generated.headers["x-request-id"] != "x"


def test_async_scan_job_flow(api_client):
    created = api_client.post("/api/scans/async", json={"url": "example.com", "consent": True})
    assert created.status_code == 202
    job_id = created.json()["job_id"]
    deadline = time.monotonic() + 15
    job = {}
    while time.monotonic() < deadline:
        job = api_client.get(f"/api/scan-jobs/{job_id}").json()
        if job["status"] in ("done", "failed"):
            break
        time.sleep(0.05)
    assert job["status"] == "done", job
    report = api_client.get(f"/api/scans/{job['report_id']}")
    assert report.status_code == 200 and report.json()["score"] == 92
    assert _metric(api_client, "jobs_total") >= 1


def test_async_scan_job_failure_and_unknown(api_client, monkeypatch):
    def boom(*a):
        raise RuntimeError("synthetic failure")

    monkeypatch.setattr(main, "run_checks", boom)
    created = api_client.post("/api/scans/async", json={"url": "example.com", "consent": True})
    job_id = created.json()["job_id"]
    deadline = time.monotonic() + 15
    job = {}
    while time.monotonic() < deadline:
        job = api_client.get(f"/api/scan-jobs/{job_id}").json()
        if job["status"] in ("done", "failed"):
            break
        time.sleep(0.05)
    assert job["status"] == "failed"
    assert "synthetic" not in (job["error"] or "")  # internals never leak

    assert api_client.get(f"/api/scan-jobs/{uuid.uuid4()}").status_code == 404
    assert api_client.post("/api/scans/async", json={"url": "example.com", "consent": False}).status_code == 400


def test_async_queue_full_is_503(api_client, monkeypatch):
    monkeypatch.setattr(main, "_MAX_ACTIVE_JOBS", 0)
    response = api_client.post("/api/scans/async", json={"url": "example.com", "consent": True})
    assert response.status_code == 503


# ---------- browser collection with a fake Playwright ----------

class _FakePlaywrightError(Exception):
    pass


class _FakeRequest:
    def __init__(self, url, method="GET", resource_type="fetch"):
        self.url = url
        self.method = method
        self.resource_type = resource_type
        self.timing = {"responseEnd": 123}


class _FakeResponse:
    def __init__(self, url, status, headers, request, body=b""):
        self.url = url
        self.status = status
        self.headers = headers
        self.request = request
        self._body = body

    def body(self):
        return self._body


class _FakePage:
    def __init__(self, holder):
        self.holder = holder
        self.handlers = {}

    def on(self, event, callback):
        self.handlers.setdefault(event, []).append(callback)

    def route(self, pattern, callback):
        self.holder["route"] = callback

    def goto(self, url, wait_until=None, timeout=None):
        for request, response in self.holder.get("script", []):
            for callback in self.handlers.get("request", []):
                callback(request)
            if response is not None:
                for callback in self.handlers.get("response", []):
                    callback(response)
            for callback in self.handlers.get("requestfinished", []):
                callback(request)
        for callback in self.holder.get("console", []):
            for handler in self.handlers.get("console", []):
                handler(callback)

    class _Mouse:
        def wheel(self, *a):
            pass

    mouse = _Mouse()

    def wait_for_timeout(self, ms):
        pass


class _FakeRoute:
    def __init__(self, url):
        self.request = type("R", (), {"url": url})()
        self.action = None

    def continue_(self):
        self.action = "continue"

    def abort(self):
        self.action = "abort"


def _install_fake_playwright(monkeypatch, holder):
    import sys
    import types

    from evidara import browser_scan

    page = _FakePage(holder)

    class FakeContext:
        def new_page(self):
            return page

    class FakeBrowser:
        def new_context(self, **kwargs):
            holder["context_kwargs"] = kwargs
            return FakeContext()

        def close(self):
            holder["closed"] = True

    class FakeChromium:
        def launch(self, executable_path=None, args=None):
            holder["launch_executable"] = executable_path
            holder["launch_args"] = args
            return FakeBrowser()

    class FakePlaywright:
        chromium = FakeChromium()

    class FakeCM:
        def __enter__(self):
            return FakePlaywright()

        def __exit__(self, *a):
            return False

    module = types.ModuleType("playwright.sync_api")
    module.Error = _FakePlaywrightError
    module.sync_playwright = lambda: FakeCM()
    monkeypatch.setitem(sys.modules, "playwright", types.ModuleType("playwright"))
    monkeypatch.setitem(sys.modules, "playwright.sync_api", module)

    def fake_addresses(host):
        if host == "blocked.example":
            raise ValueError("blocked")
        return ["93.184.216.34"]

    monkeypatch.setattr(browser_scan, "public_addresses", fake_addresses)
    return page


def test_collect_events_with_fake_playwright(monkeypatch):
    from evidara import browser_scan

    holder = {}
    _install_fake_playwright(monkeypatch, holder)

    req1 = _FakeRequest("https://api.example.com/auth")
    resp1 = _FakeResponse("https://api.example.com/auth", 201,
                          {"content-type": "application/json", "content-length": "22"},
                          req1, b'{"access_token":"abc"}')
    req2 = _FakeRequest("https://api.example.com/chunked")
    resp2 = _FakeResponse("https://api.example.com/chunked", 200,
                          {"content-type": "application/json"},  # no content-length: never copied
                          req2, b'{"access_token":"abc"}')
    console_msg = type("M", (), {"type": "error", "text": "boom"})()
    holder["script"] = [(req1, resp1), (req2, resp2)]
    holder["console"] = [console_msg]

    events = browser_scan.collect_events("https://example.com/", 10)
    assert events is not None
    responses = [e for e in events if e["kind"] == "response"]
    assert responses[0]["body"] == '{"access_token":"abc"}'
    assert responses[0]["ms"] == 123
    assert responses[1]["body"] == ""  # chunked responses are not buffered
    assert any(e["kind"] == "console" and e["text"] == "boom" for e in events)

    # Target host is pinned in Chromium and service workers are blocked.
    assert any("MAP example.com 93.184.216.34" in arg for arg in holder["launch_args"])
    assert holder["context_kwargs"]["service_workers"] == "block"
    assert holder["closed"] is True

    # Route guard: data URLs pass, hosts failing public validation abort.
    route_handler = holder["route"]
    ok_route = _FakeRoute("data:text/plain,hi")
    route_handler(ok_route)
    assert ok_route.action == "continue"
    evil_route = _FakeRoute("https://blocked.example/x")
    route_handler(evil_route)
    assert evil_route.action == "abort"


def test_collect_events_without_browser(monkeypatch):
    import sys

    from evidara import browser_scan

    monkeypatch.setattr(browser_scan, "public_addresses", lambda host: ["93.184.216.34"])
    monkeypatch.setitem(sys.modules, "playwright.sync_api", None)  # force ImportError path
    monkeypatch.delitem(sys.modules, "playwright.sync_api", raising=False)
    # None in sys.modules makes `from playwright.sync_api import ...` raise ImportError.
    assert browser_scan.collect_events("https://example.com/", 5) is None
