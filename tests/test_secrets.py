import base64
import json

from fastapi.testclient import TestClient

from evidara import checks
from evidara.main import app
from evidara.secret_patterns import secret_types

# Built at run time so the repository holds nothing that looks like a real key.
FAKE = "sk_live_" + "a1" * 12


def jwt(role):
    payload = base64.urlsafe_b64encode(json.dumps({"role": role}).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJIUzI1NiJ9.{payload}.signature"


def test_patterns():
    assert secret_types(FAKE) == ["Stripe live secret key"]
    assert secret_types(jwt("service_role")) == ["Supabase service_role key"]
    assert secret_types(jwt("anon")) == []
    assert secret_types(".sk-circle-fade-dot-before-animation-delay-long{}") == []


def test_only_same_host_scripts_and_no_values(monkeypatch):
    seen = []

    def fetch(url, *args):
        seen.append(url)
        return f'key="{FAKE}"', True

    monkeypatch.setattr(checks, "_fetch_script", fetch)
    html = '<script src="/a.js"></script><script src="https://other.example/b.js"></script>'
    findings = checks.secret_findings(html, "https://example.com/", 5, "test")
    assert seen == ["https://example.com/a.js"]
    assert [f["severity"] for f in findings] == ["critical"]
    assert FAKE not in str(findings)


def test_unreadable_script_is_reported(monkeypatch):
    monkeypatch.setattr(checks, "_fetch_script", lambda *a: ("", False))
    findings = checks.secret_findings('<script src="a.js"></script>', "https://example.com/", 5, "t")
    assert [f["check_id"] for f in findings] == ["secret_check_incomplete"]


def test_booking_config(monkeypatch):
    client = TestClient(app)
    monkeypatch.delenv("EVIDARA_BOOKING_EMAIL", raising=False)
    assert client.get("/api/config").json() == {"booking_email": None, "docs_enabled": True, "github_pr_enabled": False}
    monkeypatch.setenv("EVIDARA_BOOKING_EMAIL", "hello@example.com")
    assert client.get("/api/config").json() == {"booking_email": "hello@example.com", "docs_enabled": True, "github_pr_enabled": False}


def test_fetch_script_caps_oversized_chunk(monkeypatch):
    import httpx

    class BigStream(httpx.SyncByteStream):
        def __iter__(self):
            yield b"a" * (checks.MAX_SCRIPT_BYTES + 5000)

    class FakeTransport(httpx.BaseTransport):
        def handle_request(self, request):
            return httpx.Response(200, headers={"Content-Encoding": "Identity"}, stream=BigStream(), request=request)

    monkeypatch.setattr(checks, "public_addresses", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(checks, "_PinnedHTTPTransport", lambda *args: FakeTransport())
    code, whole = checks._fetch_script("https://example.com/app.js", "example.com", 5, "test")
    assert len(code) == checks.MAX_SCRIPT_BYTES and whole is False
