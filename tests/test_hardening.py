"""Regression tests for the hardening/accuracy pass."""

import json
import sqlite3

import dns.exception
import httpx
import pytest
from fastapi.testclient import TestClient

from evidara import checks, code_scan, config, storage
from evidara.analyst import analyze
from evidara.browser_scan import _same_site, analyze_events
from evidara.checks import finding
from evidara.code_scan import dependency_findings
from evidara.config import ConfigError
from evidara.execution import _child_env, run_code_scan
from evidara.secret_patterns import secret_types

SECRET = "h" * 20


# ---------- config / client identity ----------

def test_config_rejects_bad_numbers_and_short_secrets(monkeypatch):
    monkeypatch.setenv("EVIDARA_MAX_SCANS_PER_HOUR", "abc")
    with pytest.raises(ConfigError):
        config.validate_config()
    monkeypatch.delenv("EVIDARA_MAX_SCANS_PER_HOUR", raising=False)
    monkeypatch.setenv("EVIDARA_UNLOCK_SECRET", "short")
    with pytest.raises(ConfigError):
        config.validate_config()
    monkeypatch.delenv("EVIDARA_UNLOCK_SECRET", raising=False)
    monkeypatch.setenv("EVIDARA_TIMEOUT_SECONDS", "999")
    with pytest.raises(ConfigError):
        config.max_scans_per_hour() if False else config.timeout_seconds()


def test_client_identity_only_trusts_configured_proxies(monkeypatch):
    monkeypatch.delenv("EVIDARA_TRUSTED_PROXIES", raising=False)
    # Direct client cannot spoof XFF.
    assert config.client_identity("203.0.113.9", "198.51.100.1") == "203.0.113.9"
    monkeypatch.setenv("EVIDARA_TRUSTED_PROXIES", "10.0.0.0/8")
    assert config.client_identity("10.1.2.3", "198.51.100.1, 10.9.9.9") == "198.51.100.1"
    assert config.client_identity("203.0.113.9", "198.51.100.1") == "203.0.113.9"
    assert config.client_identity("10.1.2.3", "not-an-ip") == "10.1.2.3"


def test_child_env_scrubs_operator_secrets(monkeypatch):
    monkeypatch.setenv("EVIDARA_UNLOCK_SECRET", "sentinel-unlock-secret")
    monkeypatch.setenv("EVIDARA_VERIFY_SECRET", "sentinel-verify-secret")
    monkeypatch.setenv("EVIDARA_CHROMIUM_PATH", "/usr/bin/chromium")
    env = _child_env()
    assert "EVIDARA_UNLOCK_SECRET" not in env and "EVIDARA_VERIFY_SECRET" not in env
    assert env["EVIDARA_CHROMIUM_PATH"] == "/usr/bin/chromium"


# ---------- storage ----------

def test_storage_wal_version_and_read_side_expiry(monkeypatch, tmp_path):
    monkeypatch.setenv("EVIDARA_DATA_DIR", str(tmp_path))
    storage.initialize()
    with storage.connection() as db:
        assert db.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert db.execute("PRAGMA user_version").fetchone()[0] == 1
    from datetime import UTC, datetime, timedelta
    from uuid import uuid4

    old = (datetime.now(UTC) - timedelta(days=91)).isoformat()
    rid = str(uuid4())
    storage.save_report({"id": rid, "url": "https://example.com", "domain": "example.com",
                         "created_at": old, "consented_at": old, "disclosure_version": "t",
                         "score": 100, "grade": "A", "elapsed_ms": 0, "findings": []})
    assert storage.get_report(rid) is None  # logically expired on read
    with storage.connection() as db:  # ...but not deleted by the read
        assert db.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 1
    assert storage.purge_expired() == 1


# ---------- checks precision ----------

def test_scheme_port_mismatch_rejected():
    for url in ("https://example.com:80", "http://example.com:443"):
        with pytest.raises(ValueError):
            checks.validate_target(url, resolve=False)


def test_www_apex_redirect_target_strips_query():
    assert checks._same_host_or_www("www.example.com", "example.com")
    assert checks._same_host_or_www("example.com", "www.example.com")
    assert not checks._same_host_or_www("example.com", "other.com")
    assert not checks._same_host_or_www("api.example.com", "example.com")
    target = checks._redirect_target("https://www.example.com/", "https://example.com/?next=/login#x")
    assert target == "https://example.com/"


def test_cert_expiry_classification():
    expired = {"notAfter": "Jan  1 00:00:00 2020 GMT", "notBefore": "Jan  1 00:00:00 2019 GMT"}
    assert checks._cert_expiry_finding(expired, verified=True)["check_id"] == "tls_expired"
    assert checks._cert_expiry_finding(expired, verified=True)["severity"] == "critical"
    assert checks._cert_expiry_finding(expired, verified=False)["check_id"] == "tls_expired"
    far = {"notAfter": "Jan  1 00:00:00 2999 GMT"}
    assert checks._cert_expiry_finding(far, verified=True)["check_id"] == "tls_valid"
    assert checks._cert_expiry_finding(far, verified=False)["check_id"] == "tls_certificate_invalid"


def test_dmarc_spaces_and_dns_dedupe(monkeypatch):
    def fake_dns(name, kind):
        if "_dmarc" in name:
            return ["v=DMARC1; p = reject"]
        if kind == "MX":
            return ["10 mail.example.com."]
        return []

    real_dns = checks._dns
    monkeypatch.setattr(checks, "_dns", fake_dns)
    ids = [f["check_id"] for f in checks.email_findings("example.com")]
    assert "dmarc_invalid" not in ids
    monkeypatch.setattr(checks, "_dns", real_dns)

    def fail(*a, **k):
        raise dns.exception.Timeout()

    monkeypatch.setattr("evidara.checks.dns.resolver.resolve", fail)
    findings = checks.email_findings("example.com")
    assert [f["check_id"] for f in findings] == ["dns_lookup_incomplete"]


def _run_with_cookie(monkeypatch, cookie):
    response = httpx.Response(200, headers={"content-type": "text/html", "set-cookie": cookie}, content=b"")
    monkeypatch.setattr("evidara.checks._http", lambda *a: (response, "", "https://example.com/", []))
    monkeypatch.setattr("evidara.checks.email_findings", lambda host: [])
    monkeypatch.setattr("evidara.checks.public_addresses", lambda host: ["93.184.216.34"])
    monkeypatch.setattr("evidara.checks._has_dnssec_key", lambda host: True)
    monkeypatch.setattr("evidara.checks._supports_legacy_tls", lambda *a: False)
    monkeypatch.setattr("evidara.checks._fetch_security_txt", lambda *a, **k: ("unknown", ""))
    monkeypatch.setattr("evidara.checks._connect_public", lambda *a: (_ for _ in ()).throw(OSError("fixture")))
    return checks.run_checks("https://example.com/", 1, "test")


def test_cookie_samesite_values(monkeypatch):
    good = _run_with_cookie(monkeypatch, "s=1; Secure; HttpOnly; SameSite=None; Path=/")
    assert "cookie_flags" not in [f["check_id"] for f in good]
    bad = _run_with_cookie(monkeypatch, "s=1; Secure; HttpOnly; SameSite=Banana; Path=/")
    assert "cookie_flags" in [f["check_id"] for f in bad]
    insecure = _run_with_cookie(monkeypatch, "s=1; HttpOnly; SameSite=None; Path=/")
    assert "cookie_flags" in [f["check_id"] for f in insecure]


# ---------- secrets / code scan ----------

def test_expanded_secret_patterns():
    assert "Google API key" in secret_types("AIza" + "A" * 35)
    assert "Slack token" in secret_types("xoxb-1234567890-abcdefgh")
    assert "npm access token" in secret_types("npm_" + "a" * 36)
    assert "PyPI token" in secret_types("pypi-AgEI" + "a" * 30)
    assert "private key" in secret_types("-----BEGIN DSA PRIVATE KEY-----\n" + "A" * 40)


def test_code_scan_config_files_and_minified(tmp_path):
    (tmp_path / "config.yaml").write_text("key: AKIA" + "A" * 16 + "\n")
    (tmp_path / "app.json").write_text(json.dumps({"k": "sk_live_" + "a1" * 12}))
    (tmp_path / "run.sh").write_text("export K=sk_live_" + "a1" * 12 + "\n")
    (tmp_path / "min.js").write_text("x" * 2500 + " eval(userInput)")
    (tmp_path / "fake.js").write_bytes(b"\x00\x01 sk_live_" + b"a1" * 12)
    ids = {f["check_id"] for f in code_scan.scan_files(tmp_path)}
    assert "code_secret_aws_access_key_id" in ids
    assert "code_secret_stripe_live_secret_key" in ids
    assert "code_eval" in ids


def test_dependency_truncation_and_mismatch_are_incomplete(tmp_path):
    (tmp_path / "requirements.txt").write_text("".join(f"pkg{i}==1.0\n" for i in range(1001)))

    def handler(request):
        body = json.loads(request.content)
        return httpx.Response(200, json={"results": [{}] * len(body["queries"])})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        found = dependency_findings(tmp_path, client)
    assert any(f["check_id"] == "dependency_check_incomplete" for f in found)

    (tmp_path / "requirements.txt").write_text("flask==0.12\n")

    def short_handler(request):
        return httpx.Response(200, json={"results": []})

    with httpx.Client(transport=httpx.MockTransport(short_handler)) as client:
        found = dependency_findings(tmp_path, client)
    assert [f["check_id"] for f in found] == ["dependency_check_incomplete"]


def test_pipfile_lock_parsed(tmp_path):
    (tmp_path / "Pipfile.lock").write_text(json.dumps({"default": {"flask": {"version": "==2.0.1"}}}))
    assert ("PyPI", "flask", "2.0.1") in code_scan._packages(tmp_path)


def test_run_code_scan_invalid_repo_in_child():
    with pytest.raises(ValueError):
        run_code_scan("https://evil.example/o/r")


# ---------- browser analysis ----------

def _ev(url, status=201, body='{"access_token":"abc"}', **kw):
    return {"kind": "response", "url": url, "status": status, "method": "GET", "type": "fetch",
            "content_type": "application/json", "ms": 1, "body": body, **kw}


def test_browser_subdomain_201_and_access_token():
    assert _same_site("api.example.com", "example.com")
    assert not _same_site("other.co.uk", "example.co.uk")
    assert _same_site("api.example.co.uk", "example.co.uk")
    found = analyze_events([_ev("https://api.example.com/auth")], "example.com")
    ids = {f["check_id"] for f in found}
    assert "anonymous_sensitive_data" in ids and "endpoints_observed" in ids


# ---------- analyst ----------

def test_analyst_partial_and_dedupe():
    dup = finding("dns_lookup_incomplete", "info", "A DNS check could not complete", "x", "y", "Dev", "low")
    result = analyze([dict(dup), dict(dup), finding("ownership_verified", "info", "verified", "x", "y")], 100, "A")
    assert result["coverage"]["partial"] is True
    assert result["coverage"]["notes"] == ["A DNS check could not complete"]
    clean = analyze([finding("tls_valid", "info", "ok", "x", "y")], 100, "A")
    assert clean["coverage"]["partial"] is False  # deep-not-run alone is not "partial"


# ---------- HTTP layer ----------

@pytest.fixture()
def api_client(monkeypatch, tmp_path):
    monkeypatch.setenv("EVIDARA_DATA_DIR", str(tmp_path))
    monkeypatch.setattr("evidara.checks.public_addresses", lambda host: ["93.184.216.34"])
    from evidara import main

    monkeypatch.setattr(main, "run_checks", lambda *a: [
        finding("spf", "high", "SPF missing", "why", "fix", "Email administrator", "high")])
    main._requests.clear()
    with TestClient(main.app) as client:
        yield client
    main._requests.clear()


def test_unlock_post_sets_cookie_and_unlocks(api_client, monkeypatch):
    monkeypatch.setenv("EVIDARA_UNLOCK_SECRET", SECRET)
    from evidara.paywall import unlock_code

    created = api_client.post("/api/scans", json={"url": "example.com", "consent": True}).json()
    rid = created["id"]
    assert created["locked"] is True
    assert api_client.post(f"/api/scans/{rid}/unlock", json={"code": "WRONG"}).status_code == 402
    ok = api_client.post(f"/api/scans/{rid}/unlock", json={"code": unlock_code(rid, SECRET)})
    assert ok.status_code == 200
    assert "httponly" in ok.headers.get("set-cookie", "").lower()
    assert api_client.get(f"/api/scans/{rid}").json()["locked"] is False  # cookie, no query needed
    assert api_client.get(f"/api/scans/{rid}/export.json").status_code == 200


def test_verification_requires_consent(api_client, monkeypatch):
    monkeypatch.setenv("EVIDARA_VERIFY_SECRET", SECRET)
    response = api_client.post("/api/verification", json={"url": "example.com", "consent": False})
    assert response.status_code == 400


def test_bad_rate_limit_config_is_503_not_500(api_client, monkeypatch):
    monkeypatch.setenv("EVIDARA_MAX_SCANS_PER_HOUR", "abc")
    response = api_client.post("/api/scans", json={"url": "example.com", "consent": True})
    assert response.status_code == 503
    assert api_client.get("/api/ready").status_code == 503


def test_security_headers_present(api_client):
    home = api_client.get("/")
    assert "camera=()" in home.headers["permissions-policy"]
    assert home.headers["x-frame-options"] == "DENY"


# ---------- CLI ----------

def test_cli_consent_output_and_validation(monkeypatch, capsys):
    import sys

    from evidara import cli

    monkeypatch.setattr(cli, "run_checks", lambda *a: [
        finding("spf", "high", "SPF missing", "why", "fix", "Email administrator", "high")])
    monkeypatch.setattr(sys, "argv", ["evidara.cli", "example.com", "--consent"])
    assert cli.main() == 0
    out = json.loads(capsys.readouterr().out)
    assert out["score"] == 92 and out["grade"] == "A"

    monkeypatch.setattr(sys, "argv", ["evidara.cli", "example.com"])
    with pytest.raises(SystemExit):
        cli.main()
    monkeypatch.setattr(sys, "argv", ["evidara.cli", "example.com", "--consent", "--timeout", "0"])
    with pytest.raises(SystemExit):
        cli.main()


def test_serve_entrypoint_disables_access_log(monkeypatch):
    import uvicorn

    from evidara.__main__ import main as serve_main

    captured = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: captured.update(kw))
    assert serve_main(["serve", "--host", "127.0.0.1", "--port", "8765"]) == 0
    assert captured == {"host": "127.0.0.1", "port": 8765, "access_log": False, "reload": False}


def test_storage_rejects_newer_schema(monkeypatch, tmp_path):
    monkeypatch.setenv("EVIDARA_DATA_DIR", str(tmp_path))
    storage.initialize()
    with sqlite3.connect(tmp_path / "evidara.db") as db:
        db.execute("PRAGMA user_version = 99")
    with pytest.raises(RuntimeError):
        storage.initialize()
