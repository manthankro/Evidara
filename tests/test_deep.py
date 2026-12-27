import pytest

from evidara import checks, deep_checks
from evidara.deep_checks import deep_findings, ownership_token, verify_ownership

SECRET = "x" * 20


@pytest.fixture(autouse=True)
def no_browser(monkeypatch):
    """Keep these unit tests independent of whether Playwright is installed."""
    monkeypatch.setattr("evidara.browser_scan.browser_findings", lambda url, timeout, *a, **k: [])


def test_token_is_stable_and_domain_specific():
    assert ownership_token("a.com", SECRET) == ownership_token("A.com", SECRET)
    assert ownership_token("a.com", SECRET) != ownership_token("b.com", SECRET)
    assert ownership_token("a.com", SECRET) != ownership_token("a.com", "y" * 20)


def test_verify_via_dns_and_via_file(monkeypatch):
    token = ownership_token("a.com", SECRET)
    monkeypatch.setattr(checks, "_dns", lambda n, k: ["evidara-verify=" + token])
    assert verify_ownership("a.com", token, 5, "t")
    monkeypatch.setattr(checks, "_dns", lambda n, k: [])
    monkeypatch.setattr(deep_checks, "get_small", lambda *a, **k: (200, {}, token))
    assert verify_ownership("a.com", token, 5, "t")
    monkeypatch.setattr(deep_checks, "get_small", lambda *a, **k: (200, {}, "other"))
    assert not verify_ownership("a.com", token, 5, "t")
    monkeypatch.setattr(deep_checks, "get_small", lambda *a, **k: None)
    assert not verify_ownership("a.com", token, 5, "t")


def fake(responses):
    def get(url, host, timeout, ua, headers=None):
        return responses.get(url.split("a.com", 1)[1])
    return get


def test_deep_findings(monkeypatch):
    monkeypatch.setattr(deep_checks, "get_small", fake({
        "/.env": (200, {}, "DB_PASSWORD=hunter2\n"),
        "/.git/config": (200, {}, "[core]\n"),
        "/app.js.map": (200, {}, '{"sources":[]}'),
        "/": (200, {"access-control-allow-origin": "https://evidara-probe.invalid",
                    "access-control-allow-credentials": "true"}, ""),
    }))
    ids = {f["check_id"] for f in deep_findings("a.com", "https://a.com/", '<script src="/app.js"></script>', 5, "t")}
    assert ids == {"ownership_verified", "exposed_env_file", "exposed_git_folder",
                   "public_source_maps", "cors_reflects_origin"}


def test_clean_site_and_spa_fallback_are_not_flagged(monkeypatch):
    monkeypatch.setattr(deep_checks, "get_small", fake({"/.env": (200, {}, "<html>app</html>"),
                                                         "/.git/config": (404, {}, "")}))
    ids = [f["check_id"] for f in deep_findings("a.com", "https://a.com/", "", 5, "t")]
    assert ids == ["ownership_verified"]


def test_deep_requires_secret_and_proof(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from evidara.main import app
    monkeypatch.setenv("EVIDARA_DATA_DIR", str(tmp_path))
    monkeypatch.setattr("evidara.checks.public_addresses", lambda host: ["93.184.216.34"])
    with TestClient(app) as client:
        monkeypatch.delenv("EVIDARA_VERIFY_SECRET", raising=False)
        body = {"url": "example.com", "consent": True, "deep": True}
        assert client.post("/api/scans", json=body).status_code == 400
        assert client.post("/api/verification", json=body).status_code == 400
        monkeypatch.setenv("EVIDARA_VERIFY_SECRET", SECRET)
        verification = client.post("/api/verification", json=body)
        assert verification.headers["cache-control"] == "no-store"
        proof = verification.json()
        assert proof["dns_value"] == "evidara-verify=" + ownership_token("example.com", SECRET)
        def deny(*args):
            raise PermissionError
        monkeypatch.setattr("evidara.main.run_checks", deny)
        assert client.post("/api/scans", json=body).status_code == 403


@pytest.mark.parametrize("path", ["/.env", "/.git/config"])
def test_get_small_refuses_other_hosts(path):
    assert deep_checks.get_small("https://evil.com" + path, "a.com", 5, "t") is None
