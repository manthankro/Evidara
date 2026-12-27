import httpx
import pytest

from evidara import code_scan
from evidara.browser_scan import analyze_events
from evidara.code_scan import dependency_findings, parse_repo, scan_files

KEY = "sk_live_" + "a1" * 12  # built at run time; not a real key


def ids(findings):
    return {f["check_id"] for f in findings}


def test_repo_url_parsing():
    assert parse_repo("https://github.com/o/r.git") == ("o", "r")
    assert parse_repo("github.com/o/r") == parse_repo("www.github.com/o/r/") == ("o", "r")
    for bad in ("http://github.com/o/r", "https://evil.com/o/r", "https://github.com/o/r/../x",
                "https://github.com/../r", "https://github.com/o/..", "https://github.com/./r",
                "https://github.com/o/r?x=1", "git@github.com:o/r.git"):
        with pytest.raises(ValueError):
            parse_repo(bad)


def test_code_rules_and_precision(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "app.js").write_text(
        f'const k = "{KEY}";\nel.innerHTML = userInput;\neval(code);\n'
        'db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);\n'
        'const ok = db.query("SELECT * FROM users WHERE id = $1", [id]);\n'
        'const password = process.env.PASSWORD_VALUE_HERE;\n')
    (tmp_path / "views.py").write_text('requests.get(u, verify=False)\ncursor.execute(f"DELETE FROM t WHERE id={x}")\napp.run(debug=True)\n')
    (tmp_path / ".env").write_text("DB_PASSWORD=hunter2\n")
    (tmp_path / ".env.example").write_text("DB_PASSWORD=\n")
    found = scan_files(tmp_path)
    assert {"committed_env_file", "code_secret_stripe_live_secret_key", "code_html_injection", "code_eval",
            "code_sql_concat", "code_tls_disabled", "code_debug_on"} <= ids(found)
    sql = next(f for f in found if f["check_id"] == "code_sql_concat")
    assert "src/app.js:4" in sql["explanation"] and "src/app.js:5" not in sql["explanation"]
    assert "code_hardcoded_secret" not in ids(found)
    assert KEY not in str(found)


def test_clean_repo_and_skipped_folders(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("eval(x)")
    (tmp_path / "ok.py").write_text("print('hello')\n")
    assert scan_files(tmp_path) == []


def test_dependencies(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==0.12\nrequests>=2\n")
    seen = {}

    def handler(request):
        seen["body"] = request.read()
        return httpx.Response(200, json={"results": [{"vulns": [{"id": "GHSA-1"}, {"id": "CVE-2"}]}]})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        found = dependency_findings(tmp_path, client)
        assert not client.is_closed
    assert [f["check_id"] for f in found] == ["vulnerable_dependency"] and "GHSA-1" in found[0]["explanation"]
    assert b"flask" in seen["body"] and b"requests" not in seen["body"]
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(500))) as down:
        assert ids(dependency_findings(tmp_path, down)) == {"dependency_check_incomplete"}
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"results": "bad"}))) as bad:
        assert ids(dependency_findings(tmp_path, bad)) == {"dependency_check_incomplete"}
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"results": [{"vulns": [123, {"no_id": True}]}]}))) as odd:
        assert dependency_findings(tmp_path, odd) == []


def test_clone_failure_is_safe(monkeypatch):
    monkeypatch.setattr(code_scan, "clone", lambda *a: (_ for _ in ()).throw(ValueError("x")))
    with pytest.raises(ValueError):
        code_scan.scan_repository("https://github.com/o/r")


def ev(url, status=200, **kw):
    return {"kind": "response", "url": url, "status": status, "method": "GET", "type": "fetch",
            "content_type": "application/json", "ms": 100, "body": "", **kw}


def test_browser_analysis():
    events = [ev("https://a.com/api/users", content_type="application/JSON", body='{"email": "x@y.z"}'),
              ev("https://a.com/api/boom", 500),
              ev("https://a.com/api/slow", ms=5000), ev("https://cdn.com/x", body='{"email":"a"}'),
              {"kind": "console", "text": "Uncaught TypeError at https://a.com/x.js?token=1"}]
    events += [{"kind": "request", "url": f"https://a.com/api/poll?i={i}", "method": "GET"} for i in range(20)]
    found = analyze_events(events, "A.com")
    assert ids(found) == {"endpoints_observed", "anonymous_sensitive_data", "request_loop", "api_server_errors",
                          "slow_api", "browser_errors"}
    assert "token=1" not in str(found) and "cdn.com" not in str(found)


def test_quiet_page_has_no_problem_findings():
    events = [ev("https://a.com/api/items", body='{"name": "pen", "token": null, "email": false}')]
    events += [{"kind": "request", "url": "https://cdn.example/pixel", "method": "GET"} for _ in range(20)]
    assert ids(analyze_events(events, "a.com")) == {"endpoints_observed"}


def test_code_scan_api_sets_no_store_and_canonical_url(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from evidara import main
    monkeypatch.setenv("EVIDARA_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("EVIDARA_UNLOCK_SECRET", raising=False)
    monkeypatch.setattr(main, "scan_repository", lambda url: ("github.com/o/r", []))
    main._requests.clear()
    with TestClient(main.app) as client:
        response = client.post("/api/code-scans", json={"repo_url": "https://github.com/o/r.git", "consent": True})
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["url"] == "https://github.com/o/r"
