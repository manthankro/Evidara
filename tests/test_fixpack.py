"""Phase 1 vibe-coder engine: framework detection, deep rules, fix-pack generation."""

import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from evidara import main
from evidara.checks import finding
from evidara.deep_audit import deep_findings
from evidara.fixpack import generate
from evidara.frameworks import detect_stack


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def rule_ids(findings):
    return {item["check_id"] for item in findings}


def test_framework_detection(tmp_path):
    write(tmp_path, "package.json", '{"dependencies": {"next": "14", "react": "18"}}')
    assert detect_stack(tmp_path) == "Next.js"
    write(tmp_path, "requirements.txt", "django==4.2\n")
    detected = detect_stack(tmp_path)
    assert "Next.js" in detected and "Django" in detected
    express = tmp_path / "expressonly"
    write(express, "package.json", '{"dependencies": {"express": "4"}}')
    assert detect_stack(express) == "Express"
    empty = tmp_path / "empty"
    empty.mkdir()
    assert detect_stack(empty) == "Unknown / mixed"


def test_deep_rules_positive_cases(tmp_path):
    write(tmp_path, "src/db.js",
          "await db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);\n")
    write(tmp_path, "src/auth.js",
          "localStorage.setItem('token', value);\n"
          "const code = Math.random().toString(36).slice(2);\n"
          "process.env.NEXT_PUBLIC_API_SECRET = 'x';\n")
    write(tmp_path, "src/server.js",
          "app.post('/api/delete', async (req, res) => { await db.delete(req.body.id); res.json({ok:true}); });\n"
          "app.use(cors({ origin: '*', credentials: true }));\n")
    write(tmp_path, "auth.py",
          "import hashlib\ndef check(password):\n    return hashlib.md5(password.encode()).hexdigest()\n")
    found = rule_ids(deep_findings(tmp_path))
    assert {"deep_sql_template", "deep_jwt_localstorage", "deep_math_random_token",
            "deep_client_secret", "deep_missing_auth", "deep_cors_credentials_wildcard",
            "deep_weak_hash_password"} <= found


def test_deep_rules_negative_cases(tmp_path):
    # Parameterised query, math.random for shuffling, hash of non-password data,
    # and a route protected by middleware must NOT fire.
    write(tmp_path, "src/db.js", "await db.query('SELECT * FROM users WHERE id = ?', [id]);\n")
    write(tmp_path, "src/game.js", "const shuffled = items.sort(() => Math.random() - 0.5);\n")
    write(tmp_path, "src/server.js",
          "app.post('/api/me', requireAuth, async (req, res) => { res.json({user: req.user}); });\n")
    write(tmp_path, "hash.py", "import hashlib\nvalue = hashlib.sha256(payload).hexdigest()\n")
    found = rule_ids(deep_findings(tmp_path))
    assert not ({"deep_sql_template", "deep_math_random_token", "deep_missing_auth",
                 "deep_weak_hash_password"} & found)


def test_deep_rules_skip_test_trees(tmp_path):
    write(tmp_path, "tests/test_auth.js", "localStorage.setItem('token', value);\n")
    assert deep_findings(tmp_path) == []


def test_fixpack_applies_verifies_and_diffs(tmp_path):
    write(tmp_path, "app.py", "import os\nfrom flask import Flask\napp.run(debug=True)\n")
    write(tmp_path, "src/token.js",
          "const t = Math.random().toString(36).slice(2);\nmodule.exports = t;\n")
    write(tmp_path, ".env", "DEBUG=True\n")
    before_app = (tmp_path / "app.py").read_text(encoding="utf-8")

    result = generate(tmp_path, [], 40)

    assert result["verified"] is True, result
    assert result["score_after"] > result["score_before"]
    applied_ids = {entry["check_id"] for entry in result["applied"]}
    assert {"code_debug_on", "deep_math_random_token", "committed_env_file"} <= applied_ids
    assert 'os.environ.get("DEBUG"' in result["patch"]
    assert "crypto.randomUUID()" in result["patch"]
    assert ".env" in result["patch"]
    # The user's original files are never modified.
    assert (tmp_path / "app.py").read_text(encoding="utf-8") == before_app
    assert not (tmp_path / ".gitignore").exists()


@pytest.fixture()
def api_client(monkeypatch, tmp_path):
    monkeypatch.setenv("EVIDARA_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.delenv("EVIDARA_UNLOCK_SECRET", raising=False)
    monkeypatch.setattr("evidara.checks.public_addresses", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(main, "run_checks", lambda *a: [
        finding("spf", "high", "SPF record was not found", "why", "fix", "Email administrator", "high")])
    main._requests.clear()
    main._jobs.clear()
    with TestClient(main.app) as client:
        yield client
    main._requests.clear()
    main._jobs.clear()


def test_fixpack_endpoint_end_to_end(api_client, monkeypatch, tmp_path):
    fixture_repo = tmp_path / "fixture-repo"
    write(fixture_repo, "app.py",
          "import os\nimport requests\napp.run(debug=True)\nrequests.get('https://x', verify=False)\n")
    write(fixture_repo, ".env", "DEBUG=True\n")

    def fake_scan(url):
        from evidara.code_scan import scan_files

        return "github.com/example/vibe-app", scan_files(fixture_repo)

    def fake_clone(owner, repo, destination):
        shutil.copytree(fixture_repo, Path(destination) / "repo")

    monkeypatch.setattr(main, "scan_repository", fake_scan)
    monkeypatch.setattr(main, "_git_clone", fake_clone)

    created = api_client.post("/api/code-scans",
                              json={"repo_url": "https://github.com/example/vibe-app", "consent": True})
    assert created.status_code == 200
    report_id = created.json()["id"]

    pack = api_client.post(f"/api/scans/{report_id}/fix-pack")
    assert pack.status_code == 200
    body = pack.json()
    assert body["verified"] is True
    assert body["score_after"] > body["score_before"]
    assert 'os.environ.get("DEBUG"' in body["patch"]


def test_fixpack_endpoint_rejects_website_reports(api_client):
    created = api_client.post("/api/scans", json={"url": "example.com", "consent": True})
    report_id = created.json()["id"]
    response = api_client.post(f"/api/scans/{report_id}/fix-pack")
    assert response.status_code == 422


def test_deep_rules_phase3_glitches(tmp_path):
    write(tmp_path, "routes/users.js",
          "app.post('/api/login', async (req,res)=>{ const u = await User.create({...req.body}); });\n"
          "for (const id of ids) { await db.query('SELECT 1'); }\n"
          "const fs = require('fs'); fs.readFileSync('x.json');\n"
          "app.post('/api/me', requireAuth, async (req,res)=>{ res.json({}); });\n")
    found = rule_ids(deep_findings(tmp_path))
    assert {"deep_missing_auth", "deep_mass_assignment", "deep_no_rate_limit_auth",
            "deep_n_plus_one", "deep_blocking_call"} <= found


def test_fixpack_generates_env_example_and_guided(tmp_path):
    write(tmp_path, "app.py",
          "import os\nKEY = os.environ.get('DATABASE_URL')\napp.run(debug=True)\n")
    write(tmp_path, "routes/api.js",
          "app.post('/api/x', async (req,res)=>{ db.query(`DELETE FROM t WHERE id=${req.params.id}`); });\n")
    write(tmp_path, ".env", "DEBUG=True\n")
    result = generate(tmp_path, [], 30)
    example = (tmp_path / ".env.example")
    assert not example.exists()  # only in the patch
    assert "DATABASE_URL=" in result["patch"]
    assert any(entry["check_id"] == "deep_env_example" for entry in result["applied"])
    guided_ids = {entry["check_id"] for entry in result["guided"]}
    assert "deep_sql_template" in guided_ids
    sql_guide = next(e for e in result["guided"] if e["check_id"] == "deep_sql_template")
    assert sql_guide["locations"] == ["routes/api.js:1"]
    assert result["files"]["app.py"] != (tmp_path / "app.py").read_text(encoding="utf-8")


def test_fixpack_bumps_pinned_dependency(tmp_path, monkeypatch):
    from evidara import fixpack
    from evidara.checks import finding as make_finding

    write(tmp_path, "requirements.txt", "requests==2.19.0\n")
    write(tmp_path, "app.py", "import requests\n")
    calls = {"n": 0}

    def fake_dep_findings(root):
        calls["n"] += 1
        if calls["n"] == 1:
            item = make_finding("vulnerable_dependency", "medium",
                                "requests 2.19.0 has known vulnerabilities",
                                "The OSV database lists 1 advisory(ies) for this version, for example CVE-1.",
                                "Upgrade.", "Developer", "high")
            item["fixed_version"] = "2.32.0"
            return [item]
        return []

    monkeypatch.setattr(fixpack, "dependency_findings", fake_dep_findings)
    result = generate(tmp_path, [], 96)
    assert "requests==2.32.0" in result["patch"]
    assert any(e.get("package") == "requests" for e in result["applied"])
    assert result["verified"] is True


def test_github_app_jwt_and_pr_flow(monkeypatch):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from evidara import github_app

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                           serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    priv_pem = key.private_bytes(serialization.Encoding.PEM,
                                 serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()).decode()
    monkeypatch.setenv("EVIDARA_GITHUB_APP_ID", "424242")
    monkeypatch.setenv("EVIDARA_GITHUB_APP_PRIVATE_KEY", priv_pem)

    token = github_app.mint_jwt("424242", priv_pem, now=1_700_000_000)
    header_b64, payload_b64, signature_b64 = token.split(".")
    import base64
    import json as _json

    def unb64(part):
        return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))

    payload = _json.loads(unb64(payload_b64))
    assert payload["iss"] == "424242"
    assert payload["exp"] - payload["iat"] == 600
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    pub = serialization.load_pem_public_key(pem.encode())
    pub.verify(unb64(signature_b64), f"{header_b64}.{payload_b64}".encode(),
               padding.PKCS1v15(), hashes.SHA256())  # raises if invalid

    calls = []

    def fake_call(method, path, tok, payload=None):
        calls.append((method, path, payload or {}))
        if path.startswith("/app/installations/"):
            assert tok.split(".")[0]  # JWT presented
            return {"token": "install-token"}
        if method == "GET" and path == "/repos/o/r":
            return {"default_branch": "main"}
        if method == "GET" and path.endswith("/git/ref/heads/main"):
            return {"object": {"sha": "base-sha"}}
        if method == "POST" and path.endswith("/git/refs"):
            assert payload["ref"] == "refs/heads/evidara/fixes-x"
            return {}
        if method == "GET" and "/contents/" in path:
            if "newfile.txt" in path:
                raise github_app.GitHubAppError("404")
            return {"sha": "existing-sha"}
        if method == "PUT" and "/contents/" in path:
            return {}
        if method == "POST" and path.endswith("/pulls"):
            assert payload["head"] == "evidara/fixes-x" and payload["base"] == "main"
            return {"html_url": "https://github.com/o/r/pull/7"}
        raise AssertionError(f"unexpected call {method} {path}")

    monkeypatch.setattr(github_app, "_call", fake_call)
    url = github_app.create_fix_pr(
        "o", "r", "123", {"app.py": "fixed\n", "newfile.txt": "hi\n"},
        "evidara/fixes-x", "Evidara fix pack", "Body")
    assert url == "https://github.com/o/r/pull/7"
    puts = [c for c in calls if c[0] == "PUT"]
    assert len(puts) == 2
    by_path = {c[1]: c[2] for c in puts}
    assert by_path["/repos/o/r/contents/app.py"]["sha"] == "existing-sha"
    assert "sha" not in by_path["/repos/o/r/contents/newfile.txt"]
    assert base64.b64decode(by_path["/repos/o/r/contents/app.py"]["content"]) == b"fixed\n"


def test_fixpack_pr_endpoint(api_client, monkeypatch, tmp_path):
    fixture_repo = tmp_path / "fixture-repo"
    write(fixture_repo, "app.py", "import os\napp.run(debug=True)\n")

    def fake_scan(url):
        from evidara.code_scan import scan_files

        return "github.com/example/vibe-app", scan_files(fixture_repo)

    def fake_clone(owner, repo, destination):
        shutil.copytree(fixture_repo, Path(destination) / "repo")

    monkeypatch.setattr(main, "scan_repository", fake_scan)
    monkeypatch.setattr(main, "_git_clone", fake_clone)
    created = api_client.post("/api/code-scans",
                              json={"repo_url": "https://github.com/example/vibe-app", "consent": True})
    report_id = created.json()["id"]

    # Unconfigured -> clear 503, no fake success.
    monkeypatch.delenv("EVIDARA_GITHUB_APP_ID", raising=False)
    monkeypatch.delenv("EVIDARA_GITHUB_APP_PRIVATE_KEY", raising=False)
    refused = api_client.post(f"/api/scans/{report_id}/fix-pack/pr",
                              json={"installation_id": "123", "consent": True})
    assert refused.status_code == 503

    monkeypatch.setenv("EVIDARA_GITHUB_APP_ID", "424242")
    monkeypatch.setenv("EVIDARA_GITHUB_APP_PRIVATE_KEY", "dummy-key-material")
    seen = {}

    def fake_create_pr(owner, repo, installation_id, files, branch, title, body):
        seen.update(owner=owner, repo=repo, installation_id=installation_id,
                    files=files, branch=branch, title=title)
        return "https://github.com/example/vibe-app/pull/3"

    monkeypatch.setattr(main, "_create_github_pr", fake_create_pr)
    ok = api_client.post(f"/api/scans/{report_id}/fix-pack/pr",
                         json={"installation_id": "123", "consent": True})
    assert ok.status_code == 200, ok.text
    assert ok.json()["pr_url"].endswith("/pull/3")
    assert seen["owner"] == "example" and seen["repo"] == "vibe-app"
    assert "app.py" in seen["files"]
    assert "debug=True" not in seen["files"]["app.py"]

    config = api_client.get("/api/config").json()
    assert config["github_pr_enabled"] is True


def test_monitors_crud_and_due_run(api_client, monkeypatch, tmp_path):
    from evidara import storage

    created = api_client.post("/api/monitors", json={
        "target": "https://github.com/example/vibe-app", "consent": True})
    assert created.status_code == 201
    monitor_id = created.json()["id"]
    token = created.json()["manage_token"]
    assert created.json()["kind"] == "code"

    assert api_client.get(f"/api/monitors/{monitor_id}").status_code == 404
    assert api_client.get(f"/api/monitors/{monitor_id}?token=wrong").status_code == 404
    fetched = api_client.get(f"/api/monitors/{monitor_id}?token={token}").json()
    assert fetched["active"] is True and fetched["last_score"] is None

    monkeypatch.setattr(main, "_create_code_report",
                        lambda payload: {"id": "report-1", "score": 42, "findings": []})
    monkeypatch.setattr(main, "due_monitor_ids", lambda now, limit=3: [monitor_id])
    main._run_due_monitors()

    stored = storage.get_monitor(monitor_id)
    assert stored["last_score"] == 42 and stored["last_report_id"] == "report-1"

    assert api_client.delete(f"/api/monitors/{monitor_id}?token={token}").status_code == 204
    assert api_client.get(f"/api/monitors/{monitor_id}?token={token}").json()["active"] is False

    assert api_client.post("/api/monitors", json={
        "target": "https://github.com/example/vibe-app", "consent": False}).status_code == 400
