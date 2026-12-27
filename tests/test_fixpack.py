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
