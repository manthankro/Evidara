import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from evidara import main
from evidara.paywall import code_is_valid, unlock_code

SECRET = "s" * 20


def issue(check_id, severity):
    return {"check_id": check_id, "severity": severity, "title": f"Title {check_id}",
            "explanation": f"SECRET-EXPLANATION-{check_id}", "fix": f"SECRET-FIX-{check_id}",
            "owner": "Website developer", "confidence": "high"}


FINDINGS = [issue("exposed_env_file", "critical"), issue("https", "high"), issue("spf", "high"),
            issue("dmarc", "medium"), issue("header_referrer-policy", "low"),
            {**issue("tls_valid", "info"), "explanation": "Certificate is valid."}]


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("EVIDARA_DATA_DIR", str(tmp_path))
    monkeypatch.setattr("evidara.checks.public_addresses", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(main, "run_checks", lambda *a: [dict(f) for f in FINDINGS])
    main._requests.clear()
    with TestClient(main.app) as c:
        yield c


def create(client):
    return client.post("/api/scans", json={"url": "example.com", "consent": True}).json()


def test_gate_off_without_secret(client, monkeypatch):
    monkeypatch.delenv("EVIDARA_UNLOCK_SECRET", raising=False)
    report = create(client)
    assert report["locked"] is False and "SECRET-FIX-dmarc" in str(report)
    assert client.get(f"/api/scans/{report['id']}/export.pdf").status_code == 200


def test_locked_report_leaks_nothing(client, monkeypatch):
    monkeypatch.setenv("EVIDARA_UNLOCK_SECRET", SECRET)
    created = create(client)
    for report in (created, client.get(f"/api/scans/{created['id']}").json()):
        assert report["locked"] is True and report["locked_count"] == 2 and report["free_issue_count"] == 3
        text = str(report)
        for free in ("exposed_env_file", "https", "spf"):
            assert f"SECRET-FIX-{free}" in text
        for hidden in ("dmarc", "header_referrer-policy"):
            assert f"SECRET-FIX-{hidden}" not in text and f"SECRET-EXPLANATION-{hidden}" not in text
        assert "Certificate is valid." in text  # informational context stays visible
        assert len(report["analysis"]["fix_first"]) == 3
        assert [f["locked"] for f in report["findings"] if f["check_id"] == "dmarc"] == [True]
    for route in ("export.json", "export.pdf"):
        assert client.get(f"/api/scans/{created['id']}/{route}").status_code == 402


def test_correct_code_unlocks_everything(client, monkeypatch):
    monkeypatch.setenv("EVIDARA_UNLOCK_SECRET", SECRET)
    report = create(client)
    code = unlock_code(report["id"], SECRET)
    full = client.get(f"/api/scans/{report['id']}", params={"unlock": code.lower()}).json()
    assert full["locked"] is False and "SECRET-FIX-dmarc" in str(full) and len(full["analysis"]["fix_first"]) == 5
    assert client.get(f"/api/scans/{report['id']}/export.json", params={"unlock": code}).status_code == 200
    assert client.get(f"/api/scans/{report['id']}/export.pdf", params={"unlock": code}).content.startswith(b"%PDF")


def test_code_is_bound_to_report_and_wrong_codes_are_limited(client, monkeypatch):
    monkeypatch.setenv("EVIDARA_UNLOCK_SECRET", SECRET)
    first = create(client)
    other = unlock_code("00000000-0000-0000-0000-000000000000", SECRET)
    assert not code_is_valid(first["id"], other, SECRET)
    wrong = client.get(f"/api/scans/{first['id']}", params={"unlock": other}).json()
    assert wrong["locked"] is True and wrong["unlock_invalid"] is True
    assert not code_is_valid(first["id"], "éééé-éééé-éééé", SECRET)
    non_ascii = client.get(f"/api/scans/{first['id']}", params={"unlock": "éééé-éééé-éééé"})
    assert non_ascii.status_code == 200 and non_ascii.json()["locked"] is True and non_ascii.json()["unlock_invalid"] is True
    main._requests.clear()
    statuses = [client.get(f"/api/scans/{first['id']}", params={"unlock": f"BAD{i}"}).status_code for i in range(32)]
    assert statuses[:30] == [200] * 30 and 429 in statuses[30:]


def test_unlock_cli():
    env = {"EVIDARA_UNLOCK_SECRET": SECRET, "PATH": ""}
    rid = "11111111-1111-1111-1111-111111111111"
    run = subprocess.run([sys.executable, "-m", "evidara.unlock", rid], check=False, capture_output=True, text=True, env=env)
    assert run.stdout.strip() == unlock_code(rid, SECRET) and run.returncode == 0
    bad = subprocess.run([sys.executable, "-m", "evidara.unlock", "nope"], check=False, capture_output=True, text=True, env=env)
    assert bad.returncode == 2
