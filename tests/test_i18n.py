"""Localization tests: finding translations, scoring by occurrences, async code scans."""

import time

import pytest
from fastapi.testclient import TestClient

from evidara import main
from evidara.checks import finding
from evidara.i18n import localized_finding
from evidara.scoring import score_findings


@pytest.fixture()
def api_client(monkeypatch, tmp_path):
    monkeypatch.setenv("EVIDARA_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("EVIDARA_UNLOCK_SECRET", raising=False)
    monkeypatch.setattr("evidara.checks.public_addresses", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(main, "run_checks", lambda *a: [
        finding("spf", "high", "SPF record was not found", "The DNS answer contained no recognizable SPF policy.",
                "Ask your email provider to publish one SPF policy.", "Email administrator", "high"),
        finding("header_strict-transport-security", "high", "HTTPS is not set to stay on",
                "This response did not include a common browser protection header.",
                "Enable HSTS after confirming HTTPS works.", "Website developer", "high"),
    ])
    main._requests.clear()
    main._jobs.clear()
    with TestClient(main.app) as client:
        yield client
    main._requests.clear()
    main._jobs.clear()


def test_marathi_findings_via_api(api_client):
    created = api_client.post("/api/scans", json={"url": "example.com", "consent": True, "lang": "mr"})
    assert created.status_code == 200
    titles = [item["title"] for item in created.json()["findings"]]
    assert "SPF नोंद सापडली नाही" in titles
    assert "HTTPS कायम ठेवण्याची सेटिंग गायब आहे" in titles
    # Analyst fix-first titles follow the same language.
    fix_titles = [step["title"] for step in created.json()["analysis"]["fix_first"]]
    assert "SPF नोंद सापडली नाही" in fix_titles


def test_english_is_default_and_hindi_query_works(api_client):
    created = api_client.post("/api/scans", json={"url": "example.com", "consent": True})
    report_id = created.json()["id"]
    english = api_client.get(f"/api/scans/{report_id}").json()
    assert "SPF record was not found" in [item["title"] for item in english["findings"]]
    hindi = api_client.get(f"/api/scans/{report_id}?lang=hi").json()
    assert "SPF रिकॉर्ड नहीं मिला" in [item["title"] for item in hindi["findings"]]


def test_localized_finding_preserves_evidence_details():
    item = finding("code_eval", "medium", "eval() or new Function() is used",
                   "Running text as code is dangerous. Found in: src/app.js:42, src/util.js:9 and 3 more.",
                   "Replace it.", "Developer", "medium")
    out = localized_finding(item, "mr")
    assert out["title"] == "eval() किंवा new Function() वापरले जाते"
    assert "src/app.js:42" in out["explanation"]
    assert "आणि 3 अधिक" in out["explanation"]

    dep = finding("vulnerable_dependency", "medium", "lodash 4.17.20 has known vulnerabilities",
                  "The OSV database lists 2 advisory(ies) for this version, for example GHSA-aaa, CVE-2021-1.",
                  "Upgrade.", "Developer", "high")
    out = localized_finding(dep, "hi")
    assert "lodash 4.17.20" in out["explanation"]
    assert "GHSA-aaa" in out["explanation"]

    expiry = finding("tls_expiry", "high", "TLS certificate expires in about 12 days", "x", "y", "W", "high")
    assert "(~12 दिवस)" in localized_finding(expiry, "mr")["explanation"]


def test_localized_finding_passthrough_cases():
    unknown = finding("some_future_check", "low", "Future title", "why", "fix", "Owner", "low")
    assert localized_finding(unknown, "mr") == unknown
    known = finding("spf", "high", "SPF record was not found", "why", "fix", "Email administrator", "high")
    assert localized_finding(known, "en") == known
    secret = finding("code_secret_stripe_live_key", "critical", "Possible Stripe live key in the code",
                     "Text matching this secret format is in the repository. Found in: app.py:10.",
                     "Revoke it.", "Developer", "medium")
    out = localized_finding(secret, "mr")
    assert "stripe live key" in out["title"]
    assert "app.py:10" in out["explanation"]


def test_scoring_counts_occurrences_and_unlisted_packages():
    assert score_findings([{"severity": "high"}]) == (92, "A")  # legacy behaviour unchanged
    once = score_findings([{"severity": "medium", "occurrences": 1}])
    many = score_findings([{"severity": "medium", "occurrences": 30}])
    assert once == (96, "A")
    assert many[0] < once[0]
    unlisted = score_findings([{"check_id": "vulnerable_dependency_more", "severity": "info", "occurrences": 25}])
    assert unlisted == (60, "D")
    assert score_findings([{"severity": "critical"}] * 10) == (0, "F")


def test_async_code_scan_job_flow(api_client, monkeypatch):
    def fake_scan_repo(url):
        return "github.com/example/app", [
            finding("code_eval", "medium", "eval() or new Function() is used", "dangerous. Found in: a.js:1.",
                    "Replace it.", "Developer", "medium"),
        ]

    monkeypatch.setattr(main, "scan_repository", fake_scan_repo)
    created = api_client.post("/api/code-scans/async",
                              json={"repo_url": "https://github.com/example/app", "consent": True, "lang": "mr"})
    assert created.status_code == 202
    job_id = created.json()["job_id"]
    job = {}
    for _ in range(100):
        job = api_client.get(f"/api/scan-jobs/{job_id}").json()
        if job["status"] in ("done", "failed"):
            break
        time.sleep(0.05)
    assert job["status"] == "done", job
    report = api_client.get(f"/api/scans/{job['report_id']}?lang=mr").json()
    assert report["findings"][0]["title"] == "eval() किंवा new Function() वापरले जाते"
    assert api_client.post("/api/code-scans/async",
                           json={"repo_url": "https://github.com/example/app", "consent": False}).status_code == 400


def test_clone_failure_says_public_repositories_only(monkeypatch, tmp_path):
    """A private/missing repo must fail clearly — never a fabricated score."""
    from evidara import code_scan

    class FailedProcess:
        returncode = 128

        def poll(self):
            return 128

        def wait(self):
            return 128

    monkeypatch.setattr(code_scan.subprocess, "Popen", lambda *a, **k: FailedProcess())
    with pytest.raises(ValueError, match="public repositories only"):
        code_scan.clone("someowner", "private-repo", tmp_path)


def test_clone_uses_valid_git_protocol_config(monkeypatch, tmp_path):
    """Regression: '--config protocol.allow=https' made every real clone fail."""
    from evidara import code_scan

    captured = {}

    class OkProcess:
        returncode = 0

        def poll(self):
            return 0

        def wait(self):
            return 0

    def fake_popen(command, **kwargs):
        captured["command"] = command
        return OkProcess()

    monkeypatch.setattr(code_scan.subprocess, "Popen", fake_popen)
    code_scan.clone("owner", "repo", tmp_path)  # must not raise
    assert "protocol.https.allow=always" in captured["command"]
    assert "protocol.allow=https" not in captured["command"]


def test_fetch_failed_maps_to_public_only_message(monkeypatch):
    from evidara import execution

    monkeypatch.setattr(execution, "_execute", lambda *a, **k: {"fetch_failed": True})
    with pytest.raises(ValueError, match="public repositories only"):
        execution.run_code_scan("https://github.com/owner/private-repo")
    monkeypatch.setattr(execution, "_execute", lambda *a, **k: {"invalid_repo": True})
    with pytest.raises(ValueError, match="public GitHub repository link"):
        execution.run_code_scan("not-a-link")
