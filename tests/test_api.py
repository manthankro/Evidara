import asyncio

import httpx

from kavachscan.main import app


def test_consent_and_report_lifecycle(monkeypatch, tmp_path):
    monkeypatch.setenv("KAVACHSCAN_DATA_DIR", str(tmp_path))
    monkeypatch.setattr("kavachscan.checks.public_addresses", lambda host: ["93.184.216.34"])
    monkeypatch.setattr("kavachscan.main.run_checks", lambda *args: [
        {"check_id": "fixture", "severity": "low", "title": "Example finding",
         "explanation": "A sample signal.", "fix": "Review it.", "owner": "Developer",
         "confidence": "high"},
    ])
    async def exercise():
        async with (app.router.lifespan_context(app) as _,
                    httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client):
            denied = await client.post("/api/scans", json={"url": "example.com", "consent": False})
            assert denied.status_code == 400

            created = await client.post("/api/scans", json={"url": "example.com", "consent": True})
            assert created.status_code == 200
            report = created.json()
            assert report["score"] == 98
            assert report["grade"] == "A"
            assert report["findings"][0]["title"] == "Example finding"

            retrieved = await client.get(f"/api/scans/{report['id']}")
            exported = await client.get(f"/api/scans/{report['id']}/export.json")
            assert retrieved.status_code == 200
            assert exported.status_code == 200
            assert exported.json()["id"] == report["id"]
    asyncio.run(exercise())


def test_homepage_and_health_endpoint():
    async def exercise():
        async with (app.router.lifespan_context(app) as _,
                    httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client):
            assert "Know where your website stands" in (await client.get("/")).text
            assert (await client.get("/api/health")).json()["status"] == "ok"
    asyncio.run(exercise())
