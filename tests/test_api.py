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
            assert retrieved.json()["expires_at"] == report["expires_at"]
            pdf = await client.get(f"/api/scans/{report['id']}/export.pdf")
            assert pdf.status_code == 200
            assert pdf.headers['content-type'] == 'application/pdf'
            assert pdf.headers['cache-control'] == 'no-store'
            assert pdf.content.startswith(b'%PDF-')
            assert pdf.content.rstrip().endswith(b'%%EOF')
    asyncio.run(exercise())


def test_homepage_and_health_endpoint():
    async def exercise():
        async with (app.router.lifespan_context(app) as _,
                    httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client):
            assert "Know where your website stands" in (await client.get("/")).text
            assert (await client.get("/api/health")).json()["status"] == "ok"
    asyncio.run(exercise())


def test_strict_consent_and_report_privacy_headers():
    async def exercise():
        async with (app.router.lifespan_context(app) as _,
                    httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client):
            for value in ('true', 1, 'yes'):
                response = await client.post('/api/scans', json={'url': 'example.com', 'consent': value})
                assert response.status_code == 422
                assert response.headers['cache-control'] == 'no-store'
                assert response.headers['referrer-policy'] == 'no-referrer'
            home = await client.get('/')
            assert "frame-ancestors 'none'" in home.headers['content-security-policy']
    asyncio.run(exercise())


def test_expired_reports_cannot_be_read_or_exported(monkeypatch, tmp_path):
    from datetime import UTC, datetime, timedelta
    from uuid import uuid4

    from kavachscan.storage import save_report

    monkeypatch.setenv("KAVACHSCAN_DATA_DIR", str(tmp_path))
    async def exercise():
        async with (app.router.lifespan_context(app) as _,
                    httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client):
            old = (datetime.now(UTC) - timedelta(days=91)).isoformat()
            report_id = str(uuid4())
            save_report({"id": report_id, "url": "https://example.com", "domain": "example.com",
                         "created_at": old, "consented_at": old, "disclosure_version": "test",
                         "score": 100, "grade": "A", "elapsed_ms": 0, "findings": []})
            for suffix in ("", "/export.json", "/export.pdf"):
                assert (await client.get(f"/api/scans/{report_id}{suffix}")).status_code == 404
    asyncio.run(exercise())
