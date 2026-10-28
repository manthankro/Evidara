# API reference

Interactive OpenAPI documentation is served at /docs.

## Health

GET /api/health returns the service status.

## Create scan

POST /api/scans

    {"url":"https://example.com","consent":true}

Consent must be true. The caller must own the site or have explicit permission. Invalid or non-public targets are rejected. The response contains an ID, score, grade, timestamps, and findings.

## Retrieve report

GET /api/scans/{scan_id} returns the report or 404.

## JSON export

GET /api/scans/{scan_id}/export.json downloads machine-readable report data. The UUID is a bearer link in this MVP; protect it accordingly.
