"""Demo mode: see the whole Evidara interface locally with SAMPLE findings. Nothing real is scanned.

    python demo.py            then open http://127.0.0.1:8000

Scan any address (for example demo.example) to get a sample report. The report starts locked; run
    python -m evidara.unlock REPORT_ID
in another terminal with the same secret to see the paid view (the secret and command are printed below).

Real mode (no sample data, no monkeypatching — the production app with only the
preview-embedding header relaxation, a temporary database, and no paywall):

    python demo.py --real
"""

import os
import sys
import tempfile

REAL = "--real" in sys.argv

SECRET = "demo-secret-demo-secret"
os.environ["EVIDARA_DATA_DIR"] = tempfile.mkdtemp(prefix="evidara-demo-")
if REAL:
    os.environ.pop("EVIDARA_UNLOCK_SECRET", None)  # real mode: no paywall, full reports
else:
    os.environ["EVIDARA_UNLOCK_SECRET"] = SECRET
    os.environ.setdefault("EVIDARA_BOOKING_EMAIL", "hello@example.com")
os.environ["EVIDARA_MAX_SCANS_PER_HOUR"] = "500"

import uvicorn

from evidara import checks, main
from evidara.checks import finding

DEV = "Website developer"

# Demo samples vary deterministically per target: the same address always shows the
# same sample, different addresses show different findings and different scores.
# Nothing here is a real scan result.
_WEBSITE_ISSUES = [
    finding("https", "high", "Website does not start with HTTPS", "The submitted address uses unencrypted HTTP. Visitors may not get a protected connection.", "Enable HTTPS and redirect all HTTP requests to HTTPS.", DEV, "high"),
    finding("header_strict-transport-security", "high", "HTTPS is not set to stay on", "This response did not include a common browser protection header.", "Enable HSTS after confirming HTTPS works across the whole site.", DEV, "high"),
    finding("spf", "high", "SPF record was not found", "The DNS answer contained no recognizable SPF policy.", "Ask your email provider to publish one SPF policy covering all legitimate senders.", "Email administrator", "high"),
    finding("dmarc", "medium", "DMARC policy was not found", "The DNS answer contained no recognizable DMARC policy.", "Start with a monitored policy and coordinate enforcement with your email administrator.", "Email administrator", "high"),
    finding("header_content-security-policy", "medium", "No Content Security Policy was found", "This response did not include a common browser protection header.", "Ask the developer to define a Content Security Policy that fits the site.", DEV, "high"),
    finding("cookie_flags", "medium", "A cookie is missing protective flags", "At least one cookie did not show Secure, HttpOnly, and SameSite attributes.", "Review each cookie and enable the flags that match its use.", DEV, "medium"),
    finding("frame_protection", "medium", "Clickjacking protection was not found", "The response did not show a control that limits embedding this page in another site.", "Set X-Frame-Options or a frame-ancestors rule in Content Security Policy.", DEV, "high"),
    finding("header_referrer-policy", "low", "Referrer policy is missing", "This response did not include a common browser protection header.", "Set a Referrer-Policy appropriate to the site.", DEV, "high"),
    finding("server_disclosure", "low", "Server technology is disclosed", "A response header reveals server or framework details that may help attackers fingerprint the site.", "Remove unnecessary version and framework details from public response headers.", DEV, "high"),
    finding("tls_expiry", "high", "TLS certificate expires in about 12 days", "A certificate close to expiry can interrupt secure browsing if it is not renewed.", "Confirm automatic renewal and verify the certificate after renewal.", DEV, "high"),
]
_WEBSITE_INFO = [
    finding("tls_valid", "info", "TLS certificate is currently valid", "The public certificate handshake succeeded; the certificate is valid for about 71 more days.", "Keep certificate renewal monitored.", DEV, "high"),
    finding("security_txt", "info", "No security.txt contact was found", "A standard public security contact file was not available at the well-known path.", "Consider publishing a security.txt file with an appropriate contact channel.", "Website owner", "medium"),
    finding("mx", "info", "No mail exchanger was found", "This can be intentional for a domain that does not receive mail.", "Confirm whether the domain should receive email.", "Email administrator", "medium"),
    finding("dnssec", "info", "DNSSEC was not confirmed", "The DNS lookup did not return a DNSSEC key.", "Ask the domain provider whether DNSSEC is enabled and validated.", "Domain administrator", "low"),
]
_CODE_ISSUES = [
    finding("code_eval", "medium", "eval() or new Function() is used", "Running text as code is dangerous if any part of it can come from a user. Found in: src/app.js:42.", "Replace it with safe parsing or direct logic.", "Developer", "medium"),
    finding("code_html_injection", "medium", "HTML is inserted from a variable", "If the value includes user input, attackers can run scripts in other users' browsers (XSS). Found in: src/render.js:7, src/render.js:19.", "Use textContent or sanitise with a trusted library such as DOMPurify.", "Developer", "low"),
    finding("code_sql_concat", "high", "A database query is built by joining text", "Joining user input into SQL can allow SQL injection. Found in: api/users.py:88.", "Use parameterised queries.", "Developer", "medium"),
    finding("vulnerable_dependency", "medium", "lodash 4.17.20 has known vulnerabilities", "The OSV database lists 2 advisory(ies) for this version, for example GHSA-xxxx. Whether the code is affected needs review.", "Upgrade to a fixed version and run your tests.", "Developer", "high"),
    finding("code_hardcoded_secret", "medium", "A password or key appears to be written in the code", "A secret-like name is assigned a fixed value. It may be a test value. Found in: config/settings.py:12.", "Move real secrets to environment settings and rotate any that were exposed.", "Developer", "low"),
    finding("code_cors_wildcard", "low", "CORS allows every origin", "Any website can read responses from this API. Found in: api/main.py:31.", "Allow only trusted origins.", "Developer", "medium"),
    finding("code_debug_on", "low", "Debug mode is enabled in code", "Debug pages can reveal source code and settings. Found in: app.py:5.", "Read debug mode from an environment setting that is off in production.", "Developer", "medium"),
    finding("code_tls_disabled", "medium", "Certificate checking is turned off", "Connections can be intercepted without the code noticing. Found in: lib/http.js:64.", "Remove it and fix the certificate instead.", "Developer", "high"),
]
_CODE_INFO = [
    finding("code_scan_scope", "info", "What this code scan covers", "Pattern checks for secrets, risky code and known vulnerable packages (npm package-lock, pinned requirements.txt and Pipfile.lock via OSV). It does not prove the logic is correct; access-control and business-logic flaws need a manual review.", "Ask for a manual code review before launch.", "Developer", "high"),
]


def _sample_for(target: str, *, code: bool = False) -> list[dict]:
    """Deterministic SAMPLE findings for one target (demo only, nothing is scanned)."""
    import hashlib
    import random

    seed = int.from_bytes(hashlib.sha256(target.strip().lower().encode()).digest()[:8], "big")
    rng = random.Random(seed)
    issues_pool = _CODE_ISSUES if code else _WEBSITE_ISSUES
    info_pool = _CODE_INFO if code else _WEBSITE_INFO
    picked = [dict(item) for item in rng.sample(issues_pool, rng.randint(2, 6))]
    if code:
        for item in picked:
            if item["check_id"] in ("code_eval", "code_html_injection", "vulnerable_dependency"):
                item["occurrences"] = rng.randint(1, 24)
    infos = [dict(item) for item in rng.sample(info_pool, rng.randint(1, min(2, len(info_pool))))]
    return picked + infos


SAMPLE = _sample_for("demo.example")


def _demo_code_scan(url: str):
    cleaned = url.strip().removesuffix("/").removesuffix(".git")
    domain = cleaned.removeprefix("https://").removeprefix("http://")
    return domain or "github.com/demo/app", _sample_for(url, code=True)


if not REAL:
    checks.public_addresses = lambda host: ["93.184.216.34"]
if not REAL:
    main.run_checks = lambda url, *args, **kwargs: _sample_for(str(url))
    main.scan_repository = _demo_code_scan


def _allow_preview_embedding(app):
    """Demo/preview only: drop frame blockers so embedded preview panes can show the UI.

    Production (evidara.main) keeps `X-Frame-Options: DENY` and
    `frame-ancestors 'none'`. This demo serves synthetic data only, so
    allowing it to be embedded (e.g. in a hosted preview pane) is safe.
    """
    async def wrapped(scope, receive, send):
        if scope["type"] != "http":
            await app(scope, receive, send)
            return

        async def send_with_preview_headers(message):
            if message["type"] == "http.response.start":
                headers = []
                for key, value in message["headers"]:
                    if key.lower() == b"x-frame-options":
                        continue
                    if key.lower() == b"content-security-policy":
                        value = value.replace(b"frame-ancestors 'none'", b"frame-ancestors *")
                    headers.append((key, value))
                message = {**message, "headers": headers}
            await send(message)

        await app(scope, receive, send_with_preview_headers)

    return wrapped


main.app = _allow_preview_embedding(main.app)

if __name__ == "__main__":
    if REAL:
        print("\nEvidara REAL MODE: live scans, no sample data. Private repositories cannot be scanned (public only).")
    else:
        print("\nEvidara DEMO MODE: sample findings only, nothing real is scanned.")
    print("Open http://127.0.0.1:8000")
    if not REAL:
        print(f"To unlock a report: set EVIDARA_UNLOCK_SECRET={SECRET}  then  python -m evidara.unlock REPORT_ID\n")
    uvicorn.run(main.app, host=os.environ.get("EVIDARA_DEMO_HOST", "127.0.0.1"), port=8000, log_level="warning")
