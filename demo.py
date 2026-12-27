"""Demo mode: see the whole Evidara interface locally with SAMPLE findings. Nothing real is scanned.

    python demo.py            then open http://127.0.0.1:8000

Scan any address (for example demo.example) to get a sample report. The report starts locked; run
    python -m evidara.unlock REPORT_ID
in another terminal with the same secret to see the paid view (the secret and command are printed below).
"""

import os
import tempfile

SECRET = "demo-secret-demo-secret"
os.environ["EVIDARA_DATA_DIR"] = tempfile.mkdtemp(prefix="evidara-demo-")
os.environ["EVIDARA_UNLOCK_SECRET"] = SECRET
os.environ.setdefault("EVIDARA_BOOKING_EMAIL", "hello@example.com")
os.environ["EVIDARA_MAX_SCANS_PER_HOUR"] = "500"

import uvicorn

from evidara import checks, main
from evidara.checks import finding

DEV = "Website developer"
SAMPLE = [
    finding("exposed_env_file", "critical", "A .env file is publicly downloadable", "The file looks like environment settings, which often hold passwords and API keys. Its contents were not stored.", "Block access to it on the server, move it out of the public folder and replace every secret it held.", DEV, "high"),
    finding("exposed_secret_stripe_live_secret_key", "critical", "Possible Stripe live secret key in public code", "Text matching this secret format was found in code any visitor can download. The value was not stored or tested.", "If it is real, revoke and replace the key now, then move it to the server.", DEV, "medium"),
    finding("https", "high", "Site does not redirect visitors to HTTPS", "Visitors who type the address without https may use an unencrypted connection.", "Redirect all HTTP traffic to HTTPS and enable HSTS.", DEV, "high"),
    finding("dmarc", "medium", "No DMARC policy found", "Without DMARC, criminals can send email that appears to come from your domain.", "Publish a DMARC record, starting with p=none and moving to quarantine.", "Email administrator", "high"),
    finding("header_content-security-policy", "medium", "No Content Security Policy", "Injected scripts are harder to stop without a Content Security Policy.", "Add a Content-Security-Policy header and tighten it over time.", DEV, "high"),
    finding("cookie_flags", "medium", "Cookie 'session' lacks the Secure flag", "The cookie can be sent over an unencrypted connection.", "Set Secure, HttpOnly and SameSite on session cookies.", DEV, "medium"),
    finding("tls_valid", "info", "TLS certificate is valid", "The certificate is trusted and expires in 71 days.", "Renew before it expires.", "Hosting provider", "high"),
]
checks.public_addresses = lambda host: ["93.184.216.34"]
main.run_checks = lambda *args: [dict(item) for item in SAMPLE]
main.scan_repository = lambda url: ("github.com/demo/app", [dict(item) for item in SAMPLE])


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
    print("\nEvidara DEMO MODE: sample findings only, nothing real is scanned.")
    print("Open http://127.0.0.1:8000")
    print(f"To unlock a report: set EVIDARA_UNLOCK_SECRET={SECRET}  then  python -m evidara.unlock REPORT_ID\n")
    uvicorn.run(main.app, host="127.0.0.1", port=8000, log_level="warning")
