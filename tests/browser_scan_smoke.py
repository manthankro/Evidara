"""Optional end-to-end check of the browser scan: python tests/browser_scan_smoke.py

Needs Playwright and Chromium (set EVIDARA_CHROMIUM_PATH and EVIDARA_BROWSER_ARGS if the
managed browser is not installed). It serves a local page with planted problems; no real site is scanned.
"""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

from evidara import browser_scan

PAGE = b"""<!doctype html><title>Demo</title><img src="http://192.168.1.1/internal.png"><script>
console.error("Uncaught TypeError at https://demo.test/app.js?token=abc");
fetch("/api/users"); fetch("/api/boom"); fetch("/api/slow");
for (let i = 0; i < 20; i++) fetch("/api/poll?i=" + i);
</script>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        code, kind, body = 200, "application/json", b'{"ok":true}'
        if path == "/":
            kind, body = "text/html", PAGE
        elif path == "/api/users":
            body = json.dumps([{"id": 1, "email": "a@b.co"}]).encode()
        elif path == "/api/boom":
            code = 500
        elif path == "/api/slow":
            time.sleep(3.3)
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


def main():
    server = Server(("127.0.0.1", 8010), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def local_only(host):
        if host in ("127.0.0.1", "localhost"):
            return ["127.0.0.1"]
        raise ValueError("not public")

    browser_scan.public_addresses = local_only  # lets the test reach 127.0.0.1 only
    events = browser_scan.collect_events("http://127.0.0.1:8010/", 15)
    assert events, "The browser did not run. Check EVIDARA_CHROMIUM_PATH and EVIDARA_BROWSER_ARGS."
    ids = {f["check_id"] for f in browser_scan.analyze_events(events, "127.0.0.1")}
    expected = {"endpoints_observed", "anonymous_sensitive_data", "request_loop", "api_server_errors", "slow_api", "browser_errors"}
    assert expected <= ids, f"Missing: {expected - ids}"
    assert not any("192.168.1.1" in e["url"] for e in events if e["kind"] == "response"), "Internal address was reached"
    print("Browser scan QA passed: endpoints, anonymous data, request loop, server error, slow call, console errors, internal address blocked.")


if __name__ == "__main__":
    main()
