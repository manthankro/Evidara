"""Browser-observed checks for ownership-verified sites: endpoints, errors, loops and anonymous data."""

from __future__ import annotations

import os
import re
import shlex
from collections import Counter
from urllib.parse import urlparse

from .checks import finding, public_addresses

SENSITIVE = re.compile(
    r'"(?:email|phone|mobile|password|passwd|token|secret|api_?key|ssn|aadhaar)"\s*:\s*'
    r'(?!(?:null|false|true)(?:[,}\s]|$))"?[^",}\s]',
    re.IGNORECASE,
)
LOOP_THRESHOLD = 15
SLOW_MS = 3000
MAX_JSON_BODY_BYTES = 1_048_576


def _path(url: str) -> str:
    return urlparse(url).path or "/"


def analyze_events(events: list[dict], host: str) -> list[dict]:
    """Turn recorded browser events into findings. Pure and deterministic."""
    target_host = host.lower()
    api = [e for e in events if e["kind"] == "response" and e.get("type") in ("xhr", "fetch")
           and urlparse(e["url"]).hostname == target_host]
    findings = []
    paths = sorted({f"{e.get('method', 'GET')} {_path(e['url'])}" for e in api})
    if paths:
        findings.append(finding("endpoints_observed", "info", f"{len(paths)} API endpoint(s) were called by the page",
            "Observed during page load: " + "; ".join(paths[:15]) + ("; ..." if len(paths) > 15 else "") + ".",
            "Check that each endpoint requires the right login and permissions.", "Website developer", "high"))
    for e in api:
        if e["status"] == 200 and "json" in e.get("content_type", "").lower() and SENSITIVE.search(e.get("body", "")):
            findings.append(finding("anonymous_sensitive_data", "high", "An endpoint returned personal or secret-looking fields to a visitor with no login",
                f"{e.get('method', 'GET')} {_path(e['url'])} answered an anonymous browser with fields such as email, phone or token. Confirm what the fields hold.",
                "Require login on this endpoint and return only the fields each user may see.", "Website developer", "medium"))
            break
    loops = Counter(
        f"{e.get('method', 'GET')} {_path(e['url'])}"
        for e in events
        if e["kind"] == "request" and urlparse(e["url"]).hostname == target_host
    )
    for key, count in loops.most_common(1):
        if count >= LOOP_THRESHOLD:
            findings.append(finding("request_loop", "medium", "The page repeats the same request many times",
                f"{key} was requested {count} times during one page load. This points to a loop, a missing cache or a rendering bug that costs money and speed.",
                "Find what triggers the repeat (often a useEffect without dependencies) and fix it.", "Website developer", "medium"))
    server = [e for e in api if e["status"] >= 500]
    if server:
        findings.append(finding("api_server_errors", "medium", "Endpoints returned server errors",
            f"{len(server)} request(s) failed with a 5xx error, for example {_path(server[0]['url'])}.",
            "Check the server logs for these routes.", "Website developer", "high"))
    slow = [e for e in api if e.get("ms", 0) > SLOW_MS]
    if slow:
        findings.append(finding("slow_api", "low", "Some endpoints answered slowly",
            f"{len(slow)} request(s) took over {SLOW_MS // 1000} seconds, for example {_path(slow[0]['url'])}.",
            "Profile these routes and add indexes or caching.", "Website developer", "medium"))
    errors = [e for e in events if e["kind"] in ("console", "pageerror")]
    if errors:
        sample = "; ".join(sorted({re.sub(r"https?://\S+", "[url]", e["text"])[:100] for e in errors})[:3])
        findings.append(finding("browser_errors", "low", f"{len(errors)} browser error(s) appeared on load",
            "Examples: " + sample + ".", "Open the browser console and fix these errors.", "Website developer", "high"))
    return findings


def collect_events(url: str, timeout: float) -> list[dict] | None:
    """Load the page once in a real browser. Read-only: no clicks, no form input, no login."""
    try:
        from playwright.sync_api import Error, sync_playwright
    except ImportError:
        return None
    host = (urlparse(url).hostname or "").lower()
    safe: dict[str, bool] = {host: True}
    events: list[dict] = []
    pending: dict[int, dict] = {}

    def allowed(request_url: str) -> bool:
        parsed_req = urlparse(request_url)
        other = (parsed_req.hostname or "").lower()
        if not other:
            return False
        if other not in safe:
            try:
                safe[other] = bool(public_addresses(other))
            except ValueError:
                safe[other] = False
        return parsed_req.scheme in ("http", "https") and safe[other]

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=os.getenv("EVIDARA_CHROMIUM_PATH") or None,
                                        args=shlex.split(os.getenv("EVIDARA_BROWSER_ARGS", "")))
            try:
                page = browser.new_context(ignore_https_errors=False, service_workers="block").new_page()
                page.route("**/*", lambda route: route.continue_() if allowed(route.request.url) else route.abort())
                page.on("console", lambda m: events.append({"kind": "console", "text": m.text}) if m.type == "error" and len(events) < 400 else None)
                page.on("pageerror", lambda e: events.append({"kind": "pageerror", "text": str(e)}) if len(events) < 400 else None)

                def on_request(r):
                    if len(events) < 400:
                        events.append({"kind": "request", "url": r.url, "method": r.method})

                def on_response(r):
                    if len(events) >= 400:
                        return
                    content_type = r.headers.get("content-type", "")
                    item = {"kind": "response", "url": r.url, "status": r.status, "method": r.request.method,
                            "type": r.request.resource_type, "content_type": content_type,
                            "ms": 0, "body": ""}
                    pending[id(r.request)] = item
                    declared_len = r.headers.get("content-length", "")
                    within_cap = not declared_len.isdigit() or int(declared_len) <= MAX_JSON_BODY_BYTES
                    if (item["type"] in ("xhr", "fetch") and urlparse(r.url).hostname == host
                            and "json" in content_type.lower() and within_cap):
                        try:
                            item["body"] = r.body()[:4000].decode("utf-8", "replace")
                        except Error:
                            pass
                    events.append(item)

                def on_finished(request):
                    item = pending.pop(id(request), None)
                    if item is not None:
                        item["ms"] = max(0, request.timing.get("responseEnd", 0))

                page.on("requestfinished", on_finished)
                page.on("request", on_request)
                page.on("response", on_response)
                page.goto(url, wait_until="networkidle", timeout=int(timeout * 1000))
                for _ in range(3):
                    page.mouse.wheel(0, 1500)
                    page.wait_for_timeout(700)
            finally:
                browser.close()
    except Error:
        return events or None
    return events


def browser_findings(url: str, timeout: float) -> list[dict]:
    events = collect_events(url, max(timeout, 15))
    if events is None:
        return [finding("browser_check_unavailable", "info", "Browser checks did not run",
            "A browser is not available on this server or the page did not load, so endpoint, loop and error checks are not passes.",
            "Install Playwright with Chromium on the scanner server.", "Evidara operator", "low")]
    return analyze_events(events, urlparse(url).hostname or "")
