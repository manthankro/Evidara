"""Browser-observed checks for ownership-verified sites: endpoints, errors, loops and anonymous data."""

from __future__ import annotations

import logging
import os
import re
import shlex
from collections import Counter
from time import monotonic
from urllib.parse import urlparse

from .checks import finding, public_addresses

log = logging.getLogger(__name__)

SENSITIVE = re.compile(
    r'"(?:access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|api[_-]?key|'
    r'client[_-]?secret|email|phone|mobile|password|passwd|token|secret|ssn|aadhaar)"\s*:\s*'
    r'(?!(?:null|false|true)(?:[,}\s]|$))"?[^",}\s]',
    re.IGNORECASE,
)
LOOP_THRESHOLD = 15
SLOW_MS = 3000
MAX_JSON_BODY_BYTES = 1_048_576

_MULTI_LABEL_SUFFIXES = {
    "co.uk", "org.uk", "com.au", "net.au", "org.au", "co.nz", "co.in", "com.br",
    "co.jp", "co.kr", "com.sg", "com.hk", "co.za", "com.mx", "com.cn", "com.tw",
}


def _registrable(host: str) -> str:
    labels = host.lower().rstrip(".").split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in _MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def _same_site(hostname: str | None, target: str) -> bool:
    """Same registrable domain (includes api.* subdomains), not just exact host."""
    if not hostname:
        return False
    return _registrable(hostname) == _registrable(target)


def _path(url: str) -> str:
    return urlparse(url).path or "/"


def analyze_events(events: list[dict], host: str) -> list[dict]:
    """Turn recorded browser events into findings. Pure and deterministic."""
    target_host = host.lower()
    api = [e for e in events if e["kind"] == "response" and e.get("type") in ("xhr", "fetch")
           and _same_site(urlparse(e["url"]).hostname, target_host)]
    findings = []
    paths = sorted({f"{e.get('method', 'GET')} {_path(e['url'])}" for e in api})
    if paths:
        findings.append(finding("endpoints_observed", "info", f"{len(paths)} API endpoint(s) were called by the page",
            "Observed during page load: " + "; ".join(paths[:15]) + ("; ..." if len(paths) > 15 else "") + ".",
            "Check that each endpoint requires the right login and permissions.", "Website developer", "high"))
    for e in api:
        if 200 <= e["status"] < 300 and "json" in e.get("content_type", "").lower() and SENSITIVE.search(e.get("body", "")):
            findings.append(finding("anonymous_sensitive_data", "high", "An endpoint returned personal or secret-looking fields to a visitor with no login",
                f"{e.get('method', 'GET')} {_path(e['url'])} answered an anonymous browser with fields such as email, phone or token. Confirm what the fields hold.",
                "Require login on this endpoint and return only the fields each user may see.", "Website developer", "medium"))
            break
    loops = Counter(
        f"{e.get('method', 'GET')} {_path(e['url'])}"
        for e in events
        if e["kind"] == "request" and _same_site(urlparse(e["url"]).hostname, target_host)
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
    if not host:
        return None
    try:
        target_addresses = public_addresses(host)
    except ValueError:
        return None
    if not target_addresses:
        return None
    # Pin the target host inside Chromium to a validated IP and discourage
    # DNS-over-HTTPS bypassing the system resolver. Other hosts are
    # re-validated per request (short TTL) in allowed() below; full TCP
    # pinning for arbitrary subdomains needs a proxy hop (see runbook) and
    # egress isolation remains a deployment requirement.
    launch_args = shlex.split(os.getenv("EVIDARA_BROWSER_ARGS", ""))
    first_ip = target_addresses[0]
    if ":" not in first_ip:  # host-resolver-rules MAP takes IPv4 literals reliably
        launch_args.append(f"--host-resolver-rules=MAP {host} {first_ip}")
    launch_args.append("--disable-features=DnsOverHttps,UseDnsHttpsSvcbAlpn")
    safe: dict[str, tuple[bool, float]] = {host: (True, monotonic() + 30)}
    events: list[dict] = []
    pending: dict[int, dict] = {}

    def allowed(request_url: str) -> bool:
        parsed_req = urlparse(request_url)
        scheme = parsed_req.scheme.lower()
        if scheme in ("data", "blob", "about", "blank"):
            return True
        other = (parsed_req.hostname or "").lower()
        if not other:
            return False
        cached = safe.get(other)
        if cached is None or cached[1] <= monotonic():
            try:
                safe[other] = (bool(public_addresses(other)), monotonic() + 5)
            except ValueError:
                safe[other] = (False, monotonic() + 5)
            cached = safe[other]
        return scheme in ("http", "https", "ws", "wss") and cached[0]

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=os.getenv("EVIDARA_CHROMIUM_PATH") or None,
                                        args=launch_args)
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
                    # Only copy bodies with a declared, capped length. For
                    # chunked/unknown-length responses, calling r.body()
                    # would buffer an unbounded payload into this process.
                    within_cap = declared_len.isdigit() and int(declared_len) <= MAX_JSON_BODY_BYTES
                    if (item["type"] in ("xhr", "fetch") and _same_site(urlparse(r.url).hostname, host)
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

                def on_failed(request):
                    pending.pop(id(request), None)

                page.on("requestfinished", on_finished)
                page.on("requestfailed", on_failed)
                page.on("request", on_request)
                page.on("response", on_response)
                page.goto(url, wait_until="networkidle", timeout=int(timeout * 1000))
                for _ in range(3):
                    page.mouse.wheel(0, 1500)
                    page.wait_for_timeout(700)
            finally:
                browser.close()
    except Error as exc:
        log.warning("browser collection failed error_type=%s", type(exc).__name__)
        return events or None
    return events


def browser_findings(url: str, timeout: float, deadline_end: float | None = None) -> list[dict]:
    budget = max(timeout, 15)
    if deadline_end is not None:
        remaining = deadline_end - monotonic()
        if remaining < budget + 3:
            return [finding("browser_check_unavailable", "info", "Browser checks did not run",
                "The remaining scan time budget was too small for the browser checks, so they were skipped rather than risk losing the whole report. This is not a pass.",
                "Retry the deep scan later.", "Evidara operator", "low")]
        budget = min(budget, max(5.0, remaining - 3))
    events = collect_events(url, budget)
    if events is None:
        return [finding("browser_check_unavailable", "info", "Browser checks did not run",
            "A browser is not available on this server or the page did not load, so endpoint, loop and error checks are not passes.",
            "Install Playwright with Chromium on the scanner server.", "Evidara operator", "low")]
    return analyze_events(events, urlparse(url).hostname or "")
