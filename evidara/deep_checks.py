"""Deeper read-only checks. They run only after the site owner proves control of the domain."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from time import monotonic
from urllib.parse import urljoin, urlparse

import dns.exception
import httpcore
import httpx

from . import checks

PROOF_PREFIX = "evidara-verify="
PROOF_FILE = "/.well-known/evidara-verify.txt"
LIMIT = 16384


def verification_secret() -> str | None:
    secret = os.getenv("EVIDARA_VERIFY_SECRET", "")
    return secret if len(secret) >= 16 else None


def ownership_token(host: str, secret: str) -> str:
    return hmac.new(secret.encode(), host.lower().encode(), hashlib.sha256).hexdigest()[:32]


def proof_instructions(host: str, token: str) -> dict:
    return {"domain": host, "token": token,
            "dns_name": "_evidara." + host, "dns_type": "TXT", "dns_value": PROOF_PREFIX + token,
            "file_path": PROOF_FILE, "file_content": token}


def get_small(url: str, host: str, timeout: float, user_agent: str,
              headers: dict | None = None) -> tuple[int, httpx.Headers, str] | None:
    """One bounded same-host HTTPS GET with no redirects. Bodies are never stored."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname != host:
        return None
    started = monotonic()
    body = bytearray()
    try:
        transport = checks._PinnedHTTPTransport(host, checks.public_addresses(host))
        with (httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False, transport=transport,
                           headers={"User-Agent": user_agent, "Accept-Encoding": "identity",
                                    **(headers or {})}) as client,
              client.stream("GET", url) as response):
            for chunk in response.iter_raw():
                body.extend(chunk[: LIMIT - len(body)])
                if len(body) >= LIMIT or monotonic() - started > timeout:
                    break
            return response.status_code, response.headers, body.decode("utf-8", errors="replace")
    except (ValueError, httpx.HTTPError, httpcore.NetworkError, httpcore.TimeoutException,
            httpcore.ProtocolError, OSError):
        return None


def verify_ownership(host: str, token: str, timeout: float, user_agent: str) -> bool:
    try:
        if any(PROOF_PREFIX + token in record for record in checks._dns("_evidara." + host, "TXT")):
            return True
    except dns.exception.DNSException:
        pass  # a DNS failure only means this proof was not shown
    result = get_small(f"https://{host}{PROOF_FILE}", host, timeout, user_agent)
    return bool(result and result[0] == 200 and token in result[2][:200])


def _f(check_id, severity, title, explanation, fix, confidence="high"):
    return checks.finding(check_id, severity, title, explanation, fix, "Website developer", confidence)


def deep_findings(host: str, page_url: str, body: str, timeout: float, user_agent: str,
                  deadline_end: float | None = None) -> list[dict]:
    findings = [checks.finding("ownership_verified", "info", "Domain ownership was verified",
        "The ownership proof was found, so deeper read-only checks were run.",
        "Remove the proof record or file once you no longer need deep scans.", "Website owner", "high")]

    def fetch(path, headers=None):
        if deadline_end is not None and monotonic() > deadline_end:
            return None
        return get_small(urljoin(page_url, path), host, timeout, user_agent, headers)

    def exhausted() -> bool:
        return deadline_end is not None and monotonic() > deadline_end

    env = fetch("/.env")
    if env and env[0] == 200 and re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=", env[2]):
        findings.append(_f("exposed_env_file", "critical", "A .env file is publicly downloadable",
            "The file looks like environment settings, which often hold passwords and API keys. Its contents were not stored.",
            "Block access to it on the server, move it out of the public folder and replace every secret it held."))
    git = fetch("/.git/config")
    if git and git[0] == 200 and "[core]" in git[2]:
        findings.append(_f("exposed_git_folder", "critical", "The .git folder is publicly readable",
            "Anyone may be able to rebuild the site's source code and history, including old secrets.",
            "Remove .git from the public folder or block it on the server, then replace any secrets it held."))
    parser = checks._ResourceParser()
    parser.feed(body)
    maps = 0
    for src in parser.scripts[:checks.MAX_SCRIPTS]:
        if exhausted():
            break
        script = urlparse(urljoin(page_url, src))
        if script.hostname != host or not script.path.endswith(".js"):
            continue
        source_map = fetch(script.path + ".map")
        if source_map and source_map[0] == 200 and '"sources"' in source_map[2]:
            maps += 1
    if maps:
        findings.append(_f("public_source_maps", "medium", "Source maps are publicly available",
            f"{maps} script map file(s) were readable, which can expose the original source code.",
            "Do not publish .map files to production, or restrict them."))
    probe = "https://evidara-probe.invalid"
    cors = fetch("/", {"Origin": probe})
    if cors and cors[1].get("access-control-allow-origin") == probe \
            and cors[1].get("access-control-allow-credentials", "").lower() == "true":
        findings.append(_f("cors_reflects_origin", "high", "Any website can make logged-in requests here",
            "The server accepted an unrelated origin and allowed credentials, so other sites may read private responses.",
            "Allow only a fixed list of trusted origins instead of reflecting the request origin.", "medium"))
    if exhausted():
        findings.append(checks.finding("deep_check_incomplete", "info", "Deep checks could not complete",
            "The scan time budget was exhausted before the browser checks could run. "
            "This does not establish that they would pass.",
            "Retry the deep scan later.", "Website developer", "low"))
        return findings
    from .browser_scan import browser_findings
    findings.extend(browser_findings(page_url, timeout, deadline_end))
    return findings
