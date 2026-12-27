"""Bounded, read-only checks against public website and DNS configuration."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import threading
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from http.cookies import CookieError, SimpleCookie
from time import monotonic
from urllib.parse import urljoin, urlparse

import dns.exception
import dns.flags
import dns.resolver
import httpcore
import httpx

from .secret_patterns import assignment_secret_present, secret_types

MAX_SCRIPTS = 8
MAX_SCRIPT_BYTES = 1_048_576


def finding(check_id: str, severity: str, title: str, explanation: str, fix: str,
            owner: str = "Owner or developer", confidence: str = "medium") -> dict:
    return {"check_id": check_id, "severity": severity, "title": title,
            "explanation": explanation, "fix": fix, "owner": owner, "confidence": confidence}


def public_addresses(host: str) -> list[str]:
    addresses: set[str] = set()
    for record_type in ("A", "AAAA"):
        try:
            answer = dns.resolver.resolve(host, record_type, lifetime=3, raise_on_no_answer=False)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            continue
        except dns.exception.DNSException as exc:
            raise ValueError("Public DNS validation could not complete. Try again later.") from exc
        if answer.rrset:
            addresses.update(str(record) for record in answer)
    ordered = sorted(addresses)
    for raw in ordered:
        address = ipaddress.ip_address(raw.split("%", 1)[0])
        if not address.is_global:
            raise ValueError("The site resolves to a non-public network address and cannot be scanned.")
    return ordered


def _connect_public(port: int, addresses: list[str], timeout: float) -> socket.socket:
    """Connect only to addresses already checked as globally routable."""
    last_error: OSError | None = None
    deadline = monotonic() + timeout
    for address in addresses:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("Public connection budget exceeded.")
        try:
            return socket.create_connection((address, port), timeout=remaining)
        except OSError as exc:
            last_error = exc
    if last_error:
        raise last_error
    raise OSError("No validated public address is available.")


class _PinnedNetworkBackend(httpcore.SyncBackend):
    """Resolve HTTP connections only through the address set validated for a request."""

    def __init__(self, host: str, addresses: list[str]) -> None:
        self.host = host.encode("idna").decode("ascii").lower().rstrip(".")
        self.addresses = addresses

    def connect_tcp(self, host: str, port: int, timeout: float | None = None,
                    local_address: str | None = None,
                    socket_options: object = None) -> httpcore.NetworkStream:
        requested_host = host.encode("idna").decode("ascii").lower().rstrip(".")
        if requested_host != self.host:
            raise OSError("The HTTP connection host does not match the validated host.")
        last_error: Exception | None = None
        deadline = monotonic() + (timeout if timeout is not None else 8)
        for address in self.addresses:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise httpcore.ConnectTimeout("Public connection budget exceeded.")
            try:
                return super().connect_tcp(address, port, remaining, local_address, socket_options)  # type: ignore[arg-type]  # httpcore stub is narrower than its runtime
            except (OSError, httpcore.NetworkError, httpcore.TimeoutException) as exc:
                last_error = exc
        if last_error:
            raise last_error
        raise OSError("No validated public address is available.")


class _CoreResponseStream(httpx.SyncByteStream):
    def __init__(self, response: httpcore.Response) -> None:
        self.response = response

    def __iter__(self):
        yield from self.response.iter_stream()

    def close(self) -> None:
        self.response.close()


class _PinnedHTTPTransport(httpx.BaseTransport):
    """Small HTTPX adapter that preserves hostname TLS checks while pinning TCP."""

    def __init__(self, host: str, addresses: list[str]) -> None:
        self.pool = httpcore.ConnectionPool(
            ssl_context=ssl.create_default_context(),
            max_connections=1,
            max_keepalive_connections=0,
            retries=0,
            network_backend=_PinnedNetworkBackend(host, addresses),
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        core_request = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        response = self.pool.handle_request(core_request)
        return httpx.Response(
            status_code=response.status,
            headers=response.headers,
            stream=_CoreResponseStream(response),
            extensions=response.extensions,
            request=request,
        )

    def close(self) -> None:
        self.pool.close()


def validate_target(url: str, *, resolve: bool = True) -> str:
    candidate = url.strip()
    if len(candidate) > 2048:
        raise ValueError("URL is too long.")
    if any(ord(char) < 32 or ord(char) == 127 for char in candidate):
        raise ValueError("Enter a website address without control characters.")
    try:
        parsed = urlparse(candidate if "://" in candidate else "https://" + candidate)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Enter a valid public HTTP or HTTPS website with a standard port.") from exc
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Enter a valid public HTTP or HTTPS website.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not accepted.")
    host = parsed.hostname.rstrip(".").lower()
    if host == "localhost" or "." not in host:
        raise ValueError("Enter a public domain name.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("Enter a domain name rather than an IP address.")
    if port not in (None, 80, 443):
        raise ValueError("Only standard web ports 80 and 443 are accepted.")
    if (parsed.scheme == "https" and port == 80) or (parsed.scheme == "http" and port == 443):
        raise ValueError("The URL scheme and port do not match. Use https://host or http://host.")
    if parsed.query:
        raise ValueError("Remove query parameters before scanning to avoid including private URL data.")
    if resolve:
        addresses = public_addresses(host)
        if not addresses:
            raise ValueError("The domain did not resolve to a public IP address.")
    return parsed._replace(netloc=host + (f":{port}" if port else ""), fragment="").geturl()


def _dns(name: str, kind: str) -> list[str]:
    try:
        answer = dns.resolver.resolve(name, kind, lifetime=3)
        return [b"".join(record.strings).decode("utf-8", errors="replace")
                if kind == "TXT" and hasattr(record, "strings") else str(record).strip('"')
                for record in answer]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []


def _has_dnssec_key(name: str) -> bool | None:
    """True/False for a definitive answer, None when the resolver failed."""
    try:
        resolver = dns.resolver.Resolver()
        resolver.use_edns(edns=0, ednsflags=dns.flags.DO)
        answer = resolver.resolve(name, "DNSKEY", lifetime=3, raise_on_no_answer=False)
        return bool(answer.rrset)
    except dns.exception.DNSException:
        return None


def _supports_legacy_tls(host: str, port: int, version: ssl.TLSVersion,
                         timeout: float, addresses: list[str]) -> bool:
    """Try a TLS handshake only; never send application data over legacy TLS."""
    try:
        # codeql[py/insecure-protocol] Intentional legacy-TLS probe below: capped
        # min/max at the probed version, handshake only, no application data.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = version
        context.maximum_version = version
        try:
            context.set_ciphers("DEFAULT:@SECLEVEL=0")
        except ssl.SSLError:
            pass
        with (_connect_public(port, addresses, timeout) as sock,
              context.wrap_socket(sock, server_hostname=host)):
            return True
    except (OSError, ssl.SSLError, ValueError):
        return False


def _same_host_or_www(first: str | None, second: str | None) -> bool:
    """Same host, or the common www <-> apex canonical pair."""
    if not first or not second:
        return False
    if first == second:
        return True
    def strip_www(value: str) -> str:
        return value.removeprefix("www.")
    return strip_www(first) == strip_www(second) and (first.startswith("www.") != second.startswith("www."))


def _redirect_target(current: str, location: str) -> str:
    """Validate a redirect target, dropping its query/fragment.

    Query strings on redirects (``?next=``, tracking params) would otherwise
    abort the whole scan via ``validate_target``; the scanner only needs the
    homepage, and must never propagate site-supplied query data.
    """
    joined = urlparse(urljoin(current, location))
    return validate_target(joined._replace(query="", fragment="").geturl())


_FETCH_STATE = threading.local()


def _http(url: str, timeout: float, user_agent: str) -> tuple[httpx.Response | None, str, str, list[dict]]:
    response, body, final_url, findings, addresses = _http_fetch(url, timeout, user_agent)
    _FETCH_STATE.addresses = addresses
    return response, body, final_url, findings


def _http_fetch(url: str, timeout: float, user_agent: str) -> tuple[httpx.Response | None, str, str, list[dict], list[str]]:
    findings: list[dict] = []
    current = url
    headers = {"User-Agent": user_agent, "Accept": "text/html,*/*;q=0.1", "Accept-Encoding": "identity"}
    response_started = monotonic()
    for _ in range(4):
        parsed = urlparse(current)
        host = parsed.hostname or ""
        addresses = public_addresses(host)
        try:
            transport = _PinnedHTTPTransport(host, addresses)
            with (httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False,
                               headers=headers, transport=transport) as client,
                  client.stream("GET", current, headers={"Range": "bytes=0-131071"}) as streamed):
                body = bytearray()
                for chunk in streamed.iter_raw():
                    if monotonic() - response_started > timeout:
                        raise httpx.ReadTimeout("Response transfer budget exceeded.")
                    body.extend(chunk[: max(0, 131072 - len(body))])
                    if len(body) >= 131072:
                        break
                response = httpx.Response(streamed.status_code, headers=streamed.headers,
                                          request=streamed.request, content=bytes(body))
        except (httpx.HTTPError, httpcore.NetworkError, httpcore.TimeoutException, OSError) as exc:
            findings.append(finding("http_reachable", "info", "Website could not be checked",
                f"A short public request did not complete ({type(exc).__name__}). This may be a temporary network or configuration issue.",
                "Ask your website maintainer to confirm the site is publicly reachable.", confidence="low"))
            return None, "", current, findings, addresses
        if response.status_code >= 400:
            findings.append(finding("http_status", "info", "Website returned an error response",
                "The server returned an HTTP error. Page findings describe this response, which may differ from the normal site.",
                "Confirm normal page availability and retry the scan.", confidence="high"))
        if response.status_code in (301, 302, 303, 307, 308) and response.headers.get("location"):
            redirected = _redirect_target(current, response.headers["location"])
            if not _same_host_or_www(urlparse(redirected).hostname, urlparse(url).hostname):
                raise ValueError("The site redirects to a different domain. Scan that domain only with its owner's permission.")
            if parsed.scheme == "https" and urlparse(redirected).scheme == "http":
                raise ValueError("The site redirects from HTTPS to unencrypted HTTP. Ask the maintainer to fix the redirect.")
            current = redirected
            continue
        return (response, response.content.decode(response.encoding or "utf-8", errors="replace"),
                current, findings, addresses)
    findings.append(finding("redirect_limit", "low", "Too many redirects",
        "The website needed more redirects than this short scan follows.",
        "Ask the website maintainer to simplify the redirect chain.", confidence="low"))
    return None, "", current, findings, []


def _fetch_script(url: str, host: str, timeout: float, user_agent: str) -> tuple[str, bool]:
    """Read one same-host script. Returns its text and whether it was read completely."""
    started = monotonic()
    body = bytearray()
    try:
        transport = _PinnedHTTPTransport(host, public_addresses(host))
        with (httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False,
                           transport=transport,
                           headers={"User-Agent": user_agent, "Accept-Encoding": "identity"}) as client,
              client.stream("GET", url) as response):
            if (response.status_code != 200
                    or response.headers.get("content-encoding", "identity").strip().lower() != "identity"):
                return "", False
            for chunk in response.iter_raw():
                remaining = MAX_SCRIPT_BYTES + 1 - len(body)
                if remaining > 0:
                    body.extend(chunk[:remaining])
                if len(body) > MAX_SCRIPT_BYTES or monotonic() - started > timeout:
                    return body[:MAX_SCRIPT_BYTES].decode("utf-8", errors="replace"), False
    except (ValueError, httpx.HTTPError, httpx.InvalidURL, httpcore.NetworkError,
            httpcore.TimeoutException, httpcore.ProtocolError, OSError):
        return body.decode("utf-8", errors="replace"), False
    return body.decode("utf-8", errors="replace"), True


def secret_findings(body: str, page_url: str, timeout: float, user_agent: str,
                    deadline_end: float | None = None) -> list[dict]:
    """Look for secrets in the returned HTML and a few scripts from the same HTTPS host."""
    parser = _ResourceParser()
    parser.feed(body)
    host = urlparse(page_url).hostname or ""
    urls: list[str] = []
    complete = len(body.encode()) < 131072
    for source in parser.scripts:
        try:
            target = urlparse(urljoin(page_url, source))
            same_host = (target.scheme == "https" and target.hostname == host
                         and target.port in (None, 443) and not target.username)
        except ValueError:
            same_host = False
        if same_host and target.geturl() not in urls:
            urls.append(target.geturl())
    complete = complete and len(urls) <= MAX_SCRIPTS
    found = set(secret_types(body))
    if assignment_secret_present(body):
        found.add("hardcoded credential")
    for url in urls[:MAX_SCRIPTS]:
        if deadline_end is not None and monotonic() > deadline_end:
            complete = False
            break
        code, whole = _fetch_script(url, host, timeout, user_agent)
        complete = complete and whole
        found.update(secret_types(code))
        if assignment_secret_present(code):
            found.add("hardcoded credential")
    findings = [finding(
        "exposed_secret_" + label.lower().replace(" ", "_"), "critical",
        f"Possible {label} in public code",
        "Text matching this secret format was found in code any visitor can download. The value was not stored or tested.",
        "If it is real, revoke and replace the key now, then move it to the server.",
        "Website developer", "medium") for label in sorted(found)]
    if not complete:
        findings.append(finding("secret_check_incomplete", "info", "Public code was only partly checked",
            "A page or script was too large, unavailable or beyond the script limit.",
            "Ask your developer to review the full frontend build for secrets.",
            "Website developer", "low"))
    return findings


def _parse_cert_time(value: str):
    # OpenSSL pads single-digit days with a second space; normalise first.
    return datetime.strptime(" ".join(value.split()), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)


def _cert_expiry_finding(cert: dict, *, verified: bool) -> dict:
    """Classify a presented certificate. Pure/deterministic for testing."""
    try:
        expires = _parse_cert_time(cert["notAfter"])
    except (KeyError, ValueError):
        return finding("tls", "info", "TLS check could not complete",
            "The certificate dates could not be read. This does not establish a certificate defect.",
            "Retry and ask the hosting provider to confirm public TLS connectivity.",
            "Website developer", "low")
    now = datetime.now(UTC)
    days = (expires - now).days
    if expires <= now:
        detail = ("The certificate's expiry date has passed, which also causes browsers to reject it."
                  if verified else
                  "The certificate presented by the server has expired; that is why trusted verification failed.")
        return finding("tls_expired", "critical", "TLS certificate appears expired",
            detail, "Renew the TLS certificate and verify automatic renewal.", "Website developer", "high")
    if not verified:
        return finding("tls_certificate_invalid", "high", "TLS certificate verification failed",
            "The trusted TLS verifier rejected the certificate for this hostname. This can reflect a "
            "hostname mismatch, a certificate that is not yet valid, or an untrusted chain.",
            "Ask the hosting provider to verify the certificate, hostname, and full chain.",
            "Website developer", "high")
    if expires <= now + timedelta(days=30):
        return finding("tls_expiry", "high", f"TLS certificate expires in about {days} days",
            "A certificate close to expiry can interrupt secure browsing if it is not renewed.",
            "Confirm automatic renewal and verify the certificate after renewal.", "Website developer", "high")
    return finding("tls_valid", "info", "TLS certificate is currently valid",
        f"The public certificate handshake succeeded; the certificate is valid for about {days} more days.",
        "Keep certificate renewal monitored.", "Website developer", "high")


def _weak_cipher(cipher: tuple | None) -> bool:
    """True for negotiated ciphers that are broken or below modern strength."""
    if not cipher:
        return False
    name = str(cipher[0]).upper()
    bits = cipher[2] if len(cipher) > 2 else 0
    return bits < 128 or any(token in name for token in ("RC4", "DES", "NULL", "EXPORT", "MD5"))


def _tls_findings(host: str, timeout: float, addresses: list[str]) -> list[dict]:
    """Verified TLS first; if that fails, read the presented cert unverified
    purely to classify expiry (an expired cert can never pass verification,
    so it must be identified after the fact, never trusted)."""
    try:
        addresses = addresses or public_addresses(host)
    except ValueError:
        return [finding("tls", "info", "TLS check could not complete",
            "Public DNS validation did not complete for the TLS check. A network failure does not establish a certificate defect.",
            "Retry and ask the hosting provider to confirm public TLS connectivity.", "Website developer", "low")]
    if not addresses:
        return [finding("tls", "info", "TLS check could not complete",
            "The domain did not resolve to a public address for the TLS check.",
            "Retry and ask the hosting provider to confirm public TLS connectivity.", "Website developer", "low")]
    try:
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        with (_connect_public(443, addresses, timeout) as sock,
              context.wrap_socket(sock, server_hostname=host) as tls):
            result = [_cert_expiry_finding(tls.getpeercert() or {}, verified=True)]
            cipher = tls.cipher()
            if cipher and _weak_cipher(cipher):
                result.append(finding("tls_weak_cipher", "high", "A weak TLS cipher was negotiated",
                    f"The server negotiated {cipher[0]} ({cipher[2]}-bit) for this connection. Weak ciphers can be broken by attackers.",
                    "Ask the hosting provider to disable RC4, DES/3DES and export ciphers and prefer AES-GCM or ChaCha20-Poly1305 suites with forward secrecy.",
                    "Hosting provider", "high"))
            return result
    except ssl.SSLCertVerificationError:
        pass
    except (OSError, ssl.SSLError, ValueError, KeyError):
        return [finding("tls", "info", "TLS check could not complete",
            "The connection or certificate inspection did not complete. A network failure does not establish a certificate defect.",
            "Retry and ask the hosting provider to confirm public TLS connectivity.", "Website developer", "low")]
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with (_connect_public(443, addresses, timeout) as sock,
              context.wrap_socket(sock, server_hostname=host) as tls):
            return [_cert_expiry_finding(tls.getpeercert() or {}, verified=False)]
    except (OSError, ssl.SSLError, ValueError, KeyError):
        return [finding("tls_certificate_invalid", "high", "TLS certificate verification failed",
            "The trusted TLS verifier rejected the certificate for this hostname. This can reflect an expired "
            "certificate, hostname mismatch, or untrusted chain.",
            "Ask the hosting provider to verify the certificate, hostname, and full chain.",
            "Website developer", "high")]


def _fetch_security_txt(scheme: str, host: str, timeout: float, user_agent: str,
                        addresses: list[str]) -> tuple[str, str]:
    """Fetch /.well-known/security.txt once. Returns (state, body).

    State is "present" (200, body captured), "missing" (definitive HTTP
    error), or "unknown" (405, redirect, network failure) — inconclusive
    outcomes never become a finding. HEAD is avoided because many servers
    405 it although the file exists.
    """
    url = f"{scheme}://{host}/.well-known/security.txt"
    started = monotonic()
    body = bytearray()
    try:
        addresses = addresses or public_addresses(host)
        transport = _PinnedHTTPTransport(host, addresses)
        with (httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False,
                           transport=transport, headers={"User-Agent": user_agent}) as client,
              client.stream("GET", url, headers={"Range": "bytes=0-16383"}) as response):
            status = response.status_code
            if status == 200:
                for chunk in response.iter_raw():
                    if monotonic() - started > timeout:
                        break
                    body.extend(chunk[:16384 - len(body)])
                    if len(body) >= 16384:
                        break
    except (ValueError, httpx.HTTPError, httpcore.NetworkError, httpcore.TimeoutException, OSError):
        return "unknown", ""
    if status == 200:
        return "present", body.decode("utf-8", errors="replace")
    if status >= 400 and status != 405:
        return "missing", ""
    return "unknown", ""


def _security_txt_missing(scheme: str, host: str, timeout: float, user_agent: str,
                          addresses: list[str]) -> bool:
    """True only on a definitive HTTP error for a bounded GET."""
    return _fetch_security_txt(scheme, host, timeout, user_agent, addresses)[0] == "missing"


def _parse_security_txt_expiry(value: str):
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed


def _security_txt_finding(text: str) -> dict | None:
    """Validate security.txt contents per RFC 9116; None when acceptable."""
    fields: dict[str, list[str]] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        name, separator, value = line.partition(":")
        if separator:
            fields.setdefault(name.strip().lower(), []).append(value.strip())
    problems: list[str] = []
    serious = False
    if not fields.get("contact"):
        problems.append("it has no Contact field")
        serious = True
    expires_values = fields.get("expires") or []
    if not expires_values:
        problems.append("it has no Expires field")
    else:
        expires = _parse_security_txt_expiry(expires_values[0])
        if expires is None:
            problems.append("its Expires date cannot be read")
            serious = True
        elif expires <= datetime.now(UTC):
            problems.append("its Expires date has passed")
            serious = True
    if not problems:
        return None
    return finding("security_txt_invalid", "medium" if serious else "low",
        "security.txt needs review",
        "A security.txt file exists, but " + "; ".join(problems) + ".",
        "Publish a security.txt with a Contact field and a future Expires date (RFC 9116).",
        "Website owner", "high" if serious else "medium")


def run_checks(url: str, timeout: float, user_agent: str, deep_token: str | None = None,
               deadline_seconds: float | None = None) -> list[dict]:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if deep_token:
        from .deep_checks import verify_ownership
        if not verify_ownership(host, deep_token, timeout, user_agent):
            raise PermissionError("Ownership proof was not found.")
    deadline_end = monotonic() + deadline_seconds if deadline_seconds else None

    def remaining() -> float:
        return deadline_end - monotonic() if deadline_end is not None else float("inf")

    findings: list[dict] = []
    _FETCH_STATE.addresses = []
    response, body, final_url, network_findings = _http(url, timeout, user_agent)
    final_addresses = list(getattr(_FETCH_STATE, "addresses", []) or [])
    findings.extend(network_findings)
    final_scheme = urlparse(final_url).scheme

    if final_scheme != "https":
        findings.append(finding("https", "high", "Website does not start with HTTPS",
            "The submitted address uses unencrypted HTTP. Visitors may not get a protected connection.",
            "Enable HTTPS and redirect all HTTP requests to HTTPS.", "Website developer", "high"))
    if final_scheme == "https" and response:
        h = {key.lower(): value for key, value in response.headers.items()}
        checks = [
            ("strict-transport-security", "high", "HTTPS is not set to stay on", "Enable HSTS after confirming HTTPS works across the whole site."),
            ("content-security-policy", "medium", "No Content Security Policy was found", "Ask the developer to define a Content Security Policy that fits the site."),
            ("x-content-type-options", "low", "Content type protection is missing", "Add X-Content-Type-Options: nosniff."),
            ("referrer-policy", "low", "Referrer policy is missing", "Set a Referrer-Policy appropriate to the site."),
            ("permissions-policy", "low", "Browser feature policy is missing", "Set a Permissions-Policy for browser features the site does not need."),
            ("cross-origin-opener-policy", "low", "Cross-origin opener policy is missing", "Set Cross-Origin-Opener-Policy: same-origin after confirming popup flows still work."),
            ("cross-origin-embedder-policy", "low", "Cross-origin embedder policy is missing", "Set Cross-Origin-Embedder-Policy after confirming third-party resources send CORS or CORP headers."),
        ]
        for header, severity, title, fix in checks:
            if header not in h:
                findings.append(finding("header_" + header, severity, title,
                    "This response did not include a common browser protection header. Its absence is a configuration signal, not proof of a breach.", fix, "Website developer", "high"))
        # Browsers enforce every CSP header (intersection); a restrictive
        # frame-ancestors in any one of them protects the page.
        frame_protected = False
        for policy_value in response.headers.get_list("content-security-policy") or [h.get("content-security-policy", "")]:
            directives = {part.strip().split(None, 1)[0].lower(): part.strip().split(None, 1)[1:]
                          for part in policy_value.split(";") if part.strip()}
            frame_rule = directives.get("frame-ancestors", [])
            if frame_rule and frame_rule[0].strip() and "*" not in frame_rule[0].split():
                frame_protected = True
                break
        if h.get("x-frame-options", "").strip().upper() not in ("DENY", "SAMEORIGIN") and not frame_protected:
            findings.append(finding("frame_protection", "medium", "Clickjacking protection was not found",
                "The response did not show a common control that limits embedding this page in another site.",
                "Set X-Frame-Options or a frame-ancestors rule in Content Security Policy.", "Website developer"))
        hsts = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)\s*(?:;|$)", h.get("strict-transport-security", ""), re.IGNORECASE)
        if "strict-transport-security" in h and (not hsts or int(hsts[1]) == 0):
            findings.append(finding("hsts_disabled", "high", "HSTS is disabled or invalid",
                "The returned HSTS header does not contain a positive max-age value.",
                "Configure a valid positive HSTS max-age after confirming HTTPS across the site.", "Website developer", "high"))
        if "x-content-type-options" in h and h["x-content-type-options"].strip().lower() != "nosniff":
            findings.append(finding("nosniff_invalid", "low", "Content type protection has an unsupported value",
                "The browser protection header must use the nosniff value.",
                "Set X-Content-Type-Options: nosniff.", "Website developer", "high"))
        server = h.get("server", "") + " " + h.get("x-powered-by", "")
        if server.strip():
            findings.append(finding("server_disclosure", "low", "Server technology is disclosed",
                "A response header reveals server or framework details that may help attackers fingerprint the site.",
                "Remove unnecessary version and framework details from public response headers.", "Website developer", "high"))
        for cookie in response.headers.get_list("set-cookie"):
            parsed_cookie = SimpleCookie()
            try:
                parsed_cookie.load(cookie)
            except CookieError:
                parsed_cookie = SimpleCookie()
            def _cookie_incomplete(morsel) -> bool:
                samesite = (morsel["samesite"] or "").strip().strip("'\"").lower()
                valid_samesite = samesite in ("lax", "strict", "none")
                if samesite == "none" and not morsel["secure"]:
                    valid_samesite = False
                return not (morsel["secure"] and morsel["httponly"] and valid_samesite)
            if any(_cookie_incomplete(morsel) for morsel in parsed_cookie.values()):
                findings.append(finding("cookie_flags", "medium", "A cookie is missing protective flags",
                    "At least one cookie did not show Secure, HttpOnly, and SameSite attributes. Some cookies may not need every flag.",
                    "Review each cookie and enable the flags that match its use.", "Website developer", "medium"))
                break
        content_type = response.headers.get("content-type", "").lower()
        body = body if ("text/html" in content_type or "application/xhtml+xml" in content_type) else ""
        resources = _ResourceParser()
        resources.feed(body)
        if resources.insecure:
            findings.append(finding("mixed_content_hint", "medium", "An insecure page resource was found",
                "The HTTPS response references an HTTP resource. Ordinary hyperlinks are excluded; execution depends on browser policy and page behavior.",
                "Serve images, scripts, styles, and embedded resources over HTTPS.", "Website developer", "high"))
        low_body = body.lower()
        if "wp-content" in low_body or "wp-includes" in low_body:
            findings.append(finding("cms_hint", "info", "WordPress appears to be in use",
                "A public page reference suggests WordPress. This is an informational technology hint, not a vulnerability finding.",
                "Keep WordPress core, themes, and plugins maintained.", "Website developer", "medium"))
        findings.extend(secret_findings(body, final_url, timeout, user_agent, deadline_end))
        if deep_token:
            if remaining() < 20:
                findings.append(finding("deep_check_incomplete", "info", "Deep checks could not complete",
                    "The scan time budget was nearly exhausted before the ownership-verified deep checks could run. "
                    "This does not establish that they would pass.",
                    "Retry the deep scan; if it keeps timing out, contact Evidara support.", "Website developer", "low"))
            else:
                from .deep_checks import deep_findings
                findings.extend(deep_findings(host, final_url, body, timeout, user_agent, deadline_end))
        if remaining() > 3:
            txt_status, txt_body = _fetch_security_txt(final_scheme, host, timeout, user_agent, final_addresses)
            if txt_status == "missing":
                findings.append(finding("security_txt", "info", "No security.txt contact was found",
                    "A standard public security contact file was not available at the well-known path.",
                    "Consider publishing a security.txt file with an appropriate contact channel.", "Website owner", "medium"))
            elif txt_status == "present":
                problem = _security_txt_finding(txt_body)
                if problem:
                    findings.append(problem)

    findings.extend(email_findings(host))
    dnssec = _has_dnssec_key(host)
    if dnssec is None:
        if not any(f["check_id"] == "dns_lookup_incomplete" for f in findings):
            findings.append(finding("dns_lookup_incomplete", "info", "A DNS check could not complete",
                "The DNSSEC lookup was unavailable or timed out. This does not establish that DNSSEC is disabled.",
                "Retry later or ask the domain administrator to check the DNS resolver.", "Domain administrator", "low"))
    elif not dnssec:
        findings.append(finding("dnssec", "info", "DNSSEC was not confirmed",
            "The DNS lookup did not return a DNSSEC key. DNSSEC may be disabled or the resolver may not expose the record.",
            "Ask the domain provider whether DNSSEC is enabled and validated.", "Domain administrator", "low"))

    # Reuse the addresses validated for the actual HTTP fetch; _tls_findings
    # resolves (and fails soft) only if they are unavailable.
    tls_timeout = timeout if remaining() == float("inf") else max(0.5, min(timeout, remaining() - 1))
    findings.extend(_tls_findings(host, tls_timeout, final_addresses))
    legacy_addresses = final_addresses
    if not legacy_addresses:
        try:
            legacy_addresses = public_addresses(host)
        except ValueError:
            legacy_addresses = []
    legacy_versions = []
    for version, label in ((ssl.TLSVersion.TLSv1, "TLS 1.0"), (ssl.TLSVersion.TLSv1_1, "TLS 1.1")):
        if remaining() < timeout:
            break
        probe_timeout = timeout if remaining() == float("inf") else min(timeout, max(0.5, remaining() - 1))
        if _supports_legacy_tls(host, 443, version, probe_timeout, legacy_addresses):
            legacy_versions.append(label)
    if legacy_versions:
        findings.append(finding("legacy_tls", "high", "Older TLS protocol is enabled",
            "The server accepted a handshake using " + " and ".join(legacy_versions) + ". Older protocols provide weaker protection.",
            "Ask the hosting provider to disable TLS 1.0 and TLS 1.1 and keep TLS 1.2 or newer enabled.", "Website developer", "high"))
    return findings


class _ResourceParser(HTMLParser):
    """Inspect actual resource attributes, excluding links and plain text."""

    def __init__(self):
        super().__init__()
        self.insecure = False
        self.scripts: list[str] = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "script" and values.get("src"):
            self.scripts.append(values["src"].strip())
        keys = {"script": ("src",), "img": ("src", "srcset"), "iframe": ("src",),
                "audio": ("src",), "video": ("src", "poster"), "source": ("src", "srcset"),
                "object": ("data",), "embed": ("src",)}.get(tag, ())
        if tag == "link" and "stylesheet" in (values.get("rel") or "").lower().split():
            keys = ("href",)
        for key in keys:
            value = (values.get(key) or "").strip().lower()
            if key == "srcset":
                self.insecure |= any(part.strip().startswith("http://") for part in value.split(","))
            else:
                self.insecure |= value.startswith("http://")


def email_findings(host: str) -> list[dict]:
    """Keep resolver failure distinct from authoritative absence; never invent a pass."""
    findings = []

    incomplete_reported = False

    def lookup(name, kind):
        nonlocal incomplete_reported
        try:
            return _dns(name, kind)
        except dns.exception.DNSException:
            if not incomplete_reported:
                incomplete_reported = True
                findings.append(finding("dns_lookup_incomplete", "info", "A DNS check could not complete",
                    f"The {kind} lookup was unavailable or timed out. This does not establish that a record is missing.",
                    "Retry later or ask the domain administrator to check the DNS resolver.", "Domain administrator", "low"))
            return None

    records = lookup(host, "TXT")
    if records is not None:
        spf = [record for record in records if re.match(r"^v=spf1(?:\s|$)", record, re.IGNORECASE)]
        if not spf:
            findings.append(finding("spf", "high", "SPF record was not found",
                "The DNS answer contained no recognizable SPF policy.",
                "Ask your email provider to publish one SPF policy covering all legitimate senders.", "Email administrator"))
        elif len(spf) > 1:
            findings.append(finding("spf_multiple", "high", "More than one SPF record was found",
                "Multiple SPF policies produce a permanent policy error.",
                "Combine authorized senders into one SPF record with your provider.", "Email administrator", "high"))
        elif any(token in ("+all", "?all") for token in spf[0].lower().split()):
            findings.append(finding("spf_permissive", "high", "SPF allows every sender",
                "The record ends with a permissive +all/?all mechanism, so SPF provides no meaningful sender restriction.",
                "Inventory legitimate senders, then replace it with the provider's restrictive policy.", "Email administrator", "high"))
    records = lookup("_dmarc." + host, "TXT")
    if records is not None:
        policies = [r for r in records if re.match(r"^v=DMARC1(?:;|$)", r, re.IGNORECASE)]
        if not policies:
            findings.append(finding("dmarc", "medium", "DMARC policy was not found",
                "The DNS answer contained no recognizable DMARC policy.",
                "Start with a monitored policy and coordinate enforcement with your email administrator.", "Email administrator"))
        elif len(policies) > 1:
            findings.append(finding("dmarc_invalid", "medium", "Multiple DMARC policies were found",
                "More than one DMARC record prevents a single valid policy being selected.",
                "Publish exactly one DMARC policy at _dmarc.", "Email administrator", "high"))
        else:
            tags = [part.strip().split("=", 1) for part in policies[0].split(";") if part.strip()]
            names = [pair[0].strip().lower() for pair in tags]
            policy = {pair[0].strip().lower(): pair[1].strip().lower() for pair in tags if len(pair) == 2}
            if any(len(pair) != 2 for pair in tags) or len(set(names)) != len(names) or policy.get("p") not in ("none", "quarantine", "reject"):
                findings.append(finding("dmarc_invalid", "medium", "DMARC policy needs review",
                    "The policy has missing, duplicate, or unsupported tags in this basic syntax check.",
                    "Validate the complete DMARC policy with your email administrator.", "Email administrator", "high"))
            elif policy["p"] == "none":
                findings.append(finding("dmarc_monitoring", "medium", "DMARC is in monitoring mode",
                    "p=none requests reports but does not request quarantine or rejection of failing mail.",
                    "Review reports and authenticate legitimate senders before moving to quarantine or reject.", "Email administrator", "high"))
    mx = lookup(host, "MX")
    if mx == []:
        findings.append(finding("mx", "info", "No mail exchanger was found",
            "This can be intentional for a domain that does not receive mail.",
            "Confirm whether the domain should receive email.", "Email administrator"))
    if mx:
        sts = lookup("_mta-sts." + host, "TXT")
        if sts is not None and not any(re.match(r"^v=STSv1(?:;|$)", record, re.IGNORECASE) for record in sts):
            findings.append(finding("mta_sts", "info", "MTA-STS was not found",
                "Without MTA-STS, other mail servers may deliver to this domain over unencrypted connections or without verifying the certificate.",
                "Ask the email administrator to publish an MTA-STS policy if the hosting provider supports it.", "Email administrator", "medium"))
        tls_rpt = lookup("_smtp._tls." + host, "TXT")
        if tls_rpt is not None and not any(re.match(r"^v=TLSRPTv1(?:;|$)", record, re.IGNORECASE) for record in tls_rpt):
            findings.append(finding("tls_rpt", "info", "TLS reporting was not found",
                "A TLS-RPT record lets other mail servers report failed encrypted deliveries so problems can be fixed.",
                "Ask the email administrator to publish a TLS-RPT record pointing at a monitored mailbox.", "Email administrator", "medium"))
    caa = lookup(host, "CAA")
    if caa is not None and not caa:
        findings.append(finding("caa", "info", "No CAA record was found",
            "A CAA record restricts which certificate authorities may issue certificates for this domain. Without one, any trusted authority can issue.",
            "Ask the domain administrator to publish a CAA record listing the authorities you use.", "Domain administrator", "medium"))
    selectors = ("default", "google", "selector1", "selector2", "k1", "mail", "dkim", "s1", "s2")
    found = False
    complete = True
    for selector in selectors:
        records = lookup(f"{selector}._domainkey.{host}", "TXT")
        if records is None:
            complete = False
            break
        if any(re.search(r"(?:^|;)\s*p\s*=\s*[^;\s]+", record, re.IGNORECASE) for record in records):
            found = True
            break
    if not found and complete:
        findings.append(finding("dkim", "info", "Common DKIM selectors were not found",
            "Custom selectors may exist. This does not prove DKIM is absent.",
            "Confirm signing and selector configuration with the email provider.", "Email administrator", "low"))
    return findings
