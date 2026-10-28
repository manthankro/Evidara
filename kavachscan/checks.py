"""Bounded, read-only checks against public website and DNS configuration."""

from __future__ import annotations

import ipaddress
import socket
import ssl
from datetime import UTC, datetime
from urllib.parse import urljoin, urlparse

import dns.exception
import dns.flags
import dns.resolver
import httpcore
import httpx


def finding(check_id: str, severity: str, title: str, explanation: str, fix: str,
            owner: str = "Owner or developer", confidence: str = "medium") -> dict:
    return {"check_id": check_id, "severity": severity, "title": title,
            "explanation": explanation, "fix": fix, "owner": owner, "confidence": confidence}


def public_addresses(host: str) -> list[str]:
    addresses: set[str] = set()
    for record_type in ("A", "AAAA"):
        try:
            answer = dns.resolver.resolve(host, record_type, lifetime=3, raise_on_no_answer=False)
        except dns.exception.DNSException:
            continue
        if answer.rrset:
            addresses.update(str(record) for record in answer)
    addresses = sorted(addresses)
    for raw in addresses:
        address = ipaddress.ip_address(raw.split("%", 1)[0])
        if not address.is_global:
            raise ValueError("The site resolves to a non-public network address and cannot be scanned.")
    return addresses


def _connect_public(port: int, addresses: list[str], timeout: float) -> socket.socket:
    """Connect only to addresses already checked as globally routable."""
    last_error: OSError | None = None
    for address in addresses:
        try:
            return socket.create_connection((address, port), timeout=timeout)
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
        last_error: OSError | None = None
        for address in self.addresses:
            try:
                return super().connect_tcp(address, port, timeout, local_address, socket_options)
            except OSError as exc:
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


def validate_target(url: str) -> str:
    candidate = url.strip()
    if len(candidate) > 2048:
        raise ValueError("URL is too long.")
    parsed = urlparse(candidate if "://" in candidate else "https://" + candidate)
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
    if parsed.port not in (None, 80, 443):
        raise ValueError("Only standard web ports 80 and 443 are accepted.")
    if parsed.query:
        raise ValueError("Remove query parameters before scanning to avoid including private URL data.")
    addresses = public_addresses(host)
    if not addresses:
        raise ValueError("The domain did not resolve to a public IP address.")
    return parsed._replace(netloc=host + (f":{parsed.port}" if parsed.port else ""), fragment="").geturl()


def _dns(name: str, kind: str) -> list[str]:
    try:
        answer = dns.resolver.resolve(name, kind, lifetime=3)
        return [str(record).strip('"') for record in answer]
    except dns.exception.DNSException:
        return []


def _has_dnssec_key(name: str) -> bool:
    try:
        resolver = dns.resolver.Resolver()
        resolver.use_edns(edns=0, ednsflags=dns.flags.DO)
        answer = resolver.resolve(name, "DNSKEY", lifetime=3, raise_on_no_answer=False)
        return bool(answer.rrset)
    except dns.exception.DNSException:
        return False


def _supports_legacy_tls(host: str, port: int, version: ssl.TLSVersion,
                         timeout: float, addresses: list[str]) -> bool:
    """Try a TLS handshake only; never send application data over legacy TLS."""
    try:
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


def _http(url: str, timeout: float, user_agent: str) -> tuple[httpx.Response | None, str, str, list[dict]]:
    findings: list[dict] = []
    current = url
    headers = {"User-Agent": user_agent, "Accept": "text/html,*/*;q=0.1", "Accept-Encoding": "identity"}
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
                    body.extend(chunk[: max(0, 131072 - len(body))])
                    if len(body) >= 131072:
                        break
                response = httpx.Response(streamed.status_code, headers=streamed.headers,
                                          request=streamed.request, content=bytes(body))
        except httpx.HTTPError as exc:
            findings.append(finding("http_reachable", "medium", "Website could not be checked",
                f"A short public request did not complete ({type(exc).__name__}). This may be a temporary network or configuration issue.",
                "Ask your website maintainer to confirm the site is publicly reachable.", confidence="low"))
            return None, "", current, findings
        if response.status_code in (301, 302, 303, 307, 308) and response.headers.get("location"):
            redirected = validate_target(urljoin(current, response.headers["location"]))
            if urlparse(redirected).hostname != urlparse(url).hostname:
                raise ValueError("The site redirects to a different domain. Scan that domain only with its owner's permission.")
            current = redirected
            continue
        return response, response.content.decode(response.encoding or "utf-8", errors="replace"), current, findings
    findings.append(finding("redirect_limit", "low", "Too many redirects",
        "The website needed more redirects than this short scan follows.",
        "Ask the website maintainer to simplify the redirect chain.", confidence="low"))
    return None, "", current, findings


def run_checks(url: str, timeout: float, user_agent: str) -> list[dict]:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    findings: list[dict] = []
    response, body, final_url, network_findings = _http(url, timeout, user_agent)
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
        ]
        for header, severity, title, fix in checks:
            if header not in h:
                findings.append(finding("header_" + header, severity, title,
                    "This response did not include a common browser protection header. Its absence is a configuration signal, not proof of a breach.", fix, "Website developer", "high"))
        if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
            findings.append(finding("frame_protection", "medium", "Clickjacking protection was not found",
                "The response did not show a common control that limits embedding this page in another site.",
                "Set X-Frame-Options or a frame-ancestors rule in Content Security Policy.", "Website developer"))
        server = h.get("server", "") + " " + h.get("x-powered-by", "")
        if server.strip():
            findings.append(finding("server_disclosure", "low", "Server technology is disclosed",
                "A response header reveals server or framework details that may help attackers fingerprint the site.",
                "Remove unnecessary version and framework details from public response headers.", "Website developer", "high"))
        for cookie in response.headers.get_list("set-cookie"):
            lower = cookie.lower()
            missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in lower]
            if missing:
                findings.append(finding("cookie_flags", "medium", "A cookie is missing protective flags",
                    "At least one cookie response did not show all of Secure, HttpOnly, and SameSite. Some cookies may not need every flag.",
                    "Review each cookie and enable the flags that match its use.", "Website developer", "medium"))
                break
        body = body if "text/html" in response.headers.get("content-type", "") else ""
        if final_scheme == "https" and ("http://" in body.lower()):
            findings.append(finding("mixed_content_hint", "medium", "Possible mixed content reference found",
                "The returned HTML contains an HTTP URL. This quick check cannot confirm whether it is an active page resource.",
                "Review page resources and load them over HTTPS.", "Website developer", "low"))
        low_body = body.lower()
        if "wp-content" in low_body or "wp-includes" in low_body:
            findings.append(finding("cms_hint", "info", "WordPress appears to be in use",
                "A public page reference suggests WordPress. This is an informational technology hint, not a vulnerability finding.",
                "Keep WordPress core, themes, and plugins maintained.", "Website developer", "medium"))
        security_url = f"{final_scheme}://{host}/.well-known/security.txt"
        try:
            addresses = public_addresses(host)
            with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False,
                              transport=_PinnedHTTPTransport(host, addresses),
                              headers={"User-Agent": user_agent}) as client:
                sec = client.head(security_url)
            if sec.status_code >= 400:
                findings.append(finding("security_txt", "info", "No security.txt contact was found",
                    "A standard public security contact file was not available at the well-known path.",
                    "Consider publishing a security.txt file with an appropriate contact channel.", "Website owner", "medium"))
        except httpx.HTTPError:
            pass

    records = _dns(host, "TXT")
    spf = [record for record in records if record.lower().startswith("v=spf1")]
    if not spf:
        findings.append(finding("spf", "high", "SPF record was not found",
            "The domain did not return a recognizable SPF policy. Email spoofing protection may be incomplete.",
            "Ask the email provider to publish and validate one SPF record for this domain.", "Email administrator", "medium"))
    elif len(spf) > 1:
        findings.append(finding("spf_multiple", "high", "More than one SPF record was found",
            "Multiple SPF policies can cause receiving systems to treat the policy as invalid.",
            "Combine authorized senders into one SPF record with your email provider.", "Email administrator", "high"))
    dmarc = _dns("_dmarc." + host, "TXT")
    if not any(record.lower().startswith("v=dmarc1") for record in dmarc):
        findings.append(finding("dmarc", "medium", "DMARC policy was not found",
            "The domain did not return a recognizable DMARC policy to help receivers handle spoofed email.",
            "Start with a monitored DMARC policy and coordinate changes with the email administrator.", "Email administrator", "medium"))
    mx = _dns(host, "MX")
    if not mx:
        findings.append(finding("mx", "info", "No mail exchanger was found",
            "No MX record was returned. This may be expected if the domain does not receive email.",
            "Confirm whether this domain should receive email and configure MX records if needed.", "Email administrator", "medium"))
    selectors = ("default", "google", "selector1", "selector2", "k1", "mail", "dkim", "s1", "s2")
    dkim_found = any(_dns(f"{selector}._domainkey.{host}", "TXT") or _dns(f"{selector}._domainkey.{host}", "CNAME") for selector in selectors)
    if not dkim_found:
        findings.append(finding("dkim", "info", "Common DKIM selectors were not found",
            "The scan tried a short list of common selector names. A missing result does not prove DKIM is absent because providers use custom selectors.",
            "Confirm DKIM setup in the email provider's admin panel.", "Email administrator", "low"))
    if not _has_dnssec_key(host):
        findings.append(finding("dnssec", "info", "DNSSEC was not confirmed",
            "The DNS lookup did not return a DNSSEC key. DNSSEC may be disabled or the resolver may not expose the record.",
            "Ask the domain provider whether DNSSEC is enabled and validated.", "Domain administrator", "low"))

    addresses = public_addresses(host)
    try:
        context = ssl.create_default_context()
        with (_connect_public(parsed.port or 443, addresses, timeout) as sock,
              context.wrap_socket(sock, server_hostname=host) as tls):
            cert = tls.getpeercert()
        expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
        days = (expires - datetime.now(UTC)).days
        if days < 0:
            findings.append(finding("tls_expired", "critical", "TLS certificate appears expired",
                "The certificate's expiry date has passed.", "Renew the TLS certificate and verify automatic renewal.", "Website developer", "high"))
        elif days <= 30:
            findings.append(finding("tls_expiry", "high", f"TLS certificate expires in about {days} days",
                "A certificate close to expiry can interrupt secure browsing if it is not renewed.",
                "Confirm automatic renewal and verify the certificate after renewal.", "Website developer", "high"))
        else:
            findings.append(finding("tls_valid", "info", "TLS certificate is currently valid",
                f"The public certificate handshake succeeded; the certificate is valid for about {days} more days.",
                "Keep certificate renewal monitored.", "Website developer", "high"))
    except (OSError, ssl.SSLError, ValueError, KeyError):
        findings.append(finding("tls", "high", "TLS certificate could not be verified",
            "A secure TLS handshake or certificate check did not complete.",
            "Ask the hosting provider to check the certificate, hostname, and certificate chain.", "Website developer", "medium"))
    legacy_versions = []
    for version, label in ((ssl.TLSVersion.TLSv1, "TLS 1.0"), (ssl.TLSVersion.TLSv1_1, "TLS 1.1")):
        if _supports_legacy_tls(host, parsed.port or 443, version, timeout, addresses):
            legacy_versions.append(label)
    if legacy_versions:
        findings.append(finding("legacy_tls", "high", "Older TLS protocol is enabled",
            "The server accepted a handshake using " + " and ".join(legacy_versions) + ". Older protocols provide weaker protection.",
            "Ask the hosting provider to disable TLS 1.0 and TLS 1.1 and keep TLS 1.2 or newer enabled.", "Website developer", "high"))
    return findings
