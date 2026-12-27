"""Labeled accuracy corpus: known-good/known-bad cases for the detection logic.

Each case is one decision with known ground truth. The corpus must score
at least 99% and be deterministic when repeated. See /tmp harness history:
this corpus found and fixed a certificate-expiry boundary bug (a cert with
31 days left was reported as expiring within 30 days).
"""

import base64
import json
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import dns.exception
import httpx

from evidara import checks, code_scan
from evidara.analyst import analyze
from evidara.browser_scan import analyze_events
from evidara.checks import finding
from evidara.scoring import score_findings
from evidara.secret_patterns import secret_types

REAL_EMAIL_FINDINGS = checks.email_findings  # captured before any monkeypatching


def _b64url(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def _jwt(payload):
    return f"{_b64url({'alg': 'HS256', 'typ': 'JWT'})}.{_b64url(payload)}.abcDEF123"


def _fmt(dt):
    return dt.strftime("%b %d %H:%M:%S %Y GMT")


def run_corpus(monkeypatch):
    out = {}

    def record(name, ok):
        out[name] = bool(ok)

    # ---- A. secret formats ----
    positives = [
        ("sk_live_" + "a1B2" * 6, "Stripe live secret key"),
        ("rk_live_" + "a1B2" * 6, "Stripe live secret key"),
        ("AKIA" + "7K2P9XQ4M8ZT3VWB", "AWS access key ID"),
        ("token=AKIA7K2P9XQ4M8ZT3VWB;", "AWS access key ID"),
        ("ghp_" + "aB3" * 12, "GitHub token"),
        ("github_pat_" + "aB3_" * 21, "GitHub token"),
        ("-----BEGIN RSA PRIVATE KEY-----\n" + "QUJD" * 12, "private key"),
        ("-----BEGIN EC PRIVATE KEY-----\n" + "QUJD" * 12, "private key"),
        ("-----BEGIN PRIVATE KEY-----\n" + "QUJD" * 12, "private key"),
        ("AIza" + "aB3_-xY9" * 4 + "aB3", "Google API key"),
        ("xoxb-123456789012-abcdefghij-KLMN", "Slack token"),
        ("npm_" + "aB3" * 12, "npm access token"),
        ("pypi-AgEI" + "aB3" * 10, "PyPI token"),
        ("sb_secret_" + "aB3" * 8, "Supabase secret key"),
        ("sk-" + "aB3" * 16, "AI provider secret key"),
        ("sk-proj-" + "aB3" * 14, "AI provider secret key"),
        (_jwt({"role": "service_role", "iss": "supabase"}), "Supabase service_role key"),
    ]
    for i, (text, label) in enumerate(positives):
        record(f"A-pos-{i}-{label}", label in secret_types(text))

    negatives = [
        ("sk_test_" + "a1B2" * 6, "stripe-test-key"),
        ("AKIA123short", "akia-short"),
        ("AKIA" + "A" * 15, "akia-one-short"),
        ("ghp_" + "a" * 10, "ghp-short"),
        ("ghp_" + "a" * 35, "ghp-one-short"),
        ("npm_" + "a" * 35, "npm-one-short"),
        ("AIza" + "a" * 34, "google-one-short"),
        ("sk_live_" + "a" * 19, "stripe-one-short"),
        ("xoxb-" + "a" * 9, "slack-one-short"),
        ("-----BEGIN CERTIFICATE-----\n" + "QUJD" * 12, "public-cert"),
        (_jwt({"role": "anon"}), "anon-jwt"),
        ("eyJhbGciOiJIUzI1NiJ9.notvalidb64!!!.sig", "malformed-jwt"),
        ("const apiUrl = 'https://api.example.com/v1';", "benign-url"),
        ("password = 'changeme'", "placeholder"),
        ("the quick brown fox jumps over the lazy dog", "plain-english"),
    ]
    for text, name in negatives:
        record(f"A-neg-{name}", secret_types(text) == [])

    # ---- B. certificate classification ----
    now = datetime.now(UTC)
    cert_cases = [
        ({"notAfter": _fmt(now - timedelta(days=1))}, True, "tls_expired"),
        ({"notAfter": _fmt(now - timedelta(days=400))}, False, "tls_expired"),
        ({"notAfter": _fmt(now + timedelta(days=180))}, True, "tls_valid"),
        ({"notAfter": _fmt(now + timedelta(days=31))}, True, "tls_valid"),
        ({"notAfter": _fmt(now + timedelta(days=180))}, False, "tls_certificate_invalid"),
        ({"notAfter": _fmt(now + timedelta(days=10))}, True, "tls_expiry"),
        ({"notAfter": _fmt(now + timedelta(days=30))}, True, "tls_expiry"),
        ({"notAfter": _fmt(now + timedelta(days=10))}, False, "tls_certificate_invalid"),
        ({"notBefore": _fmt(now + timedelta(days=1)), "notAfter": _fmt(now + timedelta(days=90))}, False, "tls_certificate_invalid"),
        ({}, True, "tls"),
        ({"notAfter": "not-a-date"}, True, "tls"),
    ]
    for i, (cert, verified, expected) in enumerate(cert_cases):
        record(f"B-cert-{i}-{expected}", checks._cert_expiry_finding(cert, verified=verified)["check_id"] == expected)

    cipher_cases = [
        (("ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2", 256), False),
        (("AES128-GCM-SHA256", "TLSv1.2", 128), False),
        (("DES-CBC3-SHA", "TLSv1", 168), True),
        (("RC4-SHA", "TLSv1", 128), True),
        (("EXP-RC4-MD5", "TLSv1", 40), True),
        (None, False),
    ]
    for i, (cipher, expected) in enumerate(cipher_cases):
        record(f"B-cipher-{i}", checks._weak_cipher(cipher) == expected)

    # ---- C. email/DNS records ----
    monkeypatch.setattr(checks, "email_findings", REAL_EMAIL_FINDINGS)
    good = {
        "CAA": ['0 issue "letsencrypt.org"'],
        "_mta-sts.example.com": ["v=STSv1; mx=mail.example.com"],
        "_smtp._tls.example.com": ["v=TLSRPTv1; rua=mailto:tlsrpt@example.com"],
        "example.com": ["v=spf1 include:_spf.google.com -all"],
        "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        "default._domainkey.example.com": ["v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3"],
    }

    def email_run(base, mx_records):
        def fake(name, kind):
            if base.get("__all__") == "TIMEOUT":
                raise dns.exception.Timeout()
            if kind == "MX" and name == "example.com":
                if mx_records == "TIMEOUT":
                    raise dns.exception.Timeout()
                return mx_records
            if kind == "CAA" and name == "example.com":
                return base.get("CAA", [])
            value = base.get(name, [])
            if value == "TIMEOUT":
                raise dns.exception.Timeout()
            return value

        monkeypatch.setattr(checks, "_dns", fake)
        return [f["check_id"] for f in checks.email_findings("example.com")]

    mx_ok = ["10 mail.example.com."]
    ids = email_run(good, mx_ok)
    for absent in ("spf", "spf_permissive", "dmarc", "dmarc_invalid", "dmarc_monitoring", "mx", "dkim", "dns_lookup_incomplete", "mta_sts", "tls_rpt", "caa"):
        record(f"C-good-absent-{absent}", absent not in ids)

    ids = email_run({}, [])
    for present in ("spf", "dmarc", "mx", "dkim", "caa"):
        record(f"C-missing-present-{present}", present in ids)
    record("C-missing-no-mail-checks-without-mx", "mta_sts" not in ids and "tls_rpt" not in ids)

    no_sts = {k: v for k, v in good.items() if k not in ("_mta-sts.example.com", "_smtp._tls.example.com")}
    ids = email_run(no_sts, mx_ok)
    record("C-mta-sts-missing-flagged", "mta_sts" in ids)
    record("C-tls-rpt-missing-flagged", "tls_rpt" in ids)
    record("C-missing-no-incomplete", "dns_lookup_incomplete" not in ids)

    ids = email_run({**good, "example.com": ["v=spf1 include:_spf.google.com ?all"]}, mx_ok)
    record("C-spf-permissive", "spf_permissive" in ids)
    record("C-spf-permissive-not-missing", "spf" not in ids)

    ids = email_run({**good, "example.com": ["v=spf1 +all"]}, mx_ok)
    record("C-spf-plus-all", "spf_permissive" in ids)

    ids = email_run({**good, "example.com": ["v=spf1 -all"]}, mx_ok)
    record("C-spf-dash-all-clean", "spf" not in ids and "spf_permissive" not in ids)

    ids = email_run({**good, "example.com": ["v=spf1 -all", "v=spf1 include:x -all"]}, mx_ok)
    record("C-spf-multiple", "spf_multiple" in ids)

    ids = email_run({**good, "_dmarc.example.com": ["v=DMARC1; p=none; rua=mailto:d@example.com"]}, mx_ok)
    record("C-dmarc-none-monitoring", "dmarc_monitoring" in ids and "dmarc_invalid" not in ids)

    ids = email_run({**good, "_dmarc.example.com": ["v=DMARC1; p=quarantine"]}, mx_ok)
    record("C-dmarc-quarantine-clean", not ({"dmarc", "dmarc_invalid", "dmarc_monitoring"} & set(ids)))

    ids = email_run({**good, "_dmarc.example.com": ["v=DMARC1; p=banana"]}, mx_ok)
    record("C-dmarc-bad-policy", "dmarc_invalid" in ids)

    ids = email_run({**good, "_dmarc.example.com": ["v=DMARC1; rua=mailto:d@example.com"]}, mx_ok)
    record("C-dmarc-missing-p", "dmarc_invalid" in ids)

    ids = email_run({**good, "_dmarc.example.com": ["v=DMARC1; p=reject; p=none"]}, mx_ok)
    record("C-dmarc-duplicate-tag", "dmarc_invalid" in ids)

    ids = email_run({**good, "_dmarc.example.com": ["v=DMARC1; p = reject"]}, mx_ok)
    record("C-dmarc-spaces-not-invalid", "dmarc_invalid" not in ids)
    record("C-dmarc-spaces-not-missing", "dmarc" not in ids)
    record("C-dmarc-spaces-not-monitoring", "dmarc_monitoring" not in ids)

    ids = email_run({**good, "_dmarc.example.com": ["v=DMARC1; p=reject", "v=DMARC1; p=none"]}, mx_ok)
    record("C-dmarc-duplicate-record", "dmarc_invalid" in ids)

    ids = email_run({"__all__": "TIMEOUT"}, "TIMEOUT")
    record("C-dns-timeout-single-incomplete", ids == ["dns_lookup_incomplete"])

    # ---- D. HTTP headers / cookies via run_checks ----
    current = {"headers": [], "body": ""}

    def fake_http(url, timeout, ua):
        response = httpx.Response(200, headers=current["headers"], content=current["body"].encode())
        return response, current["body"], "https://example.com/", []

    monkeypatch.setattr(checks, "_http", fake_http)
    monkeypatch.setattr(checks, "email_findings", lambda host: [])
    monkeypatch.setattr(checks, "public_addresses", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(checks, "_has_dnssec_key", lambda host: True)
    monkeypatch.setattr(checks, "_supports_legacy_tls", lambda *a, **k: False)
    monkeypatch.setattr(checks, "_fetch_security_txt", lambda *a, **k: current.get("security_txt", ("unknown", "")))
    monkeypatch.setattr(checks, "_tls_findings", lambda *a, **k: [])

    protected = [
        ("strict-transport-security", "max-age=31536000; includeSubDomains"),
        ("content-security-policy", "default-src 'self'; frame-ancestors 'none'"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("permissions-policy", "camera=()"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-embedder-policy", "require-corp"),
        ("x-frame-options", "DENY"),
        ("content-type", "text/html"),
        ("set-cookie", "s=1; Secure; HttpOnly; SameSite=Lax; Path=/"),
    ]

    def run_with(headers, body="<html><body>hello</body></html>", security_txt=("unknown", "")):
        current["headers"] = headers
        current["body"] = body
        current["security_txt"] = security_txt
        return [f["check_id"] for f in checks.run_checks("https://example.com/", 1, "test")]

    def swap(headers, name, value):
        return [(k, value if k == name else v) for k, v in headers]

    def without(headers, *names):
        return [(k, v) for k, v in headers if k not in names]

    ids = run_with(protected)
    for absent in ("header_strict-transport-security", "header_content-security-policy",
                   "header_x-content-type-options", "header_referrer-policy",
                   "header_permissions-policy", "header_cross-origin-opener-policy",
                   "header_cross-origin-embedder-policy", "frame_protection", "hsts_disabled",
                   "nosniff_invalid", "cookie_flags", "server_disclosure"):
        record(f"D-protected-absent-{absent}", absent not in ids)

    ids = run_with([("content-type", "text/html")])
    for present in ("header_strict-transport-security", "header_content-security-policy",
                    "header_x-content-type-options", "header_referrer-policy",
                    "header_permissions-policy", "header_cross-origin-opener-policy",
                    "header_cross-origin-embedder-policy", "frame_protection"):
        record(f"D-bare-present-{present}", present in ids)

    ids = run_with(swap(protected, "strict-transport-security", "max-age=0"))
    record("D-hsts-zero-disabled", "hsts_disabled" in ids)
    record("D-hsts-zero-header-present", "header_strict-transport-security" not in ids)

    ids = run_with(swap(protected, "strict-transport-security", "includeSubDomains"))
    record("D-hsts-no-max-age", "hsts_disabled" in ids)

    ids = run_with(swap(protected, "strict-transport-security", "max-age=100"))
    record("D-hsts-small-ok", "hsts_disabled" not in ids)

    ids = run_with(swap(protected, "x-content-type-options", "sniff"))
    record("D-nosniff-wrong", "nosniff_invalid" in ids)

    ids = run_with(protected + [("server", "nginx/1.25.3")])
    record("D-server-disclosure", "server_disclosure" in ids)

    ids = run_with(without(swap(protected, "content-security-policy", "default-src 'self'; frame-ancestors 'self'"), "x-frame-options"))
    record("D-frame-csp-self", "frame_protection" not in ids)

    multi = without(protected, "x-frame-options", "content-security-policy") + [
        ("content-security-policy", "default-src 'self'"),
        ("content-security-policy", "frame-ancestors 'none'"),
    ]
    record("D-frame-second-csp", "frame_protection" not in run_with(multi))

    ids = run_with(without(swap(protected, "content-security-policy", "default-src 'self'; frame-ancestors *"), "x-frame-options"))
    record("D-frame-csp-wildcard", "frame_protection" in ids)

    ids = run_with(swap(protected, "x-frame-options", "sameorigin"))
    record("D-xfo-sameorigin-lower-ok", "frame_protection" not in ids)

    xfo_bad = swap(swap(protected, "x-frame-options", "ALLOWALL"), "content-security-policy", "default-src 'self'")
    record("D-xfo-invalid-flagged", "frame_protection" in run_with(xfo_bad))

    cookie_cases = [
        ("s=1; HttpOnly; SameSite=Lax; Path=/", True, "missing-secure"),
        ("s=1; Secure; SameSite=Lax; Path=/", True, "missing-httponly"),
        ("s=1; Secure; HttpOnly; Path=/", True, "missing-samesite"),
        ("s=1; Secure; HttpOnly; SameSite=None; Path=/", False, "none-secure-ok"),
        ("s=1; HttpOnly; SameSite=None; Path=/", True, "none-insecure"),
        ("s=1; Secure; HttpOnly; SameSite=Banana; Path=/", True, "invalid-value"),
        ("s=1; Secure; HttpOnly; SameSite=Strict; Path=/", False, "strict-ok"),
        ("s=1; Secure; HttpOnly; SameSite=LAX; Path=/", False, "case-insensitive-ok"),
    ]
    for cookie, should_flag, name in cookie_cases:
        record(f"D-cookie-{name}", ("cookie_flags" in run_with(swap(protected, "set-cookie", cookie))) == should_flag)

    two_cookies = [(k, v) for k, v in protected if k != "set-cookie"] + [
        ("set-cookie", "a=1; Secure; HttpOnly; SameSite=Lax; Path=/"),
        ("set-cookie", "b=2; HttpOnly; SameSite=Lax; Path=/"),
    ]
    record("D-cookie-second-bad", "cookie_flags" in run_with(two_cookies))

    ids = run_with(protected, '<html><body><img src="http://cdn.example.com/x.png"></body></html>')
    record("D-mixed-content", "mixed_content_hint" in ids)
    ids = run_with(protected, '<html><body><img src="https://cdn.example.com/x.png"></body></html>')
    record("D-mixed-content-absent", "mixed_content_hint" not in ids)
    ids = run_with(protected, '<html><body><link href="/wp-content/themes/x/style.css"></body></html>')
    record("D-wordpress-hint", "cms_hint" in ids)

    ids = run_with(protected, "<html><body>key=sk_live_" + "a1B2" * 6 + "</body></html>")
    record("D-body-secret", "exposed_secret_stripe_live_secret_key" in ids)
    record("D-body-secret-complete", "secret_check_incomplete" not in ids)
    ids = run_with(protected, "<html><body>all clean here</body></html>")
    record("D-body-clean", not any(i.startswith("exposed_secret") for i in ids))

    ids = run_with(protected, '<html><body>password = "x9kP2mQ7zR4vW8"</body></html>')
    record("D-assignment-secret-body", "exposed_secret_hardcoded_credential" in ids)
    ids = run_with(protected, '<html><body>password = "changeme123456"</body></html>')
    record("D-assignment-placeholder-ok", "exposed_secret_hardcoded_credential" not in ids)
    ids = run_with(protected, '<html><body>api_key = os.environ["API_KEY"]</body></html>')
    record("D-assignment-env-lookup-ok", "exposed_secret_hardcoded_credential" not in ids)

    valid_txt = "Contact: mailto:security@example.com\nExpires: 2999-01-01T00:00:00Z\n"
    ids = run_with(protected, security_txt=("present", valid_txt))
    record("D-security-txt-valid", "security_txt" not in ids and "security_txt_invalid" not in ids)
    expired_txt = "Contact: mailto:security@example.com\nExpires: 2020-01-01T00:00:00Z\n"
    ids = run_with(protected, security_txt=("present", expired_txt))
    record("D-security-txt-expired", "security_txt_invalid" in ids)
    ids = run_with(protected, security_txt=("present", "Expires: 2999-01-01T00:00:00Z\n"))
    record("D-security-txt-no-contact", "security_txt_invalid" in ids)
    ids = run_with(protected, security_txt=("missing", ""))
    record("D-security-txt-missing", "security_txt" in ids and "security_txt_invalid" not in ids)
    ids = run_with(protected, security_txt=("unknown", ""))
    record("D-security-txt-unknown-no-finding", "security_txt" not in ids and "security_txt_invalid" not in ids)

    # ---- E. code scan ----
    def scan_ids(files):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, content in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content) if isinstance(content, bytes) else path.write_text(content)
            return [f["check_id"] for f in code_scan.scan_files(root)]

    code_cases = [
        ({".env": "API_KEY=realvalue123456\n"}, "committed_env_file", True, "env-committed"),
        ({".env.local": "API_KEY=realvalue123456\n"}, "committed_env_file", True, "env-local"),
        ({".env.example": "API_KEY=\n"}, "committed_env_file", False, "env-example-ok"),
        ({".env": "API_KEY=\n# comment only\n"}, "committed_env_file", False, "env-empty-ok"),
        ({"config.yaml": "key: AKIA" + "7K2P9XQ4M8ZT3VWB" + "\n"}, "code_secret_aws_access_key_id", True, "yaml-aws"),
        ({"app.json": json.dumps({"k": "sk_live_" + "a1B2" * 6})}, "code_secret_stripe_live_secret_key", True, "json-stripe"),
        ({"run.sh": "export T=ghp_" + "aB3" * 12 + "\n"}, "code_secret_github_token", True, "sh-github"),
        ({"deploy.yml": "token: npm_" + "aB3" * 12 + "\n"}, "code_secret_npm_access_token", True, "yml-npm"),
        ({"min.js": "x" * 2500 + " eval(userInput)"}, "code_eval", True, "minified-eval"),
        ({"app.js": "const f = new Function(code);\n"}, "code_eval", True, "new-function"),
        ({"app.py": 'password = "x9kP2mQ7zR4vW8"\n'}, "code_hardcoded_secret", True, "hardcoded"),
        ({"app.py": 'password = "changemeplease123"\n'}, "code_hardcoded_secret", False, "placeholder-ok"),
        ({"app.py": 'api_key = os.environ["API_KEY"]\n'}, "code_hardcoded_secret", False, "env-lookup-ok"),
        ({"fake.js": b"\x00\x01 sk_live_" + b"a1B2" * 6}, "code_secret_stripe_live_secret_key", False, "binary-sniffed"),
    ]
    for files, check_id, should, name in code_cases:
        record(f"E-{name}", (check_id in scan_ids(files)) == should)
    record("E-clean", scan_ids({"app.py": "def add(a, b):\n    return a + b\n"}) == [])

    ids = scan_ids({"settings.ini": 'api_key = "x9kP2mQ7zR4vW8zz"\n'})
    record("E-ini-hardcoded-credential", "code_secret_hardcoded_credential" in ids)
    ids = scan_ids({"settings.ini": 'api_key = "your-key-here-1234"\n'})
    record("E-ini-placeholder-ok", "code_secret_hardcoded_credential" not in ids)

    def packages_of(files):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, content in files.items():
                (root / name).write_text(content)
            return code_scan._packages(root)

    record("E-osv-gemfile", ("RubyGems", "rake", "13.2.1") in packages_of(
        {"Gemfile.lock": "GEM\n  specs:\n    rake (13.2.1)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rake\n"}))
    record("E-osv-cargo", ("crates.io", "serde", "1.0.210") in packages_of(
        {"Cargo.lock": '[[package]]\nname = "serde"\nversion = "1.0.210"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n'}))
    record("E-osv-go", ("Go", "github.com/pkg/errors", "v0.9.1") in packages_of(
        {"go.mod": "module example.com/app\n\ngo 1.22\n\nrequire github.com/pkg/errors v0.9.1\n"}))
    record("E-osv-maven", ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1") in packages_of(
        {"pom.xml": "<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId>"
                    "<artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>"}))

    # ---- F. browser analysis ----
    def ev(url, status=200, body='{"ok": true}', **kw):
        return {"kind": "response", "url": url, "status": status, "method": "GET", "type": "fetch",
                "content_type": "application/json", "ms": 1, "body": body, **kw}

    def req(url):
        return {"kind": "request", "url": url, "method": "GET"}

    def browser_ids(events, host="example.com"):
        return [f["check_id"] for f in analyze_events(events, host)]

    ids = browser_ids([ev("https://api.example.com/auth", status=201, body='{"access_token":"abc"}')])
    record("F-api-201-sensitive", "anonymous_sensitive_data" in ids)
    record("F-api-201-endpoints", "endpoints_observed" in ids)
    ids = browser_ids([ev("https://other.example.net/auth", body='{"access_token":"abc"}')])
    record("F-cross-site-no-endpoints", "endpoints_observed" not in ids)
    record("F-cross-site-not-sensitive", "anonymous_sensitive_data" not in ids)
    record("F-500", "api_server_errors" in browser_ids([ev("https://example.com/api/x", status=500, body="oops")]))
    record("F-loop-20", "request_loop" in browser_ids([req("https://example.com/api/loop")] * 20))
    record("F-loop-15-threshold", "request_loop" in browser_ids([req("https://example.com/api/loop")] * 15))
    record("F-loop-14-below", "request_loop" not in browser_ids([req("https://example.com/api/loop")] * 14))
    record("F-loop-3-none", "request_loop" not in browser_ids([req("https://example.com/api/loop")] * 3))
    ids = browser_ids([ev("https://example.com/api/theme", body='{"theme":"dark"}')])
    record("F-clean-not-sensitive", "anonymous_sensitive_data" not in ids)
    record("F-clean-endpoints", "endpoints_observed" in ids)
    record("F-email-sensitive", "anonymous_sensitive_data" in browser_ids([ev("https://example.com/api/u", body='{"email":"a@b.c"}')]))
    record("F-slow", "slow_api" in browser_ids([ev("https://example.com/api/slow", ms=9000)]))
    record("F-console", "browser_errors" in browser_ids([{"kind": "console", "text": "Uncaught TypeError"}]))
    record("F-sensitive-404-ignored", "anonymous_sensitive_data" not in browser_ids([ev("https://example.com/api/x", status=404, body='{"access_token":"abc"}')]))
    record("F-co-uk-same-site", "anonymous_sensitive_data" in browser_ids(
        [ev("https://api.example.co.uk/x", body='{"access_token":"abc"}')], host="example.co.uk"))
    record("F-lookalike-ignored", "anonymous_sensitive_data" not in browser_ids(
        [ev("https://evil-example.com/x", body='{"access_token":"abc"}')]))

    # ---- G. scoring / analyst ----
    record("G-score-high", score_findings([{"severity": "high"}]) == (92, "A"))
    record("G-score-mixed", score_findings([{"severity": s} for s in ("critical", "high", "medium", "low")]) == (71, "C"))
    record("G-score-clean", score_findings([]) == (100, "A"))
    record("G-score-clamp", score_findings([{"severity": "critical"}] * 10)[0] == 0)
    dup = finding("dns_lookup_incomplete", "info", "A DNS check could not complete", "x", "y", "Dev", "low")
    verified = finding("ownership_verified", "info", "verified", "x", "y")
    result = analyze([dict(dup), dict(dup), verified], 100, "A")
    record("G-analyst-partial", result["coverage"]["partial"] is True)
    record("G-analyst-dedupe", result["coverage"]["notes"] == ["A DNS check could not complete"])
    clean = analyze([finding("tls_valid", "info", "ok", "x", "y")], 100, "A")
    record("G-analyst-clean-not-partial", clean["coverage"]["partial"] is False)

    return out


def test_labeled_corpus_accuracy_at_least_99_percent(monkeypatch):
    outcomes = run_corpus(monkeypatch)
    misses = sorted(name for name, ok in outcomes.items() if not ok)
    accuracy = (len(outcomes) - len(misses)) / len(outcomes)
    assert len(outcomes) >= 150, f"corpus too small: {len(outcomes)} decisions"
    assert accuracy >= 0.99, f"accuracy {accuracy:.2%} ({len(outcomes) - len(misses)}/{len(outcomes)}); misses: {misses}"


def test_corpus_deterministic_on_repeat(monkeypatch):
    assert run_corpus(monkeypatch) == run_corpus(monkeypatch)
