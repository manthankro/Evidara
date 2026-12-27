"""Live-network accuracy smoke (badssl.com). Skipped unless EVIDARA_LIVE_SMOKE=1.

Runs nightly in CI (.github/workflows/nightly.yml), never as a PR gate:
real-network tests are intentionally non-deterministic (DNS, routing).
"""

import os

import pytest

pytestmark = pytest.mark.skipif(
    os.getenv("EVIDARA_LIVE_SMOKE") != "1",
    reason="set EVIDARA_LIVE_SMOKE=1 (nightly workflow does this)",
)

from evidara import checks


def tls_ids(host):
    return [f["check_id"] for f in checks._tls_findings(host, 10, checks.public_addresses(host))]


def test_badssl_expired_certificate():
    assert "tls_expired" in tls_ids("expired.badssl.com")


def test_badssl_wrong_host():
    assert "tls_certificate_invalid" in tls_ids("wrong.host.badssl.com")


def test_badssl_self_signed():
    assert "tls_certificate_invalid" in tls_ids("self-signed.badssl.com")


def test_badssl_valid_certificate():
    assert "tls_valid" in tls_ids("badssl.com")
