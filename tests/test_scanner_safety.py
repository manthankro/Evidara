import pytest

from kavachscan.checks import validate_target
from kavachscan.scoring import score_findings


def test_scoring_uses_plan_weights_and_clamps_at_zero():
    score, grade = score_findings([
        {"severity": "critical"}, {"severity": "high"}, {"severity": "medium"},
        {"severity": "low"}, {"severity": "info"},
    ])
    assert (score, grade) == (71, "C")
    assert score_findings([{"severity": "critical"}] * 10) == (0, "F")


def test_scoring_caps_at_100_for_informational_findings():
    assert score_findings([{"severity": "info"}]) == (100, "A")


@pytest.mark.parametrize("url", [
    "http://127.0.0.1", "http://localhost", "http://10.0.0.1", "http://192.168.1.1",
    "http://169.254.169.254", "http://8.8.8.8", "ftp://example.com",
    "http://example.com:8080", "https://user:secret@example.com",
    "https://example.com/private?token=secret",
])
def test_rejects_unsafe_or_ambiguous_targets(url):
    with pytest.raises(ValueError):
        validate_target(url)


def test_normalizes_a_public_domain_after_dns_validation(monkeypatch):
    monkeypatch.setattr("kavachscan.checks.public_addresses", lambda host: ["93.184.216.34"])
    assert validate_target("example.com/") == "https://example.com/"
