import dns.resolver
import httpcore
import httpx
import pytest

from kavachscan.checks import (
    _http,
    _PinnedHTTPTransport,
    _PinnedNetworkBackend,
    public_addresses,
    validate_target,
)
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


def test_pinned_backend_connects_to_validated_ip_and_keeps_host_check(monkeypatch):
    calls = []
    marker = object()

    def connect_tcp(_backend, host, port, timeout=None, local_address=None, socket_options=None):
        calls.append((host, port))
        return marker

    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", connect_tcp)
    backend = _PinnedNetworkBackend("Example.com", ["93.184.216.34"])

    assert backend.connect_tcp("example.com", 443) is marker
    assert calls == [("93.184.216.34", 443)]
    with pytest.raises(OSError, match="does not match"):
        backend.connect_tcp("attacker.example", 443)


def test_pinned_backend_tries_only_validated_addresses(monkeypatch):
    calls = []
    marker = object()

    def connect_tcp(_backend, host, port, timeout=None, local_address=None, socket_options=None):
        calls.append(host)
        if host == "93.184.216.34":
            raise OSError("unreachable")
        return marker

    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", connect_tcp)
    backend = _PinnedNetworkBackend("example.com", ["93.184.216.34", "1.1.1.1"])

    assert backend.connect_tcp("example.com", 443) is marker
    assert calls == ["93.184.216.34", "1.1.1.1"]


def test_pinned_transport_preserves_httpx_request_and_response(monkeypatch):
    captured = []

    def handle_request(_pool, request):
        captured.append(request)
        return httpcore.Response(200, headers=[(b"content-type", b"text/plain")], content=b"ok")

    monkeypatch.setattr(httpcore.ConnectionPool, "handle_request", handle_request)
    transport = _PinnedHTTPTransport("example.com", ["93.184.216.34"])
    request = httpx.Request("GET", "https://example.com/health")

    response = transport.handle_request(request)
    assert response.status_code == 200
    response.read()
    assert response.text == "ok"
    assert captured[0].url.host == b"example.com"
    assert captured[0].url.target == b"/health"
    response.close()
    transport.close()


def test_public_addresses_uses_bounded_a_and_aaaa_queries(monkeypatch):
    calls = []

    class Answer:
        def __init__(self, records):
            self.records = records
            self.rrset = records or None

        def __iter__(self):
            return iter(self.records)

    def resolve(host, record_type, *, lifetime, raise_on_no_answer):
        calls.append((host, record_type, lifetime, raise_on_no_answer))
        records = {"A": ["93.184.216.34"], "AAAA": ["2606:4700:4700::1111"]}
        return Answer(records[record_type])

    monkeypatch.setattr("kavachscan.checks.dns.resolver.resolve", resolve)

    assert public_addresses("example.com") == ["2606:4700:4700::1111", "93.184.216.34"]
    assert calls == [("example.com", "A", 3, False), ("example.com", "AAAA", 3, False)]


def test_public_addresses_rejects_a_mixed_public_and_private_answer(monkeypatch):
    class Answer:
        rrset = True

        def __iter__(self):
            return iter(["93.184.216.34", "10.0.0.5"])

    monkeypatch.setattr("kavachscan.checks.dns.resolver.resolve", lambda *args, **kwargs: Answer())

    with pytest.raises(ValueError, match="non-public"):
        public_addresses("example.com")


@pytest.mark.parametrize("address", ["10.0.0.5", "::1", "fe80::1", "fc00::1"])
def test_public_addresses_rejects_private_or_reserved_ipv4_and_ipv6(monkeypatch, address):
    class Answer:
        rrset = True

        def __iter__(self):
            return iter([address])

    monkeypatch.setattr("kavachscan.checks.dns.resolver.resolve", lambda *args, **kwargs: Answer())

    with pytest.raises(ValueError, match="non-public"):
        public_addresses("example.com")


def test_redirect_is_revalidated_and_next_request_gets_its_own_pinned_transport(monkeypatch):
    transports = []
    responses = [
        (302, {"Location": "/next"}, b""),
        (200, {"Content-Type": "text/html"}, b"<html>ok</html>"),
    ]

    class FakeTransport(httpx.BaseTransport):
        def __init__(self, host, addresses):
            self.host = host
            self.addresses = addresses
            self.requests = []
            transports.append(self)

        def handle_request(self, request):
            self.requests.append(request)
            status, headers, body = responses.pop(0)
            return httpx.Response(status, headers=headers, stream=httpx.ByteStream(body), request=request)

    validations = []
    monkeypatch.setattr("kavachscan.checks.public_addresses", lambda host: validations.append(host) or ["93.184.216.34"])
    monkeypatch.setattr("kavachscan.checks._PinnedHTTPTransport", FakeTransport)

    response, body, final_url, findings = _http("https://example.com/", 2, "test-agent")

    assert response is not None and response.status_code == 200
    assert body == "<html>ok</html>"
    assert final_url == "https://example.com/next"
    assert findings == []
    assert validations == ["example.com", "example.com", "example.com"]
    assert [transport.host for transport in transports] == ["example.com", "example.com"]
    assert [transport.addresses for transport in transports] == [["93.184.216.34"]] * 2


def test_dns_rebinding_to_private_address_is_rejected_before_connect(monkeypatch):
    connections = []

    class Answer:
        rrset = True

        def __init__(self, address):
            self.address = address

        def __iter__(self):
            return iter([self.address])

    addresses = iter(["93.184.216.34", "10.0.0.5"])

    def resolve(_host, record_type, **_kwargs):
        if record_type == "AAAA":
            raise dns.resolver.NoAnswer
        return Answer(next(addresses))

    monkeypatch.setattr("kavachscan.checks.dns.resolver.resolve", resolve)
    monkeypatch.setattr("kavachscan.checks._PinnedHTTPTransport", lambda *args: connections.append(args))

    validated = validate_target("https://example.com/")
    with pytest.raises(ValueError, match="non-public"):
        _http(validated, 2, "test-agent")
    assert connections == []


def test_cross_domain_redirect_is_rejected(monkeypatch):
    requests = []

    class FakeTransport(httpx.BaseTransport):
        def handle_request(self, request):
            requests.append(request)
            return httpx.Response(302, headers={"Location": "https://other.example/"},
                                  stream=httpx.ByteStream(b""), request=request)

    monkeypatch.setattr("kavachscan.checks.public_addresses", lambda _host: ["93.184.216.34"])
    monkeypatch.setattr("kavachscan.checks._PinnedHTTPTransport", lambda *_args: FakeTransport())

    with pytest.raises(ValueError, match="different domain"):
        _http("https://example.com/", 2, "test-agent")
    assert len(requests) == 1


def test_redirect_following_stops_at_fixed_limit(monkeypatch):
    transports = []

    class FakeTransport(httpx.BaseTransport):
        def __init__(self, *_args):
            transports.append(self)

        def handle_request(self, request):
            return httpx.Response(302, headers={"Location": "/next"},
                                  stream=httpx.ByteStream(b""), request=request)

    monkeypatch.setattr("kavachscan.checks.public_addresses", lambda _host: ["93.184.216.34"])
    monkeypatch.setattr("kavachscan.checks._PinnedHTTPTransport", FakeTransport)

    response, _body, _final_url, findings = _http("https://example.com/", 2, "test-agent")

    assert response is None
    assert len(transports) == 4
    assert findings[0]["check_id"] == "redirect_limit"
