from datetime import UTC, datetime, timedelta
from uuid import uuid4

import dns.exception
import dns.resolver
import pytest

from kavachscan.checks import _dns, _ResourceParser, email_findings
from kavachscan.storage import get_report, initialize, purge_expired, save_report


@pytest.mark.parametrize('html,expected', [
    ('<a href="http://example.com">Link</a>', False),
    ('<!-- http://example.com --><p>http://example.com</p>', False),
    ('<img src="http://example.com/a.png">', True),
    ('<script src="http://example.com/a.js"></script>', True),
    ('<img srcset="https://example.com/a 1x, http://example.com/b 2x">', True),
    ('<link rel="stylesheet" href="http://example.com/style.css">', True),
    ('<link rel href="https://example.com">', False),
])
def test_mixed_content_resource_precision(html, expected):
    parser = _ResourceParser()
    parser.feed(html)
    assert parser.insecure == expected


def test_dns_timeout_is_not_an_absent_record(monkeypatch):
    def fail(*args, **kwargs):
        raise dns.exception.Timeout
    monkeypatch.setattr('kavachscan.checks.dns.resolver.resolve', fail)
    with pytest.raises(dns.exception.Timeout):
        _dns('example.com', 'TXT')
    findings = email_findings('example.com')
    assert findings
    assert all(f['check_id'] == 'dns_lookup_incomplete' and f['severity'] == 'info' for f in findings)


def test_txt_chunks_are_joined(monkeypatch):
    class Record:
        strings = (b'v=spf1 ', b'-all')
    monkeypatch.setattr('kavachscan.checks.dns.resolver.resolve', lambda *a, **k: [Record()])
    assert _dns('example.com', 'TXT') == ['v=spf1 -all']


@pytest.mark.parametrize('policy,expected', [
    ('v=DMARC1; p=none', 'dmarc_monitoring'),
    ('v=DMARC1; p=reject', None),
    ('v=DMARC1; p=quarantine', None),
    ('v=DMARC1; p=invalid', 'dmarc_invalid'),
    ('v=DMARC1; p=reject; p=none', 'dmarc_invalid'),
])
def test_dmarc_policy_analysis(monkeypatch, policy, expected):
    def query(name, kind):
        if name.startswith('_dmarc.'):
            return [policy]
        if kind == 'TXT' and name == 'example.com':
            return ['v=spf1 -all']
        return []
    monkeypatch.setattr('kavachscan.checks._dns', query)
    dmarc = [f['check_id'] for f in email_findings('example.com') if f['check_id'].startswith('dmarc')]
    assert dmarc == ([expected] if expected else [])


def test_report_expiry_cascades_findings_and_preserves_recent_reports(monkeypatch, tmp_path):
    monkeypatch.setenv('KAVACHSCAN_DATA_DIR', str(tmp_path))
    initialize()
    def report(age):
        now = (datetime.now(UTC) - timedelta(days=age)).isoformat()
        return {'id': str(uuid4()), 'url': 'https://example.com', 'domain': 'example.com',
                'created_at': now, 'consented_at': now, 'disclosure_version': 'test',
                'score': 100, 'grade': 'A', 'elapsed_ms': 1, 'findings': []}
    expired, recent = report(91), report(1)
    save_report(expired)
    assert purge_expired() == 1
    save_report(recent)
    assert get_report(expired['id']) is None
    assert get_report(recent['id'])['expires_at'] > recent['created_at']


def test_partial_address_resolution_fails_closed(monkeypatch):
    from kavachscan.checks import public_addresses

    class Answer:
        rrset = True
        def __iter__(self):
            return iter(['93.184.216.34'])
    def resolve(host, kind, **kwargs):
        if kind == 'AAAA':
            raise dns.exception.Timeout
        return Answer()
    monkeypatch.setattr('kavachscan.checks.dns.resolver.resolve', resolve)
    with pytest.raises(ValueError, match='could not complete'):
        public_addresses('example.com')


def test_https_downgrade_is_refused(monkeypatch):
    import httpx

    from kavachscan.checks import _http

    class Transport(httpx.BaseTransport):
        def handle_request(self, request):
            return httpx.Response(302, headers={'location': 'http://example.com/'},
                                  stream=httpx.ByteStream(b''), request=request)
    monkeypatch.setattr('kavachscan.checks.public_addresses', lambda host: ['93.184.216.34'])
    monkeypatch.setattr('kavachscan.checks._PinnedHTTPTransport', lambda *args: Transport())
    with pytest.raises(ValueError, match='unencrypted'):
        _http('https://example.com/', 1, 'test')


@pytest.mark.parametrize('headers,expected', [
    ({'strict-transport-security': 'max-age=0'}, 'hsts_disabled'),
    ({'x-frame-options': 'ALLOWALL'}, 'frame_protection'),
    ({'content-security-policy': 'frame-ancestors *'}, 'frame_protection'),
    ({'x-content-type-options': 'invalid'}, 'nosniff_invalid'),
    ({'set-cookie': 'secure_session=httponly_samesite; Path=/'}, 'cookie_flags'),
])
def test_header_and_cookie_values_are_checked(monkeypatch, headers, expected):
    import httpx

    from kavachscan.checks import run_checks

    response = httpx.Response(200, headers={'content-type': 'text/html', **headers}, content=b'')
    monkeypatch.setattr('kavachscan.checks._http', lambda *args: (response, '', 'https://example.com/', []))
    monkeypatch.setattr('kavachscan.checks.email_findings', lambda host: [])
    monkeypatch.setattr('kavachscan.checks.public_addresses', lambda host: ['93.184.216.34'])
    monkeypatch.setattr('kavachscan.checks._has_dnssec_key', lambda host: True)
    monkeypatch.setattr('kavachscan.checks._supports_legacy_tls', lambda *args: False)
    def unavailable(*args):
        raise OSError('fixture')
    monkeypatch.setattr('kavachscan.checks._connect_public', unavailable)
    monkeypatch.setattr(httpx.Client, 'head', lambda *a, **k: httpx.Response(404))
    findings = run_checks('https://example.com/', 1, 'test')
    assert expected in [f['check_id'] for f in findings]
    assert next(f for f in findings if f['check_id'] == 'tls')['severity'] == 'info'


def test_pinned_transport_network_failure_is_partial_not_a_false_defect(monkeypatch):
    import httpcore

    from kavachscan.checks import _http

    class FailingTransport:
        def __init__(self, *args):
            raise httpcore.ConnectError('fixture connection failure')
    monkeypatch.setattr('kavachscan.checks.public_addresses', lambda host: ['93.184.216.34'])
    monkeypatch.setattr('kavachscan.checks._PinnedHTTPTransport', FailingTransport)
    response, _, _, findings = _http('https://example.com', 1, 'fixture')
    assert response is None
    assert findings[0]['check_id'] == 'http_reachable'
    assert findings[0]['severity'] == 'info'


def test_slow_stream_stops_after_transfer_budget(monkeypatch):
    import httpx

    from kavachscan.checks import _http

    clock = iter([0, 0, 2])
    monkeypatch.setattr('kavachscan.checks.monotonic', lambda: next(clock))
    monkeypatch.setattr('kavachscan.checks.public_addresses', lambda host: ['93.184.216.34'])
    class Stream(httpx.SyncByteStream):
        def __iter__(self):
            for _ in range(100):
                yield b'x'
    class Transport(httpx.BaseTransport):
        def handle_request(self, request):
            return httpx.Response(200, stream=Stream(), request=request)
    monkeypatch.setattr('kavachscan.checks._PinnedHTTPTransport', lambda *args: Transport())
    response, _, _, findings = _http('https://example.com', 1, 'fixture')
    assert response is None
    assert findings[0]['check_id'] == 'http_reachable'


def test_pinned_backend_retries_core_connection_failures(monkeypatch):
    import httpcore

    from kavachscan.checks import _PinnedNetworkBackend

    marker = object()
    def connect(_backend, address, *args):
        if address == '93.184.216.34':
            raise httpcore.ConnectError('fixture')
        return marker
    monkeypatch.setattr(httpcore.SyncBackend, 'connect_tcp', connect)
    backend = _PinnedNetworkBackend('example.com', ['93.184.216.34', '1.1.1.1'])
    assert backend.connect_tcp('example.com', 443, timeout=1) is marker


def test_public_address_retries_share_one_connection_budget(monkeypatch):
    from kavachscan.checks import _connect_public

    ticks = iter([0, 0, 2])
    attempts = []
    monkeypatch.setattr('kavachscan.checks.monotonic', lambda: next(ticks))
    def unavailable(address, timeout):
        attempts.append(address)
        raise OSError('fixture')
    monkeypatch.setattr('kavachscan.checks.socket.create_connection', unavailable)
    with pytest.raises(TimeoutError):
        _connect_public(443, ['93.184.216.34', '1.1.1.1'], 1)
    assert len(attempts) == 1
