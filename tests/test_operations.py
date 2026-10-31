import asyncio
import sqlite3
from uuid import uuid4

import httpx
import pytest

from kavachscan import storage
from kavachscan.main import app


@pytest.mark.parametrize('failure', [sqlite3.OperationalError('private storage details'), PermissionError('private path')])
def test_storage_failure_is_safe_and_private_on_all_exports(monkeypatch, failure):
    def unavailable(*args):
        raise failure
    monkeypatch.setattr('kavachscan.main.get_report', unavailable)

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
            for suffix in ('', '/export.json', '/export.pdf'):
                response = await client.get(f'/api/scans/{uuid4()}{suffix}')
                assert response.status_code == 503
                assert 'private' not in response.text
                assert response.headers['cache-control'] == 'no-store'
                assert response.headers['referrer-policy'] == 'no-referrer'
    asyncio.run(exercise())


def test_database_readiness_distinguishes_liveness(monkeypatch, tmp_path):
    monkeypatch.setenv('KAVACHSCAN_DATA_DIR', str(tmp_path))
    storage.initialize()

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
            assert (await client.get('/api/ready')).json()['status'] == 'ready'
            def unavailable():
                raise sqlite3.OperationalError('private path')
            monkeypatch.setattr('kavachscan.main.check_storage', unavailable)
            response = await client.get('/api/ready')
            assert response.status_code == 503
            assert 'private' not in response.text
            assert (await client.get('/api/health')).status_code == 200
    asyncio.run(exercise())


def test_connection_closes_on_success_and_failure(monkeypatch, tmp_path):
    monkeypatch.setenv('KAVACHSCAN_DATA_DIR', str(tmp_path))
    storage.initialize()
    original_connect = storage.connect
    for should_fail in (False, True):
        db = original_connect()
        monkeypatch.setattr(storage, 'connect', lambda db=db: db)
        try:
            with storage.connection() as session:
                session.execute('SELECT 1')
                if should_fail:
                    raise RuntimeError('fixture')
        except RuntimeError:
            assert should_fail
        with pytest.raises(sqlite3.ProgrammingError, match='closed'):
            db.execute('SELECT 1')


def test_transaction_rolls_back_on_failure(monkeypatch, tmp_path):
    monkeypatch.setenv('KAVACHSCAN_DATA_DIR', str(tmp_path))
    storage.initialize()
    with pytest.raises(RuntimeError), storage.connection() as db:
        db.execute("INSERT INTO scans VALUES(?,?,?,?,?,?,?,?,?)",
                   ('fixture', 'https://example.com', 'example.com', 'now', 'now', 'test', 100, 'A', 1))
        raise RuntimeError('fixture interrupted write')
    with storage.connection() as db:
        assert db.execute('SELECT count(*) FROM scans').fetchone()[0] == 0


def test_report_store_backup_restore_roundtrip(monkeypatch, tmp_path):
    from datetime import UTC, datetime

    monkeypatch.setenv('KAVACHSCAN_DATA_DIR', str(tmp_path / 'original'))
    storage.initialize()
    now = datetime.now(UTC).isoformat()
    report = {'id': str(uuid4()), 'url': 'https://example.com', 'domain': 'example.com',
              'created_at': now, 'consented_at': now, 'disclosure_version': 'fixture',
              'score': 98, 'grade': 'A', 'elapsed_ms': 1,
              'findings': [{'check_id': 'fixture', 'severity': 'low', 'title': 'Fixture',
                            'explanation': 'Synthetic backup exercise.', 'fix': 'Review.',
                            'owner': 'Developer', 'confidence': 'high'}]}
    storage.save_report(report)
    expected = storage.get_report(report['id'])
    backup_path = tmp_path / 'backup.db'
    backup = sqlite3.connect(backup_path)
    try:
        with storage.connection() as source:
            source.backup(backup)
    finally:
        backup.close()
    monkeypatch.setenv('KAVACHSCAN_DATA_DIR', str(tmp_path / 'restored'))
    storage.initialize()
    backup = sqlite3.connect(backup_path)
    try:
        with storage.connection() as restored:
            backup.backup(restored)
            assert restored.execute('PRAGMA quick_check').fetchone()[0] == 'ok'
            assert restored.execute('PRAGMA foreign_key_check').fetchall() == []
    finally:
        backup.close()
    assert storage.get_report(report['id']) == expected


@pytest.mark.parametrize('url', ['https://example.com:private-token', 'https://example.com:999999', 'https://[invalid', 'https://exam\nple.com'])
def test_malformed_url_does_not_echo_parser_input(url):
    from kavachscan.checks import validate_target

    with pytest.raises(ValueError) as error:
        validate_target(url)
    assert 'private-token' not in str(error.value)
    assert url not in str(error.value)


def test_scan_capacity_rejects_before_network_work():
    from kavachscan.main import _scan_slots

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://test') as client:
            _scan_slots.acquire()
            _scan_slots.acquire()
            try:
                response = await client.post('/api/scans', json={'url': 'https://example.com', 'consent': True})
                assert response.status_code == 503
                assert response.headers['retry-after'] == '5'
            finally:
                _scan_slots.release()
                _scan_slots.release()
    asyncio.run(exercise())
