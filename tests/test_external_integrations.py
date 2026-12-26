"""Opt-in integration tests for real external IdP/firewall/storage environments.

All tests skip unless the corresponding NETMON_TEST_* environment is configured.
"""
import os
import time

import pytest

from netmon import oidc, respond, storage_backends


@pytest.mark.skipif(not os.environ.get('NETMON_TEST_CLICKHOUSE_URL'),
                    reason='set NETMON_TEST_CLICKHOUSE_URL to run live ClickHouse test')
def test_live_clickhouse_export():
    backend = storage_backends.ClickHouseHTTPBackend()
    table = os.environ.get('NETMON_TEST_CLICKHOUSE_TABLE', 'wirepulse_events')
    res = backend.write_events(table, [{'source': 'wirepulse-test', 'ts': time.time(), 'kind': 'integration'}])
    assert res['written'] == 1 and res['http_status'] == 200


@pytest.mark.skipif(not os.environ.get('NETMON_TEST_POSTGRES_DSN'),
                    reason='set NETMON_TEST_POSTGRES_DSN to run live PostgreSQL test')
def test_live_postgres_export():
    backend = storage_backends.PostgresBackend()
    if not backend.driver_available():
        pytest.skip('psycopg/psycopg2 not installed')
    res = backend.write_events('wirepulse_events', [{'source': 'wirepulse-test', 'kind': 'integration'}])
    assert res['written'] == 1


@pytest.mark.skipif(not os.environ.get('NETMON_TEST_DUCKDB_PATH'),
                    reason='set NETMON_TEST_DUCKDB_PATH to run live DuckDB test')
def test_live_duckdb_export():
    backend = storage_backends.DuckDBBackend(path=os.environ['NETMON_TEST_DUCKDB_PATH'])
    if not backend.driver_available():
        pytest.skip('duckdb package not installed')
    res = backend.write_events('wirepulse_events', [{'source': 'wirepulse-test', 'kind': 'integration'}])
    assert res['written'] == 1


@pytest.mark.skipif(not (os.environ.get('NETMON_TEST_OIDC_ISSUER') and os.environ.get('NETMON_TEST_OIDC_CLIENT_ID')),
                    reason='set NETMON_TEST_OIDC_ISSUER/CLIENT_ID to run live OIDC discovery/JWKS test')
def test_live_oidc_discovery_and_jwks(monkeypatch):
    monkeypatch.setenv('NETMON_OIDC_ISSUER', os.environ['NETMON_TEST_OIDC_ISSUER'])
    monkeypatch.setenv('NETMON_OIDC_CLIENT_ID', os.environ['NETMON_TEST_OIDC_CLIENT_ID'])
    client = oidc.OIDCClient(state_path='')
    doc = client.discover()
    assert doc.get('authorization_endpoint') and doc.get('token_endpoint')
    jwks = client.get_jwks(doc=doc)
    assert jwks.get('keys')


@pytest.mark.skipif(os.environ.get('NETMON_TEST_FIREWALL') != '1',
                    reason='set NETMON_TEST_FIREWALL=1 to run real firewall block/unblock test')
def test_live_firewall_block_unblock(tmp_path, monkeypatch):
    monkeypatch.setenv('NETMON_ALLOW_FIREWALL', '1')
    target = os.environ.get('NETMON_TEST_FIREWALL_IP', '198.51.100.250')
    mgr = respond.ResponseManager(state_path=str(tmp_path / 'blocks.json'))
    entry = mgr.block_ip(target, reason='integration test', duration_minutes=1, mode='firewall')
    try:
        assert entry['mode'] == 'firewall' and mgr.is_blocked(target)
    finally:
        removed = mgr.unblock_ip(target, actor='integration-test')
        assert removed is not None and not mgr.is_blocked(target)
