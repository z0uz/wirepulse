"""Security regression tests for all P0 findings in docs/AUDIT.md."""
import base64
import json
import time
import zlib

import pytest

from netmon import audit_log, auth, flight_recorder, oidc, pcap_analyzer, respond, web
from scapy.all import IP, TCP, Ether
from netmon.state import monitor_data


def _fake_jwt(claims):
    hdr = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').rstrip(b'=').decode()
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b'=').decode()
    return f'{hdr}.{body}.fakesig'


def test_p0_oidc_fail_closed_claims_and_https(monkeypatch):
    c = oidc.OIDCClient()
    monkeypatch.setenv('NETMON_OIDC_ISSUER', 'http://insecure.example.com')
    monkeypatch.setenv('NETMON_OIDC_CLIENT_ID', 'wirepulse-client')
    with pytest.raises(ValueError, match='https://'):
        c.discover(fetcher=lambda u: {})

    # Valid HTTPS issuer, no admin group set -> must fail closed to 'viewer' (NEVER 'admin')
    monkeypatch.setenv('NETMON_OIDC_ISSUER', 'https://idp.example.com')
    monkeypatch.delenv('NETMON_OIDC_ADMIN_GROUP', raising=False)
    doc = {
        'authorization_endpoint': 'https://idp.example.com/auth',
        'token_endpoint': 'https://idp.example.com/token',
    }
    url, state = c.start_login('https://app.example.com/auth/oidc/callback', fetcher=lambda u: doc)
    assert 'nonce=' in url
    nonce = c._pending[state]['nonce']
    valid_tok = _fake_jwt({
        'iss': 'https://idp.example.com', 'aud': 'wirepulse-client',
        'sub': 'u1', 'email': 'alice@example.com', 'nonce': nonce,
        'exp': int(time.time()) + 300, 'groups': ['admins'],
    })
    res = c.complete_login('code1', state, fetcher=lambda u: doc, token_exchanger=lambda ep, f: {'id_token': valid_tok})
    assert res['role'] == 'viewer'

    # Expired token must be rejected
    _, state2 = c.start_login('https://app.example.com/auth/oidc/callback', fetcher=lambda u: doc)
    exp_tok = _fake_jwt({
        'iss': 'https://idp.example.com', 'aud': 'wirepulse-client',
        'sub': 'u1', 'exp': int(time.time()) - 300,
    })
    with pytest.raises(ValueError, match='expired'):
        c.complete_login('code2', state2, fetcher=lambda u: doc, token_exchanger=lambda ep, f: {'id_token': exp_tok})


def test_p0_demo_mode_and_viewer_block_raw_pcap_and_evidence(monkeypatch):
    # 1. Demo mode blocks raw PCAP export, process list, TLS keylog, and evidence download
    monkeypatch.setenv('NETMON_DEMO_MODE', '1')
    web.app.config['TESTING'] = True
    client = web.app.test_client()
    for path in (
        '/api/export.pcap',
        '/api/processes',
        '/api/tls/keylog',
        '/api/recorder/snapshots/test.pcap/download',
        '/api/diagnostics/objects/obj1/download',
    ):
        r = client.get(path, base_url='http://localhost')
        assert r.status_code == 403, f'{path} should be blocked in demo mode'

    # 2. Viewer token also blocked from raw PCAP / processes / keylog / evidence download
    monkeypatch.delenv('NETMON_DEMO_MODE', raising=False)
    web.configure_auth('127.0.0.1', password='secret-admin-pw', no_auth=False)
    monkeypatch.setattr(auth, 'verify_api_token', lambda tok: {'id': 'v1', 'label': 'viewer', 'role': 'viewer'} if tok == 'viewer-tok' else None)
    hdrs = {'Authorization': 'Bearer viewer-tok'}
    assert client.get('/api/full-stats', base_url='http://localhost', headers=hdrs).status_code == 200
    for path in ('/api/export.pcap', '/api/processes', '/api/tls/keylog', '/api/recorder/snapshots/x.pcap/download'):
        r = client.get(path, base_url='http://localhost', headers=hdrs)
        assert r.status_code == 403, f'{path} should be blocked for viewer role'


def test_p0_respond_blocks_private_and_non_string_ip(tmp_path, monkeypatch):
    monkeypatch.delenv('NETMON_ALLOW_PRIVATE_BLOCK', raising=False)
    rm = respond.ResponseManager(state_path=str(tmp_path / 'blocks.json'))
    with pytest.raises(ValueError, match='RFC1918'):
        rm.block_ip('10.0.0.5')
    with pytest.raises(ValueError, match='string'):
        rm.block_ip(12345)
    # Public IP succeeds in record mode
    entry = rm.block_ip('198.51.100.42', reason='C2')
    assert entry['ip'] == '198.51.100.42'


def test_p0_flight_recorder_writes_audit_log_entry(tmp_path, monkeypatch):
    alog = audit_log.AuditLog(path=str(tmp_path / 'audit.db'))
    monkeypatch.setattr(audit_log, '_audit', alog)
    rec = flight_recorder.FlightRecorder(evidence_dir=str(tmp_path / 'ev'))
    with monitor_data['lock']:
        old_raw = list(monitor_data['raw_packets'])
        monitor_data['raw_packets'].append(Ether() / IP(src='198.51.100.1', dst='198.51.100.2') / TCP(sport=1234, dport=80))
    try:
        snap = rec.capture_snapshot(reason='audit_verify', rule_id='NETMON-003', severity='critical')
        assert snap is not None
        entries = alog.query(limit=5, action='flight_recorder.snapshot')
        assert len(entries) >= 1 and entries[0]['target'] == snap['filename']
        assert alog.verify_chain()['valid'] is True
    finally:
        with monitor_data['lock']:
            monitor_data['raw_packets'].clear()
            monitor_data['raw_packets'].extend(old_raw)


def test_p0_decompression_bomb_capped():
    # Craft a 12 MB zero-filled gzip bomb (compresses to ~12 KB)
    bomb = zlib.compress(b'\x00' * (12 * 1024 * 1024))
    out, note = pcap_analyzer.decode_body(bomb, 'deflate')
    assert 'limit exceeded' in (note or '')
    assert out == bomb


def test_p0_malformed_json_and_rules_import_no_500(monkeypatch):
    monkeypatch.delenv('NETMON_DEMO_MODE', raising=False)
    web.configure_auth('127.0.0.1', password=None, no_auth=True)
    web.app.config['TESTING'] = True
    c = web.app.test_client()
    # Non-dict JSON body to /api/workbench/diff returns 400 (not 500)
    r = c.post('/api/workbench/diff', base_url='http://localhost', json=['not', 'a', 'dict'])
    assert r.status_code == 400
    # Non-string IP to /api/respond/block returns 400 (not 500)
    r = c.post('/api/respond/block', base_url='http://localhost', json={'ip': 12345})
    assert r.status_code == 400
    # /api/audit-log/verify exists
    assert c.get('/api/audit-log/verify', base_url='http://localhost').status_code == 200
