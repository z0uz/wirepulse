"""Regression tests for the remaining audit blockers fixed after ce8f525."""
import io
import os
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

from conftest import DEMO
from netmon import auth, dissect, display_filter, pcap_analyzer, respond, tshark_limit, web
from netmon.capture import AdvancedPacketMonitor


def _client_no_auth():
    os.environ.pop('NETMON_DEMO_MODE', None)
    web.configure_auth('127.0.0.1', password=None, no_auth=True)
    web.app.config['TESTING'] = True
    return web.app.test_client()


def test_oidc_callback_session_uses_subject(monkeypatch):
    monkeypatch.delenv('NETMON_DEMO_MODE', raising=False)
    web.configure_auth('127.0.0.1', password='secret-admin-pw', no_auth=False)

    class FakeClient:
        def enabled(self):
            return True

        def complete_login(self, code, state):
            return {'user': 'alice', 'subject': 'oidc-subject-123', 'role': 'viewer', 'next': '/'}

    monkeypatch.setattr(web.oidc, 'get_oidc_client', lambda: FakeClient())
    c = web.app.test_client()
    r = c.get('/auth/oidc/callback?code=x&state=y', base_url='http://localhost')
    assert r.status_code == 302
    set_cookie = r.headers.get('Set-Cookie', '')
    token = set_cookie.split(f'{auth.SESSION_COOKIE}=', 1)[1].split(';', 1)[0]
    sess = auth.verify_session(token)
    assert sess['u'] == 'oidc-subject-123' and sess['role'] == 'viewer'

    # A session whose u is an OIDC subject (not AUTH['user']) must authenticate and report that identity.
    r = c.get('/api/session', base_url='http://localhost')
    assert r.status_code == 200 and r.get_json()['user'] == 'oidc-subject-123'


def test_pcap_analyze_upload_over_2mb_not_413():
    c = _client_no_auth()
    payload = b'x' * (2 * 1024 * 1024 + 1024)
    r = c.post('/api/pcap/analyze', base_url='http://localhost',
               data={'file': (io.BytesIO(payload), 'big.pcap'), 'skip': 'packets,tshark'})
    assert r.status_code == 202  # >2MB PCAP uploads must not hit the generic 2MB guard


def test_packet_stream_alias_returns_text_and_byte_counts():
    AdvancedPacketMonitor().replay_file(DEMO)
    c = _client_no_auth()
    r = c.get('/api/packet/5/stream', base_url='http://localhost')
    assert r.status_code == 200
    d = r.get_json()
    assert isinstance(d['client_to_server'], str) and isinstance(d['c2s'], str)
    assert isinstance(d['server_to_client'], str) and isinstance(d['s2c'], str)
    assert d['c2s_bytes'] > 0 and d['s2c_bytes'] > 0
    assert d['client_to_server'] == d['directions']['c2s']['text']
    assert d['server_to_client'] == d['directions']['s2c']['text']


def test_brotli_decompression_is_bounded(monkeypatch):
    class BombDecompressor:
        def process(self, _chunk):
            return b'\x00' * (pcap_analyzer.MAX_DECOMP_BYTES + 1)

    class FakeBrotli:
        Decompressor = BombDecompressor

    monkeypatch.setattr(pcap_analyzer, 'brotli', FakeBrotli)
    out, note = pcap_analyzer.decode_body(b'compressed-bomb', 'br')
    assert out == b'compressed-bomb' and 'limit exceeded' in note

    class NoStreaming:
        @staticmethod
        def decompress(_body):
            raise AssertionError('unbounded brotli.decompress must not be called')

    monkeypatch.setattr(pcap_analyzer, 'brotli', NoStreaming)
    out, note = pcap_analyzer.decode_body(b'compressed-bomb', 'br')
    assert out == b'compressed-bomb' and 'streaming decoder unavailable' in note


def test_objects_cache_byte_cap(monkeypatch):
    c = _client_no_auth()
    metas = [{'id': 'obj-a'}, {'id': 'obj-b'}]
    blobs = {
        'obj-a': ('a.bin', 'application/octet-stream', b'a' * 6),
        'obj-b': ('b.bin', 'application/octet-stream', b'b' * 6),
    }
    monkeypatch.setattr(web, 'MAX_OBJECTS_CACHE_BYTES', 10)
    monkeypatch.setattr(web.diagnostics, 'extract_objects', lambda *a, **k: (metas, blobs))
    r = c.get('/api/diagnostics/objects', base_url='http://localhost')
    assert r.status_code == 200
    d = r.get_json()
    assert d['cached_bytes'] == 6 and d['cache_limit_bytes'] == 10
    assert len(web._objects_cache) == 1 and 'obj-a' in web._objects_cache
    assert next(m for m in d['objects'] if m['id'] == 'obj-b')['cached'] is False


def test_tshark_paths_use_shared_limiter(monkeypatch):
    assert display_filter.TSHARK_SEM is tshark_limit.TSHARK_SEM
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return SimpleNamespace(returncode=0, stdout='', stderr='')

    monkeypatch.setattr(display_filter.shutil, 'which', lambda name: '/usr/bin/tshark' if name == 'tshark' else None)
    monkeypatch.setattr(display_filter, 'run_tshark', fake_run)
    res = display_filter.validate_filter('tcp.port == 80')
    assert res['valid'] and res['engine'] == 'tshark' and calls

    # Deep decode endpoint uses web.run_tshark
    AdvancedPacketMonitor().replay_file(DEMO)
    calls.clear()
    monkeypatch.setattr(web.shutil, 'which', lambda name: '/usr/bin/tshark' if name == 'tshark' else None)
    monkeypatch.setattr(web, 'run_tshark', lambda cmd, **kw: (calls.append(cmd) or SimpleNamespace(returncode=0, stdout='decoded', stderr='')))
    c = _client_no_auth()
    r = c.get('/api/packet/2/decode', base_url='http://localhost')
    assert r.status_code == 200 and r.get_json()['engine'] == 'tshark' and calls

    # Protocol tree endpoint reaches dissect._dissect_tshark_pdml -> dissect.run_tshark
    calls.clear()
    monkeypatch.setattr(dissect.shutil, 'which', lambda name: '/usr/bin/tshark' if name == 'tshark' else None)
    pdml = '<pdml><packet><proto name="geninfo"/><proto name="ip" showname="IP" show="1" pos="0" size="1"/></packet></pdml>'
    monkeypatch.setattr(dissect, 'run_tshark', lambda cmd, **kw: (calls.append(cmd) or SimpleNamespace(returncode=0, stdout=pdml, stderr='')))
    r = c.get('/api/packet/2/tree', base_url='http://localhost')
    assert r.status_code == 200 and calls


def test_containment_iptables_covers_input_and_forward(tmp_path, monkeypatch):
    monkeypatch.setenv('NETMON_ALLOW_FIREWALL', '1')
    monkeypatch.delenv('NETMON_FIREWALL_BACKEND', raising=False)
    monkeypatch.setattr(respond.shutil, 'which', lambda name: f'/usr/sbin/{name}' if name in ('iptables', 'ip6tables') else None)
    rules = set()
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        res = SimpleNamespace(returncode=0, stdout='', stderr='')
        if cmd[0] in ('iptables', 'ip6tables'):
            key = tuple(cmd[2:])
            if cmd[1] == '-C':
                res.returncode = 0 if key in rules else 1
            elif cmd[1] == '-I':
                rules.add(key)
            elif cmd[1] == '-D':
                if key in rules:
                    rules.remove(key)
                else:
                    res.returncode = 1
                    res.stderr = 'rule not found'
        return res

    monkeypatch.setattr(respond.subprocess, 'run', fake_run)
    mgr = respond.ResponseManager(state_path=str(tmp_path / 'blocks.json'))
    mgr.block_ip('198.51.100.42', mode='firewall')
    assert any(c[:3] == ['iptables', '-I', 'INPUT'] for c in calls)
    assert any(c[:3] == ['iptables', '-I', 'FORWARD'] for c in calls)
    calls.clear()
    mgr.block_ip('198.51.100.42', mode='firewall')
    assert not any(c[1] == '-I' for c in calls)  # idempotent
    removed = mgr.unblock_ip('198.51.100.42')
    assert removed and not mgr.is_blocked('198.51.100.42')
    assert any(c[:3] == ['iptables', '-D', 'INPUT'] for c in calls)
    assert any(c[:3] == ['iptables', '-D', 'FORWARD'] for c in calls)


def test_containment_nftables_backend_and_unblock(tmp_path, monkeypatch):
    monkeypatch.setenv('NETMON_ALLOW_FIREWALL', '1')
    monkeypatch.setenv('NETMON_FIREWALL_BACKEND', 'nft')
    monkeypatch.setattr(respond.shutil, 'which', lambda name: '/usr/sbin/nft' if name == 'nft' else None)
    elements = set()
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(list(cmd))
        res = SimpleNamespace(returncode=0, stdout='', stderr='')
        if cmd[:3] == ['nft', 'list', 'set']:
            res.stdout = 'elements = { ' + ' '.join(sorted(elements)) + ' }' if elements else ''
        elif cmd[:3] == ['nft', 'add', 'element']:
            elements.add(cmd[-1])
        elif cmd[:3] == ['nft', 'delete', 'element']:
            elements.discard(cmd[-1])
        return res

    monkeypatch.setattr(respond.subprocess, 'run', fake_run)
    mgr = respond.ResponseManager(state_path=str(tmp_path / 'blocks.json'))
    entry = mgr.block_ip('198.51.100.43', mode='firewall')
    assert entry['note'].startswith('firewall rule applied (nft')
    assert any(c[:4] == ['nft', 'add', 'table', 'inet'] for c in calls)
    assert any('forward' in ' '.join(c) for c in calls)
    assert any(c[:3] == ['nft', 'add', 'element'] and c[-1] == '198.51.100.43' for c in calls)
    assert '198.51.100.43' in elements
    removed = mgr.unblock_ip('198.51.100.43')
    assert removed and not mgr.is_blocked('198.51.100.43')
    assert '198.51.100.43' not in elements
    assert any(c[:3] == ['nft', 'delete', 'element'] for c in calls)


def test_web_unblock_runtime_error_returns_502(monkeypatch):
    c = _client_no_auth()

    class BrokenResponder:
        def unblock_ip(self, *a, **k):
            raise RuntimeError('firewall unavailable')

    monkeypatch.setattr(web.respond, 'get_responder', lambda: BrokenResponder())
    r = c.delete('/api/respond/block/198.51.100.44', base_url='http://localhost')
    assert r.status_code == 502 and 'firewall unavailable' in r.get_json()['error']


def test_demo_cli_rejects_arbitrary_replay_file():
    proc = subprocess.run(
        [sys.executable, 'advanced_packet_monitor.py', '--demo', '--replay', 'README.md'],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 2
    assert 'bundled samples/demo.pcap' in (proc.stderr + proc.stdout)


def test_secret_scan_covers_payload_beyond_4kb():
    from netmon.secrets_audit import scan_packet_for_leaks
    payload = (b'GET /upload HTTP/1.1\r\nHost: example.test\r\n\r\n' +
               (b'A' * 6000) + b'&password=supersecretvalue123')
    pkt = {
        'protocol': 'HTTP', 'src_ip': '10.0.0.1', 'dst_ip': '10.0.0.2',
        'details': {'sport': 40000, 'dport': 80}, 'http_info': None,
        'payload': None, 'content_type': 'Text',
    }
    findings = scan_packet_for_leaks(pkt, payload)
    assert any(f['kind'] == 'Cleartext Secret/Password Field' for f in findings)
    assert 'supersecretvalue123' not in str(findings)


def test_store_mirrors_external_backend(tmp_path, monkeypatch):
    from netmon import store as store_mod
    written = []

    class FakeBackend:
        def write_events(self, table, rows):
            written.append((table, len(rows)))
            return {'written': len(rows)}

    monkeypatch.setenv('NETMON_STORAGE_BACKEND', 'clickhouse')
    from netmon import storage_backends
    monkeypatch.setattr(storage_backends, 'get_backend', lambda kind=None: FakeBackend())
    s = store_mod.Store(path=str(tmp_path / 'mirror-store.db'))
    try:
        s._mirror_external_backend({
            'alert': [{'type': 'x'}],
            'dns': [('2026-01-01T00:00:00', '10.0.0.1', 'example.test')],
            'http': [],
        })
        assert written == [('alerts', 1), ('dns', 1)]
    finally:
        s.close()


def test_packet_detail_cache_is_bounded_and_packets_stay_lean(monkeypatch):
    from netmon import capture as capture_mod
    from netmon.state import monitor_data
    monkeypatch.setattr(capture_mod.config, 'DETAIL_PACKETS', 2)
    with monitor_data['lock']:
        old_details = dict(monitor_data.get('packet_details', {}))
        monitor_data['packet_details'].clear()
    try:
        AdvancedPacketMonitor().replay_file(DEMO)
        with monitor_data['lock']:
            assert all('layers' not in p and 'raw_hex' not in p for p in monitor_data['packets'])
            details = monitor_data['packet_details']
            assert len(details) == 2
            assert list(details.keys()) == [103, 104]
            assert details[103]['layers'] and details[103]['raw_hex']
    finally:
        with monitor_data['lock']:
            monitor_data['packet_details'].clear()
            monitor_data['packet_details'].update(old_details)


def test_clickhouse_backend_http_roundtrip():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from netmon import storage_backends

    received = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get('Content-Length') or 0)
            received['path'] = self.path
            received['body'] = self.rfile.read(length)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'Ok')

        def log_message(self, *_args):
            pass

    srv = HTTPServer(('127.0.0.1', 0), Handler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.handle_request, daemon=True)
    thread.start()
    try:
        backend = storage_backends.ClickHouseHTTPBackend(url=f'http://127.0.0.1:{port}', database='netmon')
        res = backend.write_events('alerts', [{'id': 1, 'sev': 'high'}])
    finally:
        thread.join(timeout=5)
        srv.server_close()
    assert res['written'] == 1 and res['http_status'] == 200
    assert 'alerts' in received['path'] and 'JSONEachRow' in received['path']
    assert b'"sev": "high"' in received['body']


def test_oidc_es256_signature_verification():
    import base64
    import json

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from netmon import oidc

    def b64u(data):
        return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')

    key = ec.generate_private_key(ec.SECP256R1())
    pub = key.public_key().public_numbers()
    size = 32
    jwks = {'keys': [{
        'kty': 'EC', 'crv': 'P-256', 'kid': 'ec-1', 'use': 'sig', 'alg': 'ES256',
        'x': b64u(pub.x.to_bytes(size, 'big')), 'y': b64u(pub.y.to_bytes(size, 'big')),
    }]}
    header = b64u(json.dumps({'alg': 'ES256', 'typ': 'JWT', 'kid': 'ec-1'}).encode())
    payload = b64u(json.dumps({'iss': 'https://idp.example', 'aud': 'client', 'sub': 'u1',
                               'exp': int(time.time()) + 300}).encode())
    signing_input = f'{header}.{payload}'.encode('ascii')
    der = key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    raw_sig = r.to_bytes(size, 'big') + s.to_bytes(size, 'big')
    token = f'{header}.{payload}.{b64u(raw_sig)}'
    claims = oidc.verify_jwt_signature(token, jwks)
    assert claims['sub'] == 'u1'
    assert oidc.decode_jwt_claims(token)['sub'] == 'u1'


def test_containment_unblock_verification_failure_keeps_block(tmp_path, monkeypatch):
    monkeypatch.setenv('NETMON_ALLOW_FIREWALL', '1')
    monkeypatch.setenv('NETMON_FIREWALL_BACKEND', 'iptables')
    monkeypatch.setattr(respond.shutil, 'which', lambda name: f'/usr/sbin/{name}' if name in ('iptables', 'ip6tables') else None)

    def fake_run(cmd, **kwargs):
        res = SimpleNamespace(returncode=0, stdout='', stderr='')
        if cmd[0] in ('iptables', 'ip6tables') and cmd[1] == '-C':
            res.returncode = 0  # simulate rule stubbornly remaining
        return res

    monkeypatch.setattr(respond.subprocess, 'run', fake_run)
    mgr = respond.ResponseManager(state_path=str(tmp_path / 'blocks.json'))
    # Seed an existing firewall-mode block so unblock tries to remove it.
    mgr.blocks['198.51.100.45'] = {
        'ip': '198.51.100.45', 'mode': 'firewall', 'created_at': '2026-01-01T00:00:00+00:00',
        'expires_ts': time.time() + 600, 'duration_minutes': 10, 'reason': 'test',
    }
    with pytest.raises(RuntimeError, match='verification failed'):
        mgr.unblock_ip('198.51.100.45')
    assert mgr.is_blocked('198.51.100.45')
