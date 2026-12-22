"""Tests for Rust live/stream helpers and the opt-in dumpcap capture backend."""
import subprocess
import sys

from scapy.all import Ether, IP, TCP
from scapy.utils import PcapNgWriter

from conftest import DEMO
from netmon import rust_backend
from netmon.ring_capture import DumpcapLiveCapture


def _write_pcapng(path, count, base_port=40000):
    with PcapNgWriter(str(path)) as writer:
        for i in range(count):
            writer.write(Ether() / IP(src='10.70.0.1', dst='10.70.0.2') /
                         TCP(sport=base_port + i, dport=80, flags='PA') /
                         f'GET /{i} HTTP/1.1\r\nHost: example.test\r\n\r\n'.encode())


def test_dumpcap_live_capture_polls_pcapng_without_duplicates(tmp_path):
    received = []
    cap = DumpcapLiveCapture('eth0', str(tmp_path), on_packet=received.append, poll_interval=0.05)
    first = tmp_path / 'capture_00001.pcapng'
    _write_pcapng(first, 2)
    assert cap.poll_once() == 2
    assert len(received) == 2
    assert cap.poll_once() == 0  # already-seen packets are not delivered twice
    second = tmp_path / 'capture_00002.pcapng'
    _write_pcapng(second, 1, base_port=41000)
    assert cap.poll_once() == 1
    assert len(received) == 3
    first.unlink()
    assert cap.poll_once() == 0
    assert str(first) not in cap._seen


def test_rust_backend_stream_and_live_wrappers():
    flows = rust_backend.parse_pcap_flows(DEMO)
    assert isinstance(flows, list)
    if rust_backend.available():
        assert flows
        assert any(f.get('http_host') == 'example.com' or f.get('http_path') or f.get('sni') for f in flows)
    assert isinstance(rust_backend.live_capture_available(), bool)
    try:
        rust_backend.capture_live('__wirepulse_no_such_iface__', 1, 10)
    except RuntimeError as exc:
        assert 'interface' in str(exc).lower() or 'extension' in str(exc).lower()
    else:
        raise AssertionError('expected capture_live to reject unknown interface/missing extension')


def test_cli_dumpcap_requires_interface():
    proc = subprocess.run(
        [sys.executable, 'advanced_packet_monitor.py', '--capture-backend', 'dumpcap'],
        capture_output=True, text=True, timeout=30,
    )
    assert proc.returncode == 2
    assert 'requires --interface' in (proc.stderr + proc.stdout)


def test_cisa_kev_cve_matches_threat_intel_rule():
    from netmon import detections, threat_feeds
    ti = threat_feeds.get_manager()
    ti.add_custom('cve', 'CVE-2024-9999', threat='Known exploited test CVE')
    eng = detections.DetectionEngine(notify_alerts=False)
    fired = eng.evaluate({
        'protocol': 'HTTP', 'src_ip': '10.80.0.1', 'dst_ip': '10.80.0.2', 'size': 120,
        'details': {'sport': 41000, 'dport': 80, 'flags': 'PA'},
        'http_info': {'type': 'request', 'method': 'GET', 'host': 'target.test',
                      'path': '/exploit/CVE-2024-9999'},
        'payload': 'GET /exploit/CVE-2024-9999 HTTP/1.1',
    })
    assert any(a.get('rule_id') == 'NETMON-019' and 'CVE-2024-9999' in str(a) for a in fired)


def test_sensor_bridge_stats_and_heartbeat_post():
    import importlib.util
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from pathlib import Path

    script = Path(__file__).resolve().parents[1] / 'scripts' / 'sensor_bridge.py'
    spec = importlib.util.spec_from_file_location('sensor_bridge', script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    agg = mod.StatsAggregator()
    agg.add({'size': 100, 'protocol': 'TCP', 'src_ip': '10.0.0.1', 'dst_ip': '10.0.0.2'})
    agg.add({'size': 50, 'protocol': 'DNS', 'src_ip': '10.0.0.1', 'dst_ip': '8.8.8.8'})
    hb = agg.heartbeat('sns-test', hostname='host', os_name='Linux', interface='eth0')
    assert hb['stats']['total_packets'] == 2 and hb['stats']['total_bytes'] == 150
    assert hb['stats']['devices'] == 3 and hb['interface'] == 'eth0'

    received = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get('Content-Length') or 0)
            received['path'] = self.path
            received['id'] = self.headers.get('X-NetMon-Sensor-Id')
            received['key'] = self.headers.get('X-NetMon-Sensor-Key')
            received['body'] = self.rfile.read(length)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok": true}')

        def log_message(self, *_args):
            pass

    srv = HTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=srv.handle_request, daemon=True)
    thread.start()
    try:
        status, body = mod.post_heartbeat(f'http://127.0.0.1:{srv.server_address[1]}', 'sns-test', 'secret-key', hb)
    finally:
        thread.join(timeout=5)
        srv.server_close()
    assert status == 200 and body == {'ok': True}
    assert received['path'].endswith('/api/fleet/heartbeat')
    assert received['id'] == 'sns-test' and received['key'] == 'secret-key'


def test_static_assets_and_csp_hardening():
    import os
    from netmon import web
    os.environ.pop('NETMON_DEMO_MODE', None)
    web.configure_auth('127.0.0.1', password=None, no_auth=True)
    c = web.app.test_client()
    r = c.get('/', base_url='http://localhost')
    assert r.status_code == 200
    html = r.get_data(as_text=True)
    assert '/static/app.js' in html
    csp = r.headers['Content-Security-Policy']
    assert "script-src 'self'" in csp and "script-src-elem 'self'" in csp
    assert "script-src-attr 'unsafe-inline'" in csp
    js = c.get('/static/app.js', base_url='http://localhost')
    assert js.status_code == 200 and b'function' in js.data
    page = c.get('/packet/2', base_url='http://localhost')
    assert page.status_code == 200
    phtml = page.get_data(as_text=True)
    assert '/static/packet_detail.js' in phtml and 'data-packet-id="2"' in phtml
    assert c.get('/static/packet_detail.js', base_url='http://localhost').status_code == 200


def test_remote_audit_anchor_posts_signed_checkpoint(tmp_path, monkeypatch):
    import hashlib
    import hmac
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from netmon import audit_log

    received = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get('Content-Length') or 0)
            received['sig'] = self.headers.get('X-WirePulse-Anchor-Signature')
            received['body'] = self.rfile.read(length)
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_args):
            pass

    srv = HTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=srv.handle_request, daemon=True)
    thread.start()
    monkeypatch.setenv('NETMON_AUDIT_ANCHOR_URL', f'http://127.0.0.1:{srv.server_address[1]}/anchor')
    monkeypatch.setenv('NETMON_AUDIT_ANCHOR_SECRET', 'anchor-secret')
    alog = audit_log.AuditLog(path=str(tmp_path / 'audit.db'))
    try:
        entry = alog.record('login', 'admin', {'ok': True})
    finally:
        thread.join(timeout=5)
        srv.server_close()
        alog.close()
    expected = 'sha256=' + hmac.new(b'anchor-secret', received['body'], hashlib.sha256).hexdigest()
    assert received['sig'] == expected
    assert entry['entry_hash'].encode() in received['body']


def test_containment_real_subprocess_against_fake_iptables(tmp_path, monkeypatch):
    import json
    import os
    import stat
    from netmon import respond

    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    state_path = tmp_path / 'fw-state.json'
    script = f'''#!{sys.executable}
import json, os, sys
state_path = os.environ["FAKE_FW_STATE"]
try:
    with open(state_path) as f:
        state = set(tuple(x) for x in json.load(f))
except Exception:
    state = set()
args = sys.argv[1:]
if len(args) >= 6 and args[0] in ("-C", "-I", "-D"):
    key = (args[1], args[3], args[5])
    if args[0] == "-C":
        sys.exit(0 if key in state else 1)
    if args[0] == "-I":
        state.add(key)
    elif args[0] == "-D":
        if key not in state:
            sys.exit(1)
        state.discard(key)
    with open(state_path, "w") as f:
        json.dump(sorted([list(x) for x in state]), f)
    sys.exit(0)
sys.exit(2)
'''
    for name in ('iptables', 'ip6tables'):
        path = bin_dir / name
        path.write_text(script)
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    monkeypatch.setenv('NETMON_ALLOW_FIREWALL', '1')
    monkeypatch.setenv('NETMON_FIREWALL_BACKEND', 'iptables')
    monkeypatch.setenv('FAKE_FW_STATE', str(state_path))
    monkeypatch.setenv('PATH', f'{bin_dir}:{os.environ.get("PATH", "")}')
    mgr = respond.ResponseManager(state_path=str(tmp_path / 'blocks.json'))
    mgr.block_ip('198.51.100.251', reason='subprocess test', duration_minutes=5, mode='firewall')
    state = {tuple(x) for x in json.loads(state_path.read_text())}
    assert ('INPUT', '198.51.100.251', 'DROP') in state
    assert ('FORWARD', '198.51.100.251', 'DROP') in state
    removed = mgr.unblock_ip('198.51.100.251')
    assert removed is not None
    assert json.loads(state_path.read_text()) == []
