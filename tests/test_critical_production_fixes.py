"""Regression tests for critical production bugs found in the final review."""
from scapy.all import Ether, IP, TCP

from conftest import DEMO
from netmon import capture, respond, web
from netmon.capture import AdvancedPacketMonitor
from netmon.state import monitor_data


def _admin_client():
    import os
    os.environ.pop('NETMON_DEMO_MODE', None)
    web.configure_auth('127.0.0.1', password=None, no_auth=True)
    web.app.config['TESTING'] = True
    return web.app.test_client()


def test_ingest_keeps_connection_ports_and_flags():
    mon = AdvancedPacketMonitor()
    pkt = Ether() / IP(src='198.51.100.90', dst='198.51.100.91') / TCP(sport=51000, dport=443, flags='PA') / b'GET /'
    key = '198.51.100.90:198.51.100.91'
    with monitor_data['lock']:
        old_conn = monitor_data['connections'].get(key)
        before_total = monitor_data['stats']['total_packets']
    mon.ingest_event(mon.dissect_scapy(pkt, packet_id=999903))
    with monitor_data['lock']:
        conn = monitor_data['connections'][key]
        assert 443 in conn['ports']
        assert conn['flags'][-1] == 'PA'
        assert monitor_data['packet_details'][999903]['layers']
        # Cleanup synthetic packet state.
        monitor_data['connections'].pop(key, None)
        if old_conn is not None:
            monitor_data['connections'][key] = old_conn
        monitor_data['packet_details'].pop(999903, None)
        while monitor_data['raw_packet_ids'] and monitor_data['raw_packet_ids'][-1] == 999903:
            monitor_data['raw_packet_ids'].pop()
            monitor_data['raw_packets'].pop()
        if monitor_data['packets'] and monitor_data['packets'][-1].get('id') == 999903:
            monitor_data['packets'].pop()
        monitor_data['stats']['total_packets'] = before_total


def test_demo_full_stats_never_returns_raw_payload(monkeypatch):
    AdvancedPacketMonitor().replay_file(DEMO)
    monkeypatch.setenv('NETMON_DEMO_MODE', '1')
    web.app.config['TESTING'] = True
    client = web.app.test_client()
    r = client.get('/api/full-stats', base_url='http://localhost')
    assert r.status_code == 200
    packets = r.get_json()['packets']
    assert packets
    assert all('payload' not in p and 'hex_dump' not in p for p in packets)
    # Admin/no-auth still gets normal packet metadata/payload.
    monkeypatch.delenv('NETMON_DEMO_MODE', raising=False)
    web.configure_auth('127.0.0.1', password=None, no_auth=True)
    r = client.get('/api/full-stats', base_url='http://localhost')
    assert r.status_code == 200
    assert any('payload' in p for p in r.get_json()['packets'])


def test_evicted_packet_detail_falls_back_to_raw_ring(monkeypatch):
    monkeypatch.setattr(capture.config, 'DETAIL_PACKETS', 1)
    AdvancedPacketMonitor().replay_file(DEMO)
    client = _admin_client()
    info = web._find_packet_info(2)
    assert info and info['raw_hex'] and info['raw_frame_len'] > 0
    r = client.get('/api/packet/2/decode', base_url='http://localhost')
    assert r.status_code == 200 and r.get_json()['redacted'] is False


def test_firewall_unblock_requires_firewall_permission(tmp_path, monkeypatch):
    monkeypatch.delenv('NETMON_ALLOW_FIREWALL', raising=False)
    mgr = respond.ResponseManager(state_path=str(tmp_path / 'blocks.json'))
    mgr.blocks['198.51.100.252'] = {
        'ip': '198.51.100.252', 'mode': 'firewall', 'created_at': '2026-01-01T00:00:00+00:00',
        'expires_ts': 4102444800.0, 'duration_minutes': 60, 'reason': 'test',
    }
    import pytest
    with pytest.raises(PermissionError):
        mgr.unblock_ip('198.51.100.252')
    assert mgr.is_blocked('198.51.100.252')
