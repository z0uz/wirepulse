"""Tests for Wireshark-style inspection: layers, raw frames, display filters, deep decode, stream."""
import shutil

import pytest

from conftest import DEMO
from netmon import display_filter, web
from netmon.capture import AdvancedPacketMonitor
from netmon.display_filter import FilterError
from netmon.state import monitor_data


def _client():
    saved = dict(web.AUTH)
    web.AUTH.update(password=None, password_hash=None, hashed=False)
    client = web.app.test_client()
    return client, saved


def _restore_auth(saved):
    web.AUTH.clear()
    web.AUTH.update(saved)


def test_python_display_filter_fields():
    pkt = {
        'id': 7, 'protocol': 'HTTP', 'src_ip': '10.0.0.5', 'dst_ip': '93.184.216.34',
        'src_mac': 'aa:bb:cc:dd:ee:01', 'dst_mac': 'aa:bb:cc:dd:ee:02', 'size': 200,
        'payload': 'GET /x HTTP/1.1\r\nAuthorization: Bearer secret',
        'details': {'sport': 55555, 'dport': 80, 'flags': 'PA', 'seq': 1, 'ack': 2, 'window': 8192},
        'http_info': {'type': 'request', 'method': 'GET', 'host': 'example.com', 'path': '/x',
                      'user_agent': 'curl/8'},
        'layers': [{'name': 'Ethernet', 'class': 'Ether'}, {'name': 'IP', 'class': 'IP'},
                   {'name': 'TCP', 'class': 'TCP'}, {'name': 'HTTP', 'class': 'HTTP'}],
    }
    assert display_filter.match_packet_python(pkt, 'ip.addr == 93.184.216.34')
    assert display_filter.match_packet_python(pkt, 'tcp.port == 80 && ip.src == 10.0.0.5')
    assert display_filter.match_packet_python(pkt, 'http.host contains "EXAMPLE"')
    assert display_filter.match_packet_python(pkt, 'http.request.uri == "/x" and http.request.method == GET')
    assert display_filter.match_packet_python(pkt, 'tcp.flags.syn == 0')
    assert display_filter.match_packet_python(pkt, '!(arp.opcode == 1)')
    assert display_filter.match_packet_python(pkt, 'frame.len >= 100 && tcp.dstport == 80')
    assert not display_filter.match_packet_python(pkt, 'ip.addr == 8.8.8.8')
    assert not display_filter.match_packet_python(pkt, 'http.host contains "nope"')


def test_python_display_filter_invalid():
    with pytest.raises(FilterError):
        display_filter.match_packet_python({'details': {}}, 'ip.addr ==')
    with pytest.raises(FilterError):
        display_filter.match_packet_python({'details': {}}, 'ip.addr matches "["')


def test_replay_has_layers_raw_frame_and_redaction():
    AdvancedPacketMonitor().replay_file(DEMO)
    with monitor_data['lock']:
        pkts = {p['id']: p for p in monitor_data['packets']}
        details = dict(monitor_data['packet_details'])
        assert list(monitor_data['raw_packet_ids'])[-1] == 104
    assert 'layers' not in pkts[1] and 'raw_hex' not in pkts[1]  # verbose details live in bounded cache only
    assert details[1]['layers'] and details[1]['raw_hex']
    assert any(layer['name'] in ('TCP', 'Transmission Control Protocol') for layer in details[1]['layers'])
    assert pkts[3].get('frame_redacted') and not details[3].get('raw_hex') and details[3].get('layers') is None
    # detail list endpoint strips verbose fields, detail endpoint keeps them
    client, saved = _client()
    try:
        full = client.get('/api/full-stats', base_url='http://localhost').get_json()
        pkt2 = next(p for p in full['packets'] if p['id'] == 2)
        assert 'layers' not in pkt2 and 'raw_hex' not in pkt2
        detail = client.get('/api/packet/2', base_url='http://localhost').get_json()
        assert detail['layers'] and detail['raw_hex']
    finally:
        _restore_auth(saved)


def test_deep_decode_endpoint_and_redaction():
    AdvancedPacketMonitor().replay_file(DEMO)
    client, saved = _client()
    try:
        r = client.get('/api/packet/2/decode', base_url='http://localhost')
        assert r.status_code == 200
        d = r.get_json()
        if shutil.which('tshark'):
            assert d['engine'] == 'tshark' and 'Internet Protocol' in d['text']
        else:
            assert d['engine'] == 'scapy' and 'IP' in d['text']
        red = client.get('/api/packet/3/decode', base_url='http://localhost').get_json()
        assert red['redacted'] is True and 'withheld' in red['text']
        assert client.get('/api/packet/99999/decode', base_url='http://localhost').status_code == 404
    finally:
        _restore_auth(saved)


def test_display_filter_search_endpoint():
    AdvancedPacketMonitor().replay_file(DEMO)
    client, saved = _client()
    try:
        r = client.get('/api/packets/search?filter=http.host%20%3D%3D%20%22example.com%22',
                       base_url='http://localhost')
        assert r.status_code == 200
        d = r.get_json()
        assert d['filter'] == 'http.host == "example.com"'
        assert d['total'] >= 2 and {p['id'] for p in d['packets']} >= {3, 7}
        if shutil.which('tshark'):
            assert d['filter_engine'] == 'tshark'
        # invalid display filter is a 400, not a 500
        bad = client.get('/api/packets/search?filter=bogus.field%20%3D%3D%201', base_url='http://localhost')
        assert bad.status_code == 400 and 'display filter' in bad.get_json()['error']
    finally:
        _restore_auth(saved)


def test_follow_stream_endpoint():
    AdvancedPacketMonitor().replay_file(DEMO)
    client, saved = _client()
    try:
        r = client.get('/api/stream?packet_id=5', base_url='http://localhost')
        assert r.status_code == 200
        d = r.get_json()
        assert d['proto'] == 'tcp' and d['packets'] >= 2
        assert d['client'] == '192.168.1.10' and d['sport'] == 80
        assert d['directions']['c2s']['bytes'] > 0 and d['directions']['s2c']['bytes'] > 0
        assert d['redacted'] is True
        assert any(x.get('redacted') for x in d['directions'].values())
        assert client.get('/api/stream', base_url='http://localhost').status_code == 400
        assert client.get('/api/stream?packet_id=99999', base_url='http://localhost').status_code == 404
    finally:
        _restore_auth(saved)


def test_phase1_tree_filter_validation_autocomplete_and_coloring():
    AdvancedPacketMonitor().replay_file(DEMO)
    client, saved = _client()
    try:
        # Bare protocol presence and `in { ... }` syntax
        pkt_http = {'id': 1, 'protocol': 'HTTP', 'src_ip': '10.0.0.1', 'dst_ip': '1.2.3.4',
                    'details': {'sport': 51000, 'dport': 80, 'flags': 'PA'},
                    'http_info': {'type': 'request', 'method': 'GET', 'host': 'a.com', 'path': '/'},
                    'layers': [{'name': 'TCP'}]}
        assert display_filter.match_packet_python(pkt_http, 'http')
        assert display_filter.match_packet_python(pkt_http, 'tcp && tcp.port in {80 443}')
        assert not display_filter.match_packet_python(pkt_http, 'dns')
        assert display_filter.classify_packet_color(pkt_http) == 'http'

        # /api/packet/<id>/tree returns byte-offset tree and redacts secret frames
        r_tree = client.get('/api/packet/2/tree', base_url='http://localhost')
        assert r_tree.status_code == 200
        td = r_tree.get_json()
        assert td['redacted'] is False and td['raw_hex'] and td['tree']
        assert any(node['length'] > 0 for node in td['tree'])
        r_red = client.get('/api/packet/3/tree', base_url='http://localhost').get_json()
        assert r_red['redacted'] is True and r_red['tree'] == []

        # /api/filter/fields, /api/filter/validate, /api/coloring-rules
        rf = client.get('/api/filter/fields?q=tcp.flags', base_url='http://localhost').get_json()
        assert any(f['name'] == 'tcp.flags.syn' for f in rf['fields'])
        rv_ok = client.get('/api/filter/validate?expr=tcp.port%20%3D%3D%2080', base_url='http://localhost').get_json()
        assert rv_ok['valid'] is True
        rv_bad = client.get('/api/filter/validate?expr=nope.bogus%20%3D%3D%201', base_url='http://localhost').get_json()
        assert rv_bad['valid'] is False and rv_bad['error']
        rc = client.get('/api/coloring-rules', base_url='http://localhost').get_json()
        assert any(r['id'] == 'tcp-rst' for r in rc['rules'])

        # Search packets includes color_rule
        rs = client.get('/api/packets/search?filter=http', base_url='http://localhost').get_json()
        assert rs['total'] >= 1 and 'color_rule' in rs['packets'][0]
    finally:
        _restore_auth(saved)

