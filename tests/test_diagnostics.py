"""Tests for Phase 2: TLS SSLKEYLOGFILE, TCP Expert Info, Export Objects, Hierarchy, IO Graph, Flow Diagram."""
from scapy.all import Ether, IP, TCP, Raw

from conftest import DEMO
from netmon import diagnostics, web
from netmon.capture import AdvancedPacketMonitor


def _client():
    saved = dict(web.AUTH)
    web.AUTH.update(password=None, password_hash=None, hashed=False)
    client = web.app.test_client()
    return client, saved


def _restore_auth(saved):
    web.AUTH.clear()
    web.AUTH.update(saved)


def test_expert_info_retransmit_dup_ack_zero_win_rst_and_rtt():
    p1 = Ether() / IP(src='10.0.0.1', dst='10.0.0.2') / TCP(sport=50000, dport=80, flags='S', seq=100, window=8192)
    p1.time = 1000.000
    p2 = Ether() / IP(src='10.0.0.2', dst='10.0.0.1') / TCP(sport=80, dport=50000, flags='SA', seq=200, ack=101, window=8192)
    p2.time = 1000.025
    p3 = Ether() / IP(src='10.0.0.1', dst='10.0.0.2') / TCP(sport=50000, dport=80, flags='PA', seq=101, ack=201, window=8192) / Raw(b'GET / HTTP/1.1\r\n\r\n')
    p3.time = 1000.030
    # Retransmission of p3
    p4 = Ether() / IP(src='10.0.0.1', dst='10.0.0.2') / TCP(sport=50000, dport=80, flags='PA', seq=101, ack=201, window=8192) / Raw(b'GET / HTTP/1.1\r\n\r\n')
    p4.time = 1000.230
    # 3 Dup ACKs + Zero Window
    p5 = Ether() / IP(src='10.0.0.2', dst='10.0.0.1') / TCP(sport=80, dport=50000, flags='A', seq=201, ack=101, window=0)
    p6 = Ether() / IP(src='10.0.0.2', dst='10.0.0.1') / TCP(sport=80, dport=50000, flags='A', seq=201, ack=101, window=8192)
    p7 = Ether() / IP(src='10.0.0.2', dst='10.0.0.1') / TCP(sport=80, dport=50000, flags='A', seq=201, ack=101, window=8192)
    # RST
    p8 = Ether() / IP(src='10.0.0.2', dst='10.0.0.1') / TCP(sport=80, dport=50000, flags='R', seq=201, ack=101, window=0)

    pkts = [p1, p2, p3, p4, p5, p6, p7, p8]
    ids = list(range(1, len(pkts) + 1))
    res = diagnostics.analyze_expert_info(ids, pkts, [])
    cats = {it['category'] for it in res['items']}
    assert 'Retransmission' in cats
    assert 'Zero Window' in cats
    assert 'Duplicate ACK' in cats
    assert 'TCP RST' in cats
    assert res['summary']['avg_handshake_rtt_ms'] == 25.0


def test_export_objects_reconstructs_http_and_downloads():
    req = Ether() / IP(src='10.0.0.1', dst='10.0.0.2') / TCP(sport=51111, dport=80, flags='PA', seq=1, ack=1) / Raw(
        b'GET /assets/hello.txt HTTP/1.1\r\nHost: files.test\r\n\r\n')
    resp = Ether() / IP(src='10.0.0.2', dst='10.0.0.1') / TCP(sport=80, dport=51111, flags='PA', seq=1, ack=58) / Raw(
        b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\n\r\nHello NetMon!')
    metas, blobs = diagnostics.extract_objects([1, 2], [req, resp])
    assert len(metas) == 1
    assert metas[0]['filename'] == 'hello.txt'
    assert metas[0]['hostname'] == 'files.test'
    assert metas[0]['size'] == 13
    assert blobs[metas[0]['id']][2] == b'Hello NetMon!'


def test_diagnostics_and_keylog_endpoints():
    AdvancedPacketMonitor().replay_file(DEMO)
    client, saved = _client()
    try:
        # Expert info
        rexp = client.get('/api/diagnostics/expert', base_url='http://localhost')
        assert rexp.status_code == 200
        assert 'summary' in rexp.get_json()

        # Protocol hierarchy
        rh = client.get('/api/diagnostics/hierarchy', base_url='http://localhost')
        assert rh.status_code == 200
        hd = rh.get_json()
        assert hd['total_packets'] > 0 and hd['hierarchy']

        # Export objects
        ro = client.get('/api/diagnostics/objects', base_url='http://localhost')
        assert ro.status_code == 200
        objs = ro.get_json()['objects']
        assert isinstance(objs, list)
        if objs:
            dl = client.get(f"/api/diagnostics/objects/{objs[0]['id']}/download", base_url='http://localhost')
            assert dl.status_code == 200

        # IO Graph
        rio = client.post('/api/diagnostics/io-graph',
                          json={'bucket_sec': 1.0, 'series': [{'name': 'All', 'filter': ''}, {'name': 'HTTP', 'filter': 'http'}]},
                          base_url='http://localhost')
        assert rio.status_code == 200
        iod = rio.get_json()
        assert len(iod['series']) == 2 and iod['labels']

        # Flow diagram
        rfd = client.get('/api/diagnostics/flow-diagram?limit=30', base_url='http://localhost')
        assert rfd.status_code == 200
        fdd = rfd.get_json()
        assert fdd['hosts'] and fdd['arrows']

        # TLS Keylog upload / status / delete
        bad = client.post('/api/tls/keylog', json={'content': 'not a keylog'}, base_url='http://localhost')
        assert bad.status_code == 400
        good_line = 'CLIENT_RANDOM ' + '00' * 32 + ' ' + '11' * 48
        up = client.post('/api/tls/keylog', json={'content': good_line}, base_url='http://localhost')
        assert up.status_code == 200 and up.get_json()['active'] is True and up.get_json()['entries'] == 1
        st = client.get('/api/tls/keylog', base_url='http://localhost').get_json()
        assert st['active'] is True and st['entries'] == 1
        dl = client.delete('/api/tls/keylog', base_url='http://localhost').get_json()
        assert dl['active'] is False
    finally:
        _restore_auth(saved)
