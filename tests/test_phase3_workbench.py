"""Tests for Phase 3: JA4 fingerprinting, Interactive PCAP Workbench, AI Filter/Explainer & Topology."""
import io
import struct

from conftest import DEMO
from netmon import streams, web, workbench
from netmon.capture import AdvancedPacketMonitor


def _client():
    saved = dict(web.AUTH)
    web.AUTH.update(password=None, password_hash=None, hashed=False)
    client = web.app.test_client()
    return client, saved


def _restore_auth(saved):
    web.AUTH.clear()
    web.AUTH.update(saved)


def _sample_client_hello(sni='example.com'):
    sni_bytes = sni.encode()
    sni_ext_data = struct.pack('!HBH', len(sni_bytes) + 3, 0, len(sni_bytes)) + sni_bytes
    ext_sni = struct.pack('!HH', 0, len(sni_ext_data)) + sni_ext_data
    ext_alpn_data = struct.pack('!HB', 3, 2) + b'h2'
    ext_alpn = struct.pack('!HH', 16, len(ext_alpn_data)) + ext_alpn_data
    ext_ver_data = struct.pack('!BH', 2, 0x0304)
    ext_ver = struct.pack('!HH', 43, len(ext_ver_data)) + ext_ver_data
    ext_sig_data = struct.pack('!HH', 2, 0x0403)
    ext_sig = struct.pack('!HH', 13, len(ext_sig_data)) + ext_sig_data
    exts = ext_sni + ext_alpn + ext_ver + ext_sig

    ciphers = struct.pack('!HHH', 0x1301, 0x1302, 0x0A0A)  # includes GREASE
    body = (struct.pack('!H', 0x0303) + b'\x00' * 32 + b'\x00' +
            struct.pack('!H', len(ciphers)) + ciphers + b'\x01\x00' +
            struct.pack('!H', len(exts)) + exts)
    hs = b'\x01' + struct.pack('!I', len(body))[1:] + body
    return b'\x16\x03\x01' + struct.pack('!H', len(hs)) + hs


def test_ja4_fingerprint_in_client_hello():
    rec = _sample_client_hello('secure.example.com')
    hello = streams.parse_client_hello(rec)
    assert hello is not None
    assert hello['sni'] == 'secure.example.com'
    assert hello['version'] == 'TLS1.3'
    assert hello['ja4'].startswith('t13d0204h2_')
    assert len(hello['ja4'].split('_')) == 3
    assert len(hello['ja4'].split('_')[1]) == 12
    assert len(hello['ja4'].split('_')[2]) == 12


def test_nl_to_display_filter_compiler():
    expr, _note = workbench.nl_to_display_filter_heuristic('show failed DNS from 192.168.1.10')
    assert 'dns.flags.rcode != 0' in expr
    assert 'ip.src == 192.168.1.10' in expr

    expr2, _ = workbench.nl_to_display_filter_heuristic('HTTP errors on port 8080 to example.com')
    assert 'http.response.code >= 400' in expr2
    assert '8080' in expr2
    assert 'example.com' in expr2


def test_interactive_pcap_workbench_ai_and_topology_endpoints():
    AdvancedPacketMonitor().replay_file(DEMO)
    client, saved = _client()
    try:
        # Open demo.pcap in an isolated workbench session
        with open(DEMO, 'rb') as fh:
            data = fh.read()
        r_open = client.post('/api/workbench/open',
                             data={'file': (io.BytesIO(data), 'demo.pcap')},
                             content_type='multipart/form-data',
                             base_url='http://localhost')
        assert r_open.status_code == 201
        sid = r_open.get_json()['session']['id']
        assert r_open.get_json()['session']['packets'] == 104

        # List sessions
        rs = client.get('/api/workbench/sessions', base_url='http://localhost').get_json()
        assert any(s['id'] == sid for s in rs['sessions'])

        # Filter packets inside workbench session
        rp = client.get(f'/api/workbench/{sid}/packets?filter=http', base_url='http://localhost')
        assert rp.status_code == 200
        pd = rp.get_json()
        assert pd['total'] >= 1 and pd['packets']

        # Dissect byte-linked tree inside workbench session
        rt = client.get(f'/api/workbench/{sid}/packet/2/tree', base_url='http://localhost')
        assert rt.status_code == 200 and rt.get_json()['tree']

        # Expert info inside workbench session
        rexp = client.get(f'/api/workbench/{sid}/expert', base_url='http://localhost')
        assert rexp.status_code == 200 and 'summary' in rexp.get_json()

        # AI filter translation
        raf = client.post('/api/ai/filter', json={'prompt': 'show TCP resets from 192.168.1.10'},
                          base_url='http://localhost')
        assert raf.status_code == 200
        afd = raf.get_json()
        assert afd['valid'] is True and 'tcp.flags.reset == 1' in afd['filter']

        # AI explain packet (both live and workbench session)
        re1 = client.post('/api/ai/explain-packet', json={'packet_id': 2}, base_url='http://localhost')
        assert re1.status_code == 200 and 'Packet #2' in re1.get_json()['explanation']
        re2 = client.post('/api/ai/explain-packet', json={'packet_id': 3, 'session_id': sid}, base_url='http://localhost')
        assert re2.status_code == 200 and 'redacted' in re2.get_json()['explanation'].lower()

        # Live Network Topology
        rtopo = client.get('/api/topology', base_url='http://localhost')
        assert rtopo.status_code == 200
        td = rtopo.get_json()
        assert td['nodes'] and td['edges']

        # Delete workbench session
        rd = client.delete(f'/api/workbench/{sid}', base_url='http://localhost')
        assert rd.status_code == 200
    finally:
        _restore_auth(saved)
