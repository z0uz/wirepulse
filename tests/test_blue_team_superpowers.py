"""Tests for Deep Blue-Team Superpowers: File Carver, ETA (No Decryption), and Capture Profiles."""
from scapy.all import IP, TCP, Ether, Raw

from netmon import carver, eta, web
from netmon.state import monitor_data


def test_file_carver_dns_exfil_and_embedded_elf_and_lookup(monkeypatch):
    monkeypatch.delenv('NETMON_DEMO_MODE', raising=False)
    web.configure_auth('127.0.0.1', password=None, no_auth=True)
    web.app.config['TESTING'] = True
    c = web.app.test_client()

    with monitor_data['lock']:
        old_raw = list(monitor_data['raw_packets'])
        old_pkts = list(monitor_data['packets'])
        # Inject an SMB packet carrying an ELF binary + PowerShell string
        elf_payload = b'\x7fELF\x02\x01\x01' + b'\x00' * 32 + b'powershell -enc SQBFAFgA'
        monitor_data['raw_packets'].append(
            Ether() / IP(src='10.1.1.5', dst='10.1.1.9') / TCP(sport=44444, dport=445) / Raw(load=elf_payload)
        )
        monitor_data['packets'].append({
            'id': 9951, 'protocol': 'DNS', 'size': 90,
            'src_ip': '10.1.1.5', 'dst_ip': '8.8.8.8', 'dst_port': 53,
            'dns_query': 'aGVsbG8gd29ybGQgdGhpcyBpcyBleGZpbHRyYXRlZCBkYXRh.tunnel.example',
            'details': {'dns_query': 'aGVsbG8gd29ybGQgdGhpcyBpcyBleGZpbHRyYXRlZCBkYXRh.tunnel.example'},
        })
    try:
        r = c.get('/api/carver/objects', base_url='http://localhost')
        assert r.status_code == 200
        d = r.get_json()
        assert d['count'] >= 2
        protos = {a['protocol'] for a in d['artifacts']}
        assert 'DNS-EXFIL' in protos and 'SMB' in protos
        smb_art = next(a for a in d['artifacts'] if a['protocol'] == 'SMB')
        assert smb_art['risk'] == 'critical'
        assert any(m['rule'] == 'HEUR_POWERSHELL_ENC' for m in smb_art['matches'])

        # Mocked hash-only MalwareBazaar lookup
        class _FakeMB:
            status_code = 200
            def json(self):
                return {'query_status': 'ok', 'data': [{'signature': 'CobaltStrike', 'file_type': 'elf', 'tags': ['c2']}]}
        monkeypatch.setattr(carver.requests, 'post', lambda *a, **kw: _FakeMB())
        lr = c.post('/api/carver/lookup', base_url='http://localhost', json={'sha256': smb_art['sha256']})
        assert lr.status_code == 200
        ld = lr.get_json()
        assert ld['malicious'] is True and ld['sources']['malwarebazaar']['signature'] == 'CobaltStrike'
    finally:
        with monitor_data['lock']:
            monitor_data['raw_packets'].clear()
            monitor_data['raw_packets'].extend(old_raw)
            monitor_data['packets'].clear()
            monitor_data['packets'].extend(old_pkts)


def test_eta_beacons_sni_mismatch_and_doh_tor():
    base_ts = 1700000000.0
    pkts = []
    # Periodic 10s encrypted beacon with fixed 128-byte size (Cobalt Strike-like)
    for i in range(9):
        pkts.append({
            'src_ip': '10.0.0.50', 'dst_ip': '198.51.100.77', 'dst_port': 443,
            'protocol': 'TLS', 'size': 128, 'epoch': base_ts + i * 10.0,
            'tls_sni': 'stealth-c2.example',
        })
    # DoH + Tor indicators
    pkts.append({'src_ip': '10.0.0.50', 'dst_ip': '1.1.1.1', 'dst_port': 443, 'protocol': 'TLS', 'size': 200, 'epoch': base_ts + 1, 'tls_sni': 'cloudflare-dns.com'})
    pkts.append({'src_ip': '10.0.0.50', 'dst_ip': '185.220.101.4', 'dst_port': 9001, 'protocol': 'TLS', 'size': 512, 'epoch': base_ts + 2})

    rep = eta.analyze_encrypted_traffic(packets=pkts)
    assert rep['encrypted_flows_analyzed'] >= 3
    assert len(rep['beacons']) >= 1 and rep['beacons'][0]['periodicity_score'] >= 95.0
    assert any(m['sni'] == 'stealth-c2.example' for m in rep['sni_mismatches'])
    assert any('DoH' in t['kind'] for t in rep['tunnels'])
    assert any('Tor' in t['kind'] for t in rep['tunnels'])
    assert len(rep['size_anomalies']) >= 1


def test_capture_profiles_api(monkeypatch):
    monkeypatch.delenv('NETMON_DEMO_MODE', raising=False)
    web.configure_auth('127.0.0.1', password=None, no_auth=True)
    web.app.config['TESTING'] = True
    c = web.app.test_client()
    r = c.get('/api/capture/profiles', base_url='http://localhost')
    assert r.status_code == 200 and 'c2_hunt' in r.get_json()['profiles']
    r = c.post('/api/capture/profile', base_url='http://localhost', json={'profile': 'lateral'})
    assert r.status_code == 200 and '445' in r.get_json()['bpf']
    # Reset back to full
    assert c.post('/api/capture/profile', base_url='http://localhost', json={'profile': 'full'}).status_code == 200


def test_device_scope_classification_local_vs_external(monkeypatch):
    from netmon import capture
    assert capture.classify_ip_scope('192.168.1.10') == 'local'
    assert capture.classify_ip_scope('10.0.0.5') == 'local'
    assert capture.classify_ip_scope('8.8.8.8') == 'external'
    assert capture.classify_ip_scope('142.250.1.1') == 'external'
    assert capture.classify_ip_scope('224.0.0.251') == 'multicast'
    assert capture.classify_ip_scope('192.168.1.255') == 'multicast'

    monkeypatch.delenv('NETMON_DEMO_MODE', raising=False)
    web.configure_auth('127.0.0.1', password=None, no_auth=True)
    web.app.config['TESTING'] = True
    c = web.app.test_client()
    r = c.get('/api/full-stats', base_url='http://localhost')
    assert r.status_code == 200
    d = r.get_json()
    assert 'device_counts' in d and set(d['device_counts'].keys()) == {'local', 'external', 'multicast', 'total'}
