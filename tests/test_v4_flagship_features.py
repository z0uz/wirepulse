"""Tests for v4 flagship features: Flight Recorder, MITRE ATT&CK Matrix, and 1-Click AI Auto-Investigate."""
from scapy.all import IP, TCP, Ether

from netmon import cases, flight_recorder, web
from netmon.state import monitor_data


def _setup_client(tmp_path, monkeypatch):
    monkeypatch.delenv('NETMON_DEMO_MODE', raising=False)
    web.configure_auth('127.0.0.1', password=None, no_auth=True)
    web.app.config['TESTING'] = True
    rec = flight_recorder.FlightRecorder(evidence_dir=str(tmp_path / 'evidence'), min_severity='critical')
    monkeypatch.setattr(flight_recorder, 'recorder', rec)
    cm = cases.CaseManager(path=str(tmp_path / 'cases.db'))
    monkeypatch.setattr(cases, 'get_case_manager', lambda: cm)
    with monitor_data['lock']:
        old_raw = list(monitor_data['raw_packets'])
        old_pkts = list(monitor_data['packets'])
        old_alerts = list(monitor_data['alerts'])
        monitor_data['raw_packets'].append(Ether() / IP(src='192.168.1.10', dst='10.0.0.5') / TCP(sport=54321, dport=21, flags='S'))
        monitor_data['packets'].append({
            'id': 9901, 'protocol': 'DNS', 'size': 92,
            'src_ip': '192.168.1.10', 'dst_ip': '8.8.8.8', 'src_port': 55555, 'dst_port': 53,
            'dns_query': 'aGVsbG8gd29ybGQgdGhpcyBpcyBleGZpbHRyYXRlZCBkYXRh.tunnel.example',
            'details': {'dns_query': 'aGVsbG8gd29ybGQgdGhpcyBpcyBleGZpbHRyYXRlZCBkYXRh.tunnel.example'},
        })
        monitor_data['alerts'].append({
            'uid': 'crit-test-01', 'rule_id': 'NETMON-003', 'severity': 'critical',
            'title': 'ARP spoofing / MITM', 'message': 'Gateway MAC changed',
            'src': '192.168.1.10', 'dst': '192.168.1.1', 'status': 'new',
            'mitre': [{'id': 'T1557.002', 'technique': 'ARP Cache Poisoning', 'tactic': 'Collection'}],
        })

    def _restore():
        with monitor_data['lock']:
            monitor_data['raw_packets'].clear()
            monitor_data['raw_packets'].extend(old_raw)
            monitor_data['packets'].clear()
            monitor_data['packets'].extend(old_pkts)
            monitor_data['alerts'].clear()
            monitor_data['alerts'].extend(old_alerts)

    return web.app.test_client(), rec, _restore


def test_flight_recorder_auto_trigger_and_api(tmp_path, monkeypatch):
    c, rec, restore = _setup_client(tmp_path, monkeypatch)
    try:
        # Low alert does not trigger
        assert rec.maybe_trigger({'severity': 'low', 'rule_id': 'NETMON-005', 'src': '192.168.1.10'}) is None
        # Critical alert triggers snapshot automatically
        snap = rec.maybe_trigger({'severity': 'critical', 'rule_id': 'NETMON-003', 'title': 'ARP Spoof', 'src': '192.168.1.10'})
        assert snap is not None and snap['packet_count'] >= 1 and len(snap['sha256']) == 64

        # Manual snapshot via API + list + download + delete
        r = c.post('/api/recorder/snapshot', base_url='http://localhost', json={'reason': 'unit_test'})
        assert r.status_code == 201
        fname = r.get_json()['filename']
        lst = c.get('/api/recorder/snapshots', base_url='http://localhost').get_json()
        assert lst['snapshot_count'] >= 2
        dl = c.get(f'/api/recorder/snapshots/{fname}/download', base_url='http://localhost')
        assert dl.status_code == 200 and len(dl.data) > 24
        assert c.delete(f'/api/recorder/snapshots/{fname}', base_url='http://localhost').status_code == 200
    finally:
        restore()


def test_mitre_matrix_endpoint(tmp_path, monkeypatch):
    c, _, restore = _setup_client(tmp_path, monkeypatch)
    try:
        r = c.get('/api/mitre/matrix', base_url='http://localhost')
        assert r.status_code == 200
        d = r.get_json()
        assert d['total_techniques'] >= 15
        assert d['active_techniques'] >= 1
        assert any(col['tactic'] == 'Collection' and col['total_hits'] >= 1 for col in d['columns'])
    finally:
        restore()


def test_ai_auto_investigate_decodes_dns_and_creates_case(tmp_path, monkeypatch):
    c, _, restore = _setup_client(tmp_path, monkeypatch)
    try:
        # Force offline deterministic mode so test never hits external network
        monkeypatch.setattr(web.ai_analyzer, 'status', lambda: {'available': False, 'provider': 'ollama', 'model': 'test'})
        r = c.post('/api/ai/investigate', base_url='http://localhost', json={'alert_uid': 'crit-test-01'})
        assert r.status_code == 201
        d = r.get_json()
        assert d['case']['id'].startswith('CASE-')
        assert '192.168.1.10' in d['iocs']
        assert 'T1557.002' in d['mitre']
        assert any('hello world this is exfiltrated data' in p['decoded'] for p in d['decoded_payloads'])
    finally:
        restore()
