"""Comprehensive unit & API tests for Phase 2 and Phase 3 features:
- Suricata EVE-JSON & Zeek JSON ingestion
- Per-host Behavioral Anomaly Baselines + NETMON-020
- Incident Case Locker + STIX 2.1 / Markdown export
- Suricata & Sigma Rule Importer
- OIDC / SSO PKCE flow
- Multi-Sensor Distributed Fleet Hub + Edge Agent
- Pluggable Storage Backends (SQLite / ClickHouse HTTP / PostgreSQL)
- Linux eBPF / TLS uprobe capability probe & line parser
"""
import json
import time

from conftest import oidc_jwks, sign_oidc_token
from netmon import (baseline, cases, ebpf_probe, fleet, ingest, oidc, rule_import, storage_backends, web)


def test_suricata_and_zeek_ingestion():
    eve_alert = {
        'event_type': 'alert', 'src_ip': '10.1.2.3', 'dest_ip': '198.51.100.20',
        'src_port': 44444, 'dest_port': 443, 'proto': 'TCP',
        'alert': {'signature_id': 2024001, 'signature': 'ET MALWARE CobaltStrike Beacon', 'severity': 1},
    }
    zeek_dns = {
        'ts': 1700000000.0, 'id.orig_h': '10.1.2.3', 'id.resp_h': '8.8.8.8',
        'query': 'beacon.evil.example', 'qtype_name': 'A',
    }
    res = ingest.ingest_lines([json.dumps(eve_alert), json.dumps(zeek_dns)], fmt='auto')
    assert res['ingested'] == 2
    assert res['errors'] == 0


def test_behavioral_baseline_anomaly_detection(tmp_path):
    prof = baseline.BaselineProfiler(path=str(tmp_path / 'base.json'), min_samples=5, z_threshold=3.0)
    # Train baseline: host talks on port 443 at hour 10 with ~500B packets
    for i in range(6):
        anoms = prof.observe('10.9.0.10', dst_ip='93.184.216.34', dport=443, size=500 + (i % 2) * 10, hour=10)
        assert anoms == []

    # Trigger novel port + unusual hour + volume spike
    anoms = prof.observe('10.9.0.10', dst_ip='198.51.100.5', dport=4444, size=500000, hour=3)
    metrics = {a['metric'] for a in anoms}
    assert 'novel_port' in metrics
    assert 'unusual_hour' in metrics
    assert 'volume_spike' in metrics

    prof.save()
    reloaded = baseline.BaselineProfiler(path=str(tmp_path / 'base.json'), min_samples=5)
    snap = reloaded.snapshot()
    assert any(h['ip'] == '10.9.0.10' and h['mature'] for h in snap)


def test_incident_case_locker_and_stix_export(tmp_path):
    mgr = cases.CaseManager(path=str(tmp_path / 'cases.db'))
    c = mgr.create(
        title='Suspected C2 Beaconing', severity='critical', assignee='zouz',
        summary='Host 10.0.0.5 beaconing to Feodo IP', hosts=['10.0.0.5'], iocs=['198.51.100.42', 'c2.bad.test'],
    )
    assert c['id'].startswith('CASE-')
    updated = mgr.update(c['id'], status='investigating', add_note='Isolated VLAN')
    assert updated['status'] == 'investigating'
    assert len(updated['notes']) == 1

    stix = mgr.export_stix(c['id'])
    assert stix['type'] == 'bundle'
    assert len(stix['objects']) == 3  # 1 incident + 2 IOC indicators
    assert len(stix['x_netmon_evidence_sha256']) == 64

    md = mgr.export_markdown(c['id'])
    assert 'Suspected C2 Beaconing' in md
    assert '198.51.100.42' in md


def test_suricata_and_sigma_rule_import():
    suri = 'alert http any any -> any 80 (msg:"ET TROJAN Bad URI"; content:"/gate.php"; sid:2099001; rev:1;)'
    s_rules = rule_import.import_suricata_rules(suri)
    assert len(s_rules) == 1
    assert s_rules[0]['id'] == 'SURICATA-2099001'
    assert s_rules[0]['event'] == 'http_request'

    sigma = """
title: Suspicious Pastebin DNS Lookup
id: abcdef123456
level: high
logsource:
  category: dns
detection:
  selection:
    query|endswith: '.pastebin.com'
  condition: selection
tags:
  - attack.t1071.004
"""
    g_rules = rule_import.import_sigma_rules(sigma)
    assert len(g_rules) == 1
    assert g_rules[0]['severity'] == 'high'
    assert g_rules[0]['event'] == 'dns_query'
    assert 'T1071.004' in g_rules[0]['mitre']


def test_oidc_pkce_flow(monkeypatch):
    monkeypatch.setenv('NETMON_OIDC_ISSUER', 'https://idp.example')
    monkeypatch.setenv('NETMON_OIDC_CLIENT_ID', 'netmon-client')
    monkeypatch.setenv('NETMON_OIDC_ADMIN_GROUP', 'soc-admins')
    client = oidc.OIDCClient()
    assert client.enabled()

    disc = {
        'authorization_endpoint': 'https://idp.example/authorize',
        'token_endpoint': 'https://idp.example/token',
        'jwks_uri': 'https://idp.example/jwks',
    }
    jwks = oidc_jwks()

    def fetch(url):
        return jwks if url == disc['jwks_uri'] else disc

    url, state = client.start_login('https://netmon.local/auth/oidc/callback', next_path='/', fetcher=fetch)
    assert 'code_challenge_method=S256' in url
    nonce = client._pending[state]['nonce']

    claims = {
        'iss': 'https://idp.example', 'aud': 'netmon-client', 'sub': 'alice-subject',
        'preferred_username': 'alice', 'groups': ['soc-admins'],
        'nonce': nonce, 'exp': int(time.time()) + 300,
    }
    signed_jwt = sign_oidc_token(claims)
    info = client.complete_login(
        'auth-code-123', state,
        fetcher=fetch,
        token_exchanger=lambda ep, form: {'id_token': signed_jwt},
    )
    assert info['user'] == 'alice'
    assert info['subject'] == 'alice-subject'
    assert info['role'] == 'admin'


def test_distributed_fleet_hub_and_edge_agent(tmp_path):
    fm = fleet.FleetManager(state_path=str(tmp_path / 'fleet.json'))
    reg = fm.register_sensor('nyc-edge-01', site='us-east', tags=['prod'])
    sid, skey = reg['sensor_id'], reg['sensor_key']
    assert fm.authenticate_sensor(sid, skey) is True
    assert fm.authenticate_sensor(sid, 'wrong-key') is False

    res = fm.record_heartbeat(sid, {
        'hostname': 'edge01.nyc', 'os': 'Linux 6.8', 'interface': 'eth0',
        'stats': {'total_packets': 9500, 'total_bytes': 1234567, 'packets_per_second': 420.5, 'devices': 12, 'alerts': 1},
        'alerts': [{'uid': 'remote-a1', 'rule_id': 'NETMON-001', 'title': 'Remote Scan', 'severity': 'high'}],
    })
    assert res['merged_alerts'] == 1
    sensors = fm.list_sensors()
    assert sensors[0]['status'] == 'online'
    assert sensors[0]['stats']['total_packets'] == 9500

    # EdgeAgent push_once serialization
    agent = fleet.EdgeAgent('https://hub.example', sid, skey, interface='eth0')
    sent = {}
    agent.push_once(sender=lambda url, key, payload: sent.update(url=url, key=key, payload=payload) or {'ok': True})
    assert sent['url'].endswith('/api/fleet/heartbeat')
    assert sent['payload']['sensor_id'] == sid


def test_storage_backends_and_ebpf_probe():
    ch = storage_backends.ClickHouseHTTPBackend(url='http://ch.local:8123', database='netmon')
    posted = {}
    res = ch.write_events('alerts', [{'id': 1, 'sev': 'high'}], sender=lambda ep, data: posted.update(ep=ep, data=data) or 200)
    assert res['written'] == 1
    assert 'INSERT+INTO+alerts+FORMAT+JSONEachRow' in posted['ep']

    caps = ebpf_probe.detect_ebpf_capabilities()
    assert 'btf_available' in caps
    script = ebpf_probe.generate_tls_uprobe_script()
    assert 'SSL_write' in script
    parsed = ebpf_probe.parse_uprobe_line('TLS_WRITE pid=4321 comm=curl len=84 preview=GET /api HTTP/1.1')
    assert parsed['pid'] == 4321 and parsed['process'] == 'curl' and parsed['direction'] == 'outbound'


def test_phase2_phase3_web_apis():
    web.configure_auth('127.0.0.1', no_auth=True)
    client = web.app.test_client()

    # EVE ingest
    r = client.post('/api/ingest/eve', base_url='http://localhost', json={
        'event_type': 'dns', 'src_ip': '10.2.2.2', 'dest_ip': '1.1.1.1',
        'dns': {'rrname': 'api.example.org', 'rrtype': 'A'},
    })
    assert r.status_code == 200 and r.get_json()['ingested'] == 1

    # Baselines
    assert client.get('/api/baselines', base_url='http://localhost').status_code == 200

    # Cases + STIX export
    r = client.post('/api/cases', base_url='http://localhost', json={'title': 'API Test Case', 'iocs': ['198.51.100.8']})
    assert r.status_code == 201
    cid = r.get_json()['id']
    r = client.get(f'/api/cases/{cid}/export?format=stix', base_url='http://localhost')
    assert r.status_code == 200 and r.get_json()['type'] == 'bundle'

    # Rule import
    r = client.post('/api/rules/import', base_url='http://localhost', json={
        'format': 'suricata',
        'content': 'alert dns any any -> any 53 (msg:"Test DNS Rule"; content:"evil.test"; sid:99001;)',
    })
    assert r.status_code == 200 and r.get_json()['count'] == 1

    # Fleet register + heartbeat + list + delete
    r = client.post('/api/fleet/register', base_url='http://localhost', json={'name': 'eu-sensor-1', 'site': 'eu-west'})
    assert r.status_code == 201
    reg = r.get_json()
    hb = client.post('/api/fleet/heartbeat', base_url='http://localhost',
                     headers={'X-NetMon-Sensor-Id': reg['sensor_id'], 'X-NetMon-Sensor-Key': reg['sensor_key']},
                     json={'hostname': 'eu-box', 'stats': {'total_packets': 42}})
    assert hb.status_code == 200 and hb.get_json()['ok'] is True
    assert client.delete(f"/api/fleet/sensors/{reg['sensor_id']}", base_url='http://localhost').status_code == 200

    # Storage & eBPF status
    assert client.get('/api/storage/status', base_url='http://localhost').status_code == 200
    assert client.get('/api/ebpf/status', base_url='http://localhost').status_code == 200


def test_demo_mode_read_only_guard(tmp_path, monkeypatch):
    monkeypatch.setenv('NETMON_DEMO_MODE', '1')
    web.configure_auth('0.0.0.0', password='should-be-bypassed-in-demo', no_auth=False)
    web.app.config['TESTING'] = True
    c = web.app.test_client()
    # Read endpoints work without auth, except admin-only case/audit metadata
    assert c.get('/api/full-stats', base_url='http://localhost').status_code == 200
    assert c.get('/api/fleet/sensors', base_url='http://localhost').status_code == 200
    assert c.get('/api/threat-intel/status', base_url='http://localhost').status_code == 200
    assert c.get('/api/capture/engine', base_url='http://localhost').status_code == 200
    assert c.get('/api/cases', base_url='http://localhost').status_code == 403
    assert c.get('/api/audit-log', base_url='http://localhost').status_code == 403
    # Mutating endpoints are blocked with 403
    for method, path, payload in [
        ('post', '/api/cases', {'title': 'Blocked'}),
        ('post', '/api/respond/block', {'ip': '198.51.100.9'}),
        ('post', '/api/fleet/register', {'name': 'blocked-sensor'}),
        ('post', '/api/rules/import', {'format': 'suricata', 'content': ''}),
    ]:
        resp = getattr(c, method)(path, base_url='http://localhost', json=payload)
        assert resp.status_code == 403
        assert 'demo' in resp.get_json().get('error', '').lower()


def test_ai_provider_runtime_config_and_toggle(monkeypatch):
    monkeypatch.delenv('NETMON_DEMO_MODE', raising=False)
    web.configure_auth('127.0.0.1', password=None, no_auth=True)
    web.app.config['TESTING'] = True
    c = web.app.test_client()
    # Configure Groq preset in memory
    r = c.post('/api/ai/config', base_url='http://localhost', json={
        'preset': 'groq', 'api_key': 'dummy-groq-key-000',
    })
    assert r.status_code == 200
    d = r.get_json()
    assert d['preset'] == 'groq' and d['provider'] == 'openai'
    assert 'api.groq.com' in d['base_url'] and d['has_key'] is True
    assert 'dummy-groq-key-000' not in str(d)
    # Switch to DeepSeek preset
    r = c.post('/api/ai/config', base_url='http://localhost', json={
        'preset': 'deepseek', 'api_key': 'dummy-deepseek-key-000',
    })
    assert r.status_code == 200 and r.get_json()['preset'] == 'deepseek'
    assert 'api.deepseek.com' in r.get_json()['base_url']
    # Clear key & switch back to Ollama
    r = c.post('/api/ai/config', base_url='http://localhost', json={'preset': 'ollama', 'clear_key': True})
    assert r.status_code == 200 and r.get_json()['has_key'] is False
    # Toggle auto-AI pause/resume
    r = c.post('/api/ai/toggle', base_url='http://localhost', json={'paused': True})
    assert r.status_code == 200 and r.get_json()['paused'] is True
    r = c.post('/api/ai/toggle', base_url='http://localhost', json={'paused': False})
    assert r.status_code == 200 and r.get_json()['paused'] is False
    # Verify=True catches invalid API keys (mocked 401)
    class _Fake401:
        status_code = 401
    monkeypatch.setattr('netmon.llm.requests.get', lambda *a, **kw: _Fake401())
    r = c.post('/api/ai/config', base_url='http://localhost', json={
        'preset': 'groq', 'api_key': 'bad-key-000', 'verify': True,
    })
    assert r.status_code == 200
    d = r.get_json()
    assert d['verified'] is False and d['available'] is False and '401' in d['error']
