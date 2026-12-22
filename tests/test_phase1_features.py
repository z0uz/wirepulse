"""Unit & API integration tests for Phase 1 features:
- Auto-updating Threat Intel IOC feeds (Feodo, URLhaus, SSLBL) + NETMON-019 detection
- Passive OS & Device Fingerprinting
- Immutable SHA-256 hash-chained Audit Log (including tamper detection)
- Safe One-Click Containment / Active Response actions + RBAC enforcement
"""

import pytest

from netmon import audit_log, detections, fingerprint, respond, threat_feeds, web


def test_threat_feed_parsers_and_matching(tmp_path):
    cache = str(tmp_path / 'feeds.json')
    mgr = threat_feeds.ThreatIntelManager(cache_path=cache)

    fake_payloads = {
        threat_feeds.DEFAULT_FEEDS['feodo_c2']['url']: "# comment\n198.51.100.42\n203.0.113.9 # c2\n",
        threat_feeds.DEFAULT_FEEDS['urlhaus_hosts']['url']: "127.0.0.1 evil-dropper.example\n0.0.0.0 c2.bad.test\n",
        threat_feeds.DEFAULT_FEEDS['sslbl_ja3']['url']: (
            "# header\n"
            "e7d705a3286e19ea42f587b344ee6865,2026-01-01,2026-01-02,TrickBot\n"
        ),
    }
    st = mgr.refresh(fetcher=lambda url: fake_payloads[url])
    assert st['counts']['ips'] == 2
    assert st['counts']['domains'] == 2
    assert st['counts']['ja3s'] == 1
    assert mgr.match_ip('198.51.100.42')['feed'] == 'feodo_c2'
    assert mgr.match_domain('sub.evil-dropper.example')['indicator'] == 'evil-dropper.example'
    assert mgr.match_ja3('E7D705A3286E19EA42F587B344EE6865')['threat'] == 'TrickBot'
    assert mgr.match_ip('10.0.0.1') is None

    # Cache reload preserves indicators
    reloaded = threat_feeds.ThreatIntelManager(cache_path=cache)
    assert reloaded.match_ip('203.0.113.9') is not None


def test_detection_engine_fires_netmon_019_on_threat_intel_hit():
    ti = threat_feeds.get_manager()
    ti.add_custom('ip', '198.51.100.99', threat='Test Botnet C2')
    eng = detections.DetectionEngine(notify_alerts=False)
    fired = eng.evaluate({
        'protocol': 'TCP', 'src_ip': '192.168.1.50', 'dst_ip': '198.51.100.99',
        'size': 120, 'details': {'sport': 51234, 'dport': 443, 'flags': 'S'},
    })
    ids = [a['rule_id'] for a in fired]
    assert 'NETMON-019' in ids


def test_passive_device_fingerprinting():
    assert fingerprint.guess_os_from_ttl(64) == 'Linux / Unix'
    assert fingerprint.guess_os_from_ttl(64, window=65535) == 'macOS / iOS / BSD'
    assert fingerprint.guess_os_from_ttl(128) == 'Windows'
    assert fingerprint.guess_os_from_ttl(255) == 'Network Device / Solaris'

    dev = {'ip': '192.168.1.25', 'name': 'Unknown (192.168.1.25)'}
    fingerprint.fingerprint_device(dev, ttl=128)
    assert dev['os_guess'] == 'Windows'

    # Stronger User-Agent overrides weaker TTL heuristic
    fingerprint.fingerprint_device(
        dev,
        user_agent='Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0',
    )
    assert dev['os_guess'] == 'macOS'
    assert dev['device_type'] == 'workstation'
    assert dev['client_app'] == 'Chrome'


def test_immutable_audit_log_chain_and_tamper_detection(tmp_path):
    db_path = str(tmp_path / 'audit.db')
    alog = audit_log.AuditLog(path=db_path)
    try:
        e1 = alog.record('login', 'admin', {'method': 'session'}, remote_ip='127.0.0.1')
        e2 = alog.record('respond.block', '198.51.100.42', {'minutes': 60}, remote_ip='127.0.0.1')
        assert e2['prev_hash'] == e1['entry_hash']
        assert alog.verify_chain() == {'valid': True, 'checked': 2, 'broken_id': None}
        assert len(alog.query(action='respond.block')) == 1

        # Simulate post-hoc database tampering -> verify_chain() must catch it
        alog.db.execute("UPDATE audit_log SET detail = 'tampered' WHERE id = ?", (e1['id'],))
        alog.db.commit()
        check = alog.verify_chain()
        assert check['valid'] is False
        assert check['broken_id'] == e1['id']
    finally:
        alog.close()


def test_response_manager_guardrails_and_signed_webhook(tmp_path, monkeypatch):
    mgr = respond.ResponseManager(state_path=str(tmp_path / 'blocks.json'))

    # Protected addresses must be refused
    with pytest.raises(ValueError):
        mgr.block_ip('127.0.0.1')
    with pytest.raises(ValueError):
        mgr.block_ip('not-an-ip')

    # Firewall mode must be refused unless NETMON_ALLOW_FIREWALL=1
    monkeypatch.delenv('NETMON_ALLOW_FIREWALL', raising=False)
    with pytest.raises(PermissionError):
        mgr.block_ip('203.0.113.55', mode='firewall')

    # Webhook mode dispatches signed payload
    monkeypatch.setenv('NETMON_RESPONSE_WEBHOOK_URL', 'https://soar.example/hook')
    monkeypatch.setenv('NETMON_RESPONSE_WEBHOOK_SECRET', 'topsecret')
    captured = {}

    def fake_hook(url, secret, payload):
        captured['url'] = url
        captured['secret'] = secret
        captured['payload'] = payload
        return 200

    entry = mgr.block_ip('203.0.113.55', reason='Port scan', duration_minutes=30, webhook_fn=fake_hook)
    assert entry['ip'] == '203.0.113.55'
    assert entry['mode'] == 'webhook'
    assert captured['payload']['action'] == 'block'
    assert mgr.is_blocked('203.0.113.55')

    removed = mgr.unblock_ip('203.0.113.55', webhook_fn=fake_hook)
    assert removed is not None
    assert not mgr.is_blocked('203.0.113.55')


def test_phase1_web_endpoints(monkeypatch):
    monkeypatch.delenv('NETMON_RESPONSE_WEBHOOK_URL', raising=False)
    monkeypatch.delenv('NETMON_ALLOW_FIREWALL', raising=False)
    web.configure_auth('127.0.0.1', no_auth=True)
    client = web.app.test_client()

    r = client.get('/api/threat-intel/status', base_url='http://localhost')
    assert r.status_code == 200
    assert 'counts' in r.get_json()

    r = client.post('/api/respond/block', base_url='http://localhost',
                    json={'ip': '198.51.100.77', 'reason': 'Test containment', 'duration_minutes': 15})
    assert r.status_code == 201
    assert r.get_json()['ip'] == '198.51.100.77'

    r = client.get('/api/respond/blocks', base_url='http://localhost')
    assert any(b['ip'] == '198.51.100.77' for b in r.get_json()['blocks'])

    r = client.get('/api/audit-log', base_url='http://localhost')
    data = r.get_json()
    assert r.status_code == 200
    assert data['chain']['valid'] is True
    assert any(e['action'] == 'respond.block' and e['target'] == '198.51.100.77' for e in data['entries'])

    r = client.delete('/api/respond/block/198.51.100.77', base_url='http://localhost')
    assert r.status_code == 200
    assert r.get_json()['unblocked'] is True
