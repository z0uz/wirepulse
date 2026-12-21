

from netmon import config
from netmon.detections import (
    DetectionEngine, dga_score, fmt_bytes, is_private_ip, shannon_entropy,
)


def pkt(**overrides):
    base = {
        'id': 1, 'timestamp': '2026-01-01T00:00:00', 'full_timestamp': '2026-01-01T00:00:00',
        'src_ip': '192.168.1.10', 'dst_ip': '192.168.1.20', 'protocol': 'TCP',
        'size': 60, 'payload_size': 0, 'details': {}, 'http_info': None,
    }
    details = overrides.pop('details', {})
    base.update(overrides)
    base['details'] = {**base['details'], **details}
    return base


def engine(**kwargs):
    kwargs.setdefault('notify_alerts', False)
    kwargs.setdefault('cooldown', 0)
    kwargs.setdefault('suppression_check', lambda *a: False)
    return DetectionEngine(**kwargs)


def types(alerts):
    return [a['rule_id'] for a in alerts]


def test_builtin_rule_alerts_on_demo_replay():
    from netmon.capture import AdvancedPacketMonitor
    from conftest import DEMO
    from netmon.state import monitor_data
    before = len(monitor_data['alerts'])
    m = AdvancedPacketMonitor()
    m.replay_file(DEMO)
    new = list(monitor_data['alerts'])[before:]
    assert new, 'expected detections from demo.pcap'
    rule_ids = {a.get('rule_id') for a in new}
    assert 'NETMON-006' in rule_ids  # cleartext credential exposure
    for alert in new:
        assert alert['uid'] and alert['status'] == 'new'
        assert alert['severity'] in ('info', 'low', 'medium', 'high', 'critical')
        assert isinstance(alert['mitre'], list)
        assert alert['fingerprint']


def test_syn_scan_and_cooldown(monkeypatch):
    eng = engine(cooldown=60)
    now = 1000.0
    for port in range(1, 16):
        alerts = eng.evaluate(pkt(details={'flags': 'S', 'dport': port}), now=now)
    assert any(a['rule_id'] == 'NETMON-001' for a in alerts)
    scan = next(a for a in alerts if a['rule_id'] == 'NETMON-001')
    assert scan['event_type'] == 'syn_scan'
    assert scan['mitre'][0]['id'] == 'T1046'
    assert scan['src'] == '192.168.1.10' and scan['dst'] == '192.168.1.20'
    assert scan['status'] == 'new' and scan['uid']
    # Same fingerprint within cooldown must be suppressed
    again = eng.evaluate(pkt(details={'flags': 'S', 'dport': 16}), now=now + 1)
    assert not any(a['rule_id'] == 'NETMON-001' for a in again)


def test_host_sweep(monkeypatch):
    monkeypatch.setattr(config, 'HOST_SWEEP_THRESHOLD', 3)
    eng = engine()
    alerts = []
    for i in range(3):
        alerts += eng.evaluate(pkt(dst_ip=f'10.0.0.{i + 1}', details={'flags': 'S', 'dport': 443}), now=1000 + i)
    assert 'NETMON-002' in types(alerts)


def test_arp_spoof():
    eng = engine()
    first = eng.evaluate(pkt(protocol='ARP', details={'operation': 'Reply', 'hwsrc': 'aa:bb:cc:dd:ee:01'}), now=10)
    assert first == []
    second = eng.evaluate(pkt(protocol='ARP', details={'operation': 'Reply', 'hwsrc': 'aa:bb:cc:dd:ee:02'}), now=11)
    assert types(second) == ['NETMON-003']
    assert second[0]['severity'] == 'critical'
    assert second[0]['evidence']['old_mac'] == 'aa:bb:cc:dd:ee:01'


def test_cleartext_service():
    eng = engine()
    alerts = eng.evaluate(pkt(details={'dport': 21}), now=1)
    assert 'NETMON-005' in types(alerts)


def test_credential_exposure_extra_event():
    eng = engine()
    extra = [{'type': 'credential_exposure', 'src': '10.0.0.5', 'dst': '93.184.216.34', 'dport': 80,
              'kind': 'HTTP Basic Auth', 'severity': 'high', 'redacted_detail': 'Authorization: [REDACTED]',
              'remediation': 'Use HTTPS', 'target': 'example.com'}]
    alerts = eng.evaluate(pkt(details={'dport': 80}), now=1, extra_events=extra)
    assert 'NETMON-006' in types(alerts)
    alert = next(a for a in alerts if a['rule_id'] == 'NETMON-006')
    assert alert['severity'] == 'high' and alert['remediation'] == 'Use HTTPS'
    assert 'REDACTED' in alert['message']


def test_tls_hello_and_ja3_blocklist():
    eng = engine()
    ja3 = next(iter(eng.ja3_blocklist))
    alerts = eng.evaluate(pkt(details={'dport': 443, 'tls': {
        'sni': 'legacy.example.com', 'version': 'TLS1.0', 'ja3': ja3, 'alpn': 'http/1.1', 'cipher_count': 12,
    }}), now=1)
    ids = types(alerts)
    assert 'NETMON-013' in ids  # legacy TLS
    assert 'NETMON-014' in ids  # JA3 match
    assert any(a['event_type'] == 'ja3_match' and a['evidence']['label'] for a in alerts)


def test_http_scanner_user_agent():
    eng = engine()
    alerts = eng.evaluate(pkt(details={'dport': 80}, http_info={
        'type': 'request', 'method': 'GET', 'host': 'example.com', 'path': '/', 'user_agent': 'sqlmap/1.7',
    }), now=1)
    assert 'NETMON-017' in types(alerts)


def test_dns_tunnel_dga_nxdomain(monkeypatch):
    monkeypatch.setattr(config, 'DNS_TUNNEL_MIN_QUERIES', 3)
    eng = engine()
    long_label = 'a' * 50
    alerts = []
    for i in range(3):
        alerts += eng.evaluate(pkt(protocol='DNS', dst_ip='8.8.8.8', details={
            'type': 'Query', 'query': f'{long_label}{i}.tunnel.example', 'qtype': 'TXT',
        }), now=100 + i)
    assert 'NETMON-009' in types(alerts)

    dga = eng.evaluate(pkt(protocol='DNS', dst_ip='8.8.8.8', details={
        'type': 'Query', 'query': 'xqzvbnmklpwoert.ru', 'qtype': 'A',
    }), now=200)
    assert 'NETMON-010' in types(dga)

    monkeypatch.setattr(config, 'NXDOMAIN_THRESHOLD', 3)
    nx = []
    for i in range(3):
        nx += eng.evaluate(pkt(protocol='DNS', src_ip='8.8.8.8', dst_ip='192.168.1.10', details={
            'type': 'Response', 'rcode': 3, 'query': f'missing{i}.example',
        }), now=300 + i)
    assert 'NETMON-011' in types(nx)


def test_dns_long_query_rule():
    eng = engine()
    alerts = eng.evaluate(pkt(protocol='DNS', dst_ip='8.8.8.8', details={
        'type': 'Query', 'query': ('sub.' * 30) + 'example.com', 'qtype': 'A',
    }), now=1)
    assert 'NETMON-018' in types(alerts)


def test_data_exfiltration(monkeypatch):
    monkeypatch.setattr(config, 'EXFIL_BYTES', 1000)
    monkeypatch.setattr(config, 'EXFIL_RATIO', 2.0)
    eng = engine()
    alerts = []
    for i in range(4):
        alerts += eng.evaluate(pkt(src_ip='192.168.1.10', dst_ip='93.184.216.34', size=400), now=10 + i)
    assert 'NETMON-012' in types(alerts)


def test_icmp_tunnel(monkeypatch):
    monkeypatch.setattr(config, 'ICMP_TUNNEL_MIN', 3)
    eng = engine()
    alerts = []
    for i in range(3):
        alerts += eng.evaluate(pkt(protocol='ICMP', details={'type': 8, 'code': 0}, payload_size=400), now=10 + i)
    assert 'NETMON-015' in types(alerts)


def test_rst_flood(monkeypatch):
    monkeypatch.setattr(config, 'RST_FLOOD_THRESHOLD', 3)
    eng = engine()
    alerts = []
    for i in range(3):
        alerts += eng.evaluate(pkt(details={'flags': 'R', 'dport': 80}), now=10 + i * 0.1)
    assert 'NETMON-016' in types(alerts)


def test_beaconing(monkeypatch):
    monkeypatch.setattr(config, 'BEACON_MIN_CONNECTIONS', 4)
    eng = engine()
    alerts = []
    for i in range(4):
        alerts += eng.evaluate(pkt(details={'flags': 'S', 'dport': 8443}), now=1000 + i * 30)
    assert 'NETMON-008' in types(alerts)


def test_suppression_check_blocks_alert():
    suppressed = []
    eng = DetectionEngine(notify_alerts=False, cooldown=0,
                          suppression_check=lambda rule_id, src, dst: suppressed.append((rule_id, src, dst)) or True)
    alerts = eng.evaluate(pkt(details={'dport': 21}), now=1)
    assert alerts == []
    assert eng.stats['suppressed'] == 1
    assert suppressed == [('NETMON-005', '192.168.1.10', '192.168.1.20')]


def test_helpers():
    assert fmt_bytes(0) == '0 B'
    assert fmt_bytes(1536) == '1.5 KB'
    assert is_private_ip('192.168.1.1') and is_private_ip('10.0.0.1') and not is_private_ip('8.8.8.8')
    assert shannon_entropy('aaaa') == 0
    assert shannon_entropy('a1b2c3d4') > 2
    assert dga_score('xqzvbnmklpwoert.ru')[0] >= 5
    assert dga_score('example.com')[0] < 5


def test_engine_reload_rules(tmp_path):
    custom = tmp_path / 'rules'
    custom.mkdir()
    (custom / 'mine.yml').write_text(
        'rules:\n  - id: CUSTOM-9\n    title: Custom DNS suffix\n    severity: high\n    event: dns_query\n'
        '    when: {all: [{field: domain, endswith: .custom}]}\n'
    )
    eng = DetectionEngine(custom_rules_dir=str(custom), notify_alerts=False, cooldown=0)
    alerts = eng.evaluate(pkt(protocol='DNS', dst_ip='8.8.8.8', details={
        'type': 'Query', 'query': 'host.custom', 'qtype': 'A'}), now=1)
    assert 'CUSTOM-9' in types(alerts)
    assert eng.ruleset.get('CUSTOM-9') is not None
    # reload picks up a rule file added after startup
    (custom / 'later.yml').write_text(
        'rules:\n  - id: CUSTOM-10\n    title: Later rule\n    severity: low\n    event: cleartext_service\n'
    )
    eng.reload_rules()
    assert eng.ruleset.get('CUSTOM-10') is not None
    assert 'CUSTOM-10' in types(eng.evaluate(pkt(details={'dport': 21}), now=2))
