from netmon import incident
from netmon.state import monitor_data


def seed_state():
    with monitor_data['lock']:
        monitor_data['alerts'].append({
            'uid': 'inc1', 'rule_id': 'NETMON-001', 'title': 'TCP SYN Port Scan',
            'severity': 'high', 'message': '10.0.0.5 <script>alert(1)</script> scanned 20 ports',
            'timestamp': '2026-01-01T00:00:00', 'status': 'new', 'note': '',
            'src': '10.0.0.5', 'dst': '10.0.0.9',
            'mitre': [{'id': 'T1046', 'technique': 'Network Service Discovery', 'tactic': 'Discovery'}],
            'remediation': 'Block the scanner',
        })
        monitor_data['secret_leaks'].append({
            'kind': 'HTTP Basic Auth', 'severity': 'high', 'src_ip': '10.0.0.5', 'dst_ip': '1.2.3.4',
            'dst_port': 80, 'host': 'example.com', 'location': 'Header: Authorization',
            'redacted_detail': 'Authorization: [REDACTED]', 'timestamp': '2026-01-01T00:00:00',
        })


def test_build_context_and_markdown():
    seed_state()
    ctx = incident.build_context(include_ai=False)
    assert ctx['version'] == '4.0.0'
    assert ctx['total_alerts'] >= 1
    assert ctx['severity_counts']['high'] >= 1
    assert any(m['id'] == 'T1046' for m in ctx['mitre'])
    md = incident.render_markdown(ctx)
    assert '# WirePulse Incident Report' in md
    assert '## MITRE ATT&CK Coverage' in md
    assert 'T1046' in md
    assert 'NETMON-001' in md
    assert 'HTTP Basic Auth' in md
    assert 'Block the scanner' in md
    assert 'REDACTED' in md


def test_render_markdown_with_ai():
    ctx = incident.build_context(include_ai=True)
    md = incident.render_markdown(ctx, ai_text='## Assessment\nLooks bad.')
    assert '## AI Analyst Assessment' in md and 'Looks bad.' in md


def test_render_html_escapes_and_renders_ai():
    seed_state()
    ctx = incident.build_context(include_ai=True)
    html = incident.render_html(ctx, ai_text='## Verdict\n- **High** risk <script>evil()</script>\n1. Isolate host')
    assert html.startswith('<!DOCTYPE html>')
    assert 'WirePulse Incident Report' in html
    assert '<script>alert(1)</script>' not in html
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in html
    assert '<script>evil()</script>' not in html
    assert '<strong>High</strong>' in html
    assert '<ol>' in html and '<li>Isolate host</li>' in html
    assert 'AI Analyst Assessment' in html
    assert 'print' in html  # print stylesheet


def test_render_empty_context(monkeypatch):
    empty = {
        'title': 'WirePulse Incident Report', 'generated_at': 'now', 'version': '4.0.0',
        'stats': {'total_packets': 0}, 'severity_counts': {}, 'status_counts': {}, 'total_alerts': 0,
        'alerts': [], 'mitre': [], 'hygiene': {'grade': 'A+', 'status': 'clear', 'encryption_pct': 100,
        'encrypted_packets': 0, 'cleartext_http_packets': 0}, 'secret_leaks': [], 'devices_count': 0,
        'top_talkers': [], 'top_sites': [], 'top_connections': [], 'detections': {}, 'include_ai': False,
    }
    md = incident.render_markdown(empty)
    assert 'No security alerts were raised' in md
    assert 'No MITRE ATT&CK-mapped alerts' in md
    assert 'No alerts recorded.' in md
    html = incident.render_html(empty)
    assert 'No alerts recorded.' in html
    assert 'No MITRE-mapped alerts recorded.' in html
