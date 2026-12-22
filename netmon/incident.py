"""Incident report generation (Markdown + printable HTML) from live monitor state."""
import html
import re
from collections import Counter
from datetime import datetime

from netmon import __version__
from netmon.secrets_audit import compute_hygiene_posture
from netmon.state import monitor_data

SEVERITIES = ('critical', 'high', 'medium', 'low', 'info')


def _fmt_bytes(num):
    num = float(num or 0)
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if abs(num) < 1024.0 or unit == 'TB':
            return f'{num:.1f} {unit}' if unit != 'B' else f'{int(num)} B'
        num /= 1024.0
    return f'{num:.1f} TB'


def _alert_mitre(alert):
    out = []
    for tech in alert.get('mitre') or []:
        if isinstance(tech, dict):
            out.append(tech)
        elif isinstance(tech, str):
            out.append({'id': tech, 'technique': '', 'tactic': ''})
    return out


def build_context(engine=None, include_ai=True):
    """Snapshot the live monitor state into a JSON-serialisable incident context."""
    with monitor_data['lock']:
        stats = dict(monitor_data['stats'])
        start = stats.get('start_time')
        if isinstance(start, datetime):
            stats['start_time'] = start.isoformat(timespec='seconds')
        stats.pop('errors', None)
        devices = [dict(d) for d in monitor_data['devices'].values()]
        alerts = [dict(a) for a in monitor_data['alerts']]
        leaks = [dict(l) for l in monitor_data['secret_leaks']]
        protocols = dict(monitor_data['protocols'])
        sites = sorted(
            ((dom, {'count': d.get('count', 0), 'last_seen': d.get('last_seen'), 'type': d.get('type')})
             for dom, d in monitor_data['visited_sites'].items()),
            key=lambda kv: kv[1].get('last_seen') or '', reverse=True)[:25]
        connections = sorted(
            ((k, {'packets': v.get('packets', 0), 'bytes': v.get('bytes', 0)}) for k, v in monitor_data['connections'].items()),
            key=lambda kv: kv[1]['bytes'], reverse=True)[:15]

    hygiene = compute_hygiene_posture(stats, protocols, leaks)
    sev_counts = Counter(str(a.get('severity', 'medium')).lower() for a in alerts)
    status_counts = Counter(str(a.get('status', 'new')) for a in alerts)
    mitre_counts = Counter()
    for alert in alerts:
        for tech in _alert_mitre(alert):
            tid = tech.get('id')
            if tid:
                mitre_counts[(tid, tech.get('technique', ''), tech.get('tactic', ''))] += 1
    rule_counts = Counter(a.get('rule_id') or a.get('type') or 'legacy' for a in alerts)
    talkers = sorted(devices, key=lambda d: (d.get('bytes_sent', 0) + d.get('bytes_received', 0)), reverse=True)[:10]

    detections = {}
    if engine is not None:
        detections = {
            'evaluated': engine.stats.get('evaluated', 0),
            'events': engine.stats.get('events', 0),
            'alerts': engine.stats.get('alerts', 0),
            'suppressed': engine.stats.get('suppressed', 0),
            'rule_hits': dict(engine.stats.get('rule_hits', {})),
            'rules_loaded': len(engine.ruleset),
        }

    return {
        'title': 'WirePulse Incident Report',
        'generated_at': datetime.now().isoformat(timespec='seconds'),
        'version': __version__,
        'stats': stats,
        'severity_counts': {s: sev_counts.get(s, 0) for s in SEVERITIES},
        'status_counts': dict(status_counts),
        'total_alerts': len(alerts),
        'alerts': alerts,
        'mitre': [{'id': k[0], 'technique': k[1], 'tactic': k[2], 'count': v}
                  for k, v in sorted(mitre_counts.items(), key=lambda kv: (-kv[1], kv[0][0]))],
        'rule_counts': dict(rule_counts),
        'hygiene': hygiene,
        'secret_leaks': leaks,
        'devices_count': len(devices),
        'top_talkers': talkers,
        'top_sites': [{'domain': dom, **info} for dom, info in sites],
        'top_connections': [{'flow': k, **v} for k, v in connections],
        'detections': detections,
        'include_ai': include_ai,
    }


def _md_cell(value):
    return str(value if value is not None else '').replace('|', '\\|').replace('\n', ' ')


def render_markdown(ctx, ai_text=None):
    """Render an incident context as Markdown."""
    lines = [
        f"# {ctx.get('title', 'WirePulse Incident Report')}",
        '',
        f"- **Generated:** {ctx.get('generated_at', '')}",
        f"- **WirePulse version:** {ctx.get('version', __version__)}",
        f"- **Packets analyzed:** {ctx.get('stats', {}).get('total_packets', 0):,}",
        f"- **Devices observed:** {ctx.get('devices_count', 0)}",
        f"- **Alerts in scope:** {ctx.get('total_alerts', 0)}",
        f"- **Hygiene grade:** {ctx.get('hygiene', {}).get('grade', '?')} "
        f"({ctx.get('hygiene', {}).get('encryption_pct', 0)}% encrypted application traffic)",
        '',
        '## Executive Summary',
        '',
    ]
    sev = ctx.get('severity_counts', {})
    critical = sev.get('critical', 0)
    high = sev.get('high', 0)
    medium = sev.get('medium', 0)
    low = sev.get('low', 0)
    if ctx.get('total_alerts', 0) == 0:
        lines.append('No security alerts were raised in the monitored traffic. Continue routine monitoring.')
    else:
        level = 'CRITICAL' if critical else 'HIGH' if high else 'MEDIUM' if medium else 'LOW'
        lines.append(
            f"Overall risk posture: **{level}**. {ctx.get('total_alerts', 0)} alert(s) were recorded: "
            f"{critical} critical, {high} high, {medium} medium, {low} low. "
            f"The encryption hygiene grade is **{ctx.get('hygiene', {}).get('grade', '?')}** with "
            f"{len(ctx.get('secret_leaks', []))} redacted cleartext exposure finding(s).")
    det = ctx.get('detections') or {}
    if det:
        lines.append('')
        lines.append(
            f"The detection engine evaluated {det.get('evaluated', 0):,} packets, produced "
            f"{det.get('events', 0):,} normalized events, raised {det.get('alerts', 0)} rule alerts "
            f"({det.get('suppressed', 0)} suppressed) across {det.get('rules_loaded', 0)} loaded rules.")

    if ai_text:
        lines.extend(['', '## AI Analyst Assessment', '', ai_text.strip()])

    lines.extend(['', '## Severity Breakdown', '', '| Severity | Alerts |', '| --- | ---: |'])
    for name in SEVERITIES:
        lines.append(f"| {name.capitalize()} | {sev.get(name, 0)} |")

    lines.extend(['', '## MITRE ATT&CK Coverage', ''])
    if ctx.get('mitre'):
        lines.extend(['| Technique | Name | Tactic | Alerts |', '| --- | --- | --- | ---: |'])
        for tech in ctx['mitre']:
            lines.append(f"| {tech['id']} | {_md_cell(tech.get('technique'))} | {_md_cell(tech.get('tactic'))} | {tech['count']} |")
    else:
        lines.append('No MITRE ATT&CK-mapped alerts were recorded.')

    lines.extend(['', '## Alert Details', ''])
    alerts = ctx.get('alerts') or []
    if alerts:
        lines.extend(['| Time | Severity | Rule | Title | Flow | Status | Message |', '| --- | --- | --- | --- | --- | --- | --- |'])
        for a in reversed(alerts[-100:]):
            flow = ' -> '.join(x for x in (a.get('src'), a.get('dst')) if x)
            mitre_ids = ', '.join(t.get('id', '') for t in _alert_mitre(a))
            rule = ' '.join(x for x in (a.get('rule_id', ''), mitre_ids) if x)
            lines.append(
                f"| {_md_cell(a.get('timestamp', ''))} | {_md_cell(str(a.get('severity', '')).upper())} | "
                f"{_md_cell(rule)} | {_md_cell(a.get('title') or a.get('type'))} | {_md_cell(flow)} | "
                f"{_md_cell(a.get('status', 'new'))} | {_md_cell(a.get('message'))} |")
    else:
        lines.append('No alerts recorded.')

    hygiene = ctx.get('hygiene') or {}
    lines.extend(['', '## Cleartext Hygiene & Secret Exposure', ''])
    lines.append(f"- Grade: **{hygiene.get('grade', '?')}** ({str(hygiene.get('status', '')).replace('_', ' ')})")
    lines.append(f"- Encryption ratio: {hygiene.get('encryption_pct', 0)}% "
                 f"({hygiene.get('encrypted_packets', 0)} encrypted vs {hygiene.get('cleartext_http_packets', 0)} cleartext HTTP packets)")
    leaks = ctx.get('secret_leaks') or []
    if leaks:
        lines.append(f"- {len(leaks)} redacted finding(s) (values are never stored):")
        for leak in leaks[-30:]:
            target = leak.get('host') or f"{leak.get('dst_ip')}:{leak.get('dst_port')}"
            lines.append(f"  - **{leak.get('kind')}** from `{leak.get('src_ip')}` to `{target}` "
                         f"({leak.get('location')}: {leak.get('redacted_detail')})")
    else:
        lines.append('- No cleartext credential, API key, token or private key exposures detected.')

    lines.extend(['', '## Top Talkers', ''])
    talkers = ctx.get('top_talkers') or []
    if talkers:
        lines.extend(['| Device | IP | MAC | Sent | Received |', '| --- | --- | --- | ---: | ---: |'])
        for d in talkers:
            lines.append(f"| {_md_cell(d.get('name'))} | {_md_cell(d.get('ip'))} | {_md_cell(d.get('mac'))} | "
                         f"{_fmt_bytes(d.get('bytes_sent', 0))} | {_fmt_bytes(d.get('bytes_received', 0))} |")
    else:
        lines.append('No devices observed.')

    remediations = []
    for a in alerts:
        rem = (a.get('remediation') or '').strip()
        if rem and rem not in remediations:
            remediations.append(rem)
    lines.extend(['', '## Recommended Actions', ''])
    if remediations:
        for i, rem in enumerate(remediations[:15], 1):
            lines.append(f"{i}. {rem}")
    else:
        lines.append('1. Continue monitoring; no rule-specific remediation is pending.')
    if hygiene.get('status') != 'clear':
        lines.append(f"{len(remediations[:15]) + 1}. Replace cleartext protocols with encrypted equivalents and rotate any exposed credentials.")

    lines.extend(['', '---', f"*Generated by WirePulse {__version__} — only monitor networks you own or are authorized to monitor.*", ''])
    return '\n'.join(lines)


def _md_inline(text):
    """Very small Markdown inline renderer (bold, code, links) after HTML escaping."""
    out = html.escape(str(text))
    out = re.sub(r'`([^`]+)`', r'<code>\1</code>', out)
    out = re.sub(r'\*\*([^*]+)\*\*', r'<strong>\1</strong>', out)
    out = re.sub(r'(https?://[^\s<]+)', r'<a href="\1" rel="noopener noreferrer">\1</a>', out)
    return out


def _md_to_html(text):
    """Render the subset of Markdown used in AI narratives into safe HTML."""
    out, in_list, in_ol = [], False, False
    for raw in (text or '').splitlines():
        line = raw.rstrip()
        if not line:
            if in_list:
                out.append('</ul>')
                in_list = False
            if in_ol:
                out.append('</ol>')
                in_ol = False
            continue
        m = re.match(r'^(#{1,4})\s+(.*)$', line)
        if m:
            if in_list:
                out.append('</ul>')
                in_list = False
            if in_ol:
                out.append('</ol>')
                in_ol = False
            level = min(len(m.group(1)) + 1, 5)
            out.append(f'<h{level}>{_md_inline(m.group(2))}</h{level}>')
            continue
        m = re.match(r'^\s*[-*]\s+(.*)$', line)
        if m:
            if in_ol:
                out.append('</ol>')
                in_ol = False
            if not in_list:
                out.append('<ul>')
                in_list = True
            out.append(f'<li>{_md_inline(m.group(1))}</li>')
            continue
        m = re.match(r'^\s*\d+[.)]\s+(.*)$', line)
        if m:
            if in_list:
                out.append('</ul>')
                in_list = False
            if not in_ol:
                out.append('<ol>')
                in_ol = True
            out.append(f'<li>{_md_inline(m.group(1))}</li>')
            continue
        if in_list:
            out.append('</ul>')
            in_list = False
        if in_ol:
            out.append('</ol>')
            in_ol = False
        out.append(f'<p>{_md_inline(line)}</p>')
    if in_list:
        out.append('</ul>')
    if in_ol:
        out.append('</ol>')
    return '\n'.join(out)


def render_html(ctx, ai_text=None):
    """Render an incident context as a self-contained, printable HTML document."""
    e = html.escape
    sev = ctx.get('severity_counts', {})
    hygiene = ctx.get('hygiene') or {}
    alerts = ctx.get('alerts') or []
    alerts_sorted = sorted(alerts, key=lambda a: (a.get('timestamp') or ''), reverse=True)

    def sev_badge(value):
        name = str(value or 'medium').lower()
        return f'<span class="badge sev-{e(name)}">{e(name.upper())}</span>'

    sev_rows = ''.join(
        f'<tr><td>{e(name.capitalize())}</td><td class="num">{sev.get(name, 0)}</td></tr>' for name in SEVERITIES)
    mitre_rows = ''.join(
        f"<tr><td><code>{e(t['id'])}</code></td><td>{e(t.get('technique', ''))}</td>"
        f"<td>{e(t.get('tactic', ''))}</td><td class='num'>{t['count']}</td></tr>" for t in ctx.get('mitre', []))
    alert_rows = ''.join(
        f"<tr><td class='nowrap'>{e(str(a.get('timestamp', '')))}</td><td>{sev_badge(a.get('severity'))}</td>"
        f"<td><code>{e(a.get('rule_id') or '')}</code><br><small>{e(', '.join(t.get('id', '') for t in _alert_mitre(a)))}</small></td>"
        f"<td><strong>{e(a.get('title') or a.get('type') or '')}</strong><br><small>{e(a.get('message') or '')}</small></td>"
        f"<td class='mono'>{e(' -> '.join(x for x in (a.get('src'), a.get('dst')) if x))}</td>"
        f"<td>{e(a.get('status', 'new'))}</td></tr>" for a in alerts_sorted[:200])
    leak_rows = ''.join(
        f"<tr><td><strong>{e(l.get('kind', ''))}</strong></td><td class='mono'>{e(str(l.get('src_ip', '')))}</td>"
        f"<td class='mono'>{e(str(l.get('host') or l.get('dst_ip') or ''))}</td>"
        f"<td>{e(str(l.get('location', '')))}</td><td><code>{e(str(l.get('redacted_detail', '')))}</code></td></tr>"
        for l in (ctx.get('secret_leaks') or [])[-100:])
    talker_rows = ''.join(
        f"<tr><td>{e(str(d.get('name', '')))}</td><td class='mono'>{e(str(d.get('ip', '')))}</td>"
        f"<td class='mono'>{e(str(d.get('mac', '')))}</td><td class='num'>{e(_fmt_bytes(d.get('bytes_sent', 0)))}</td>"
        f"<td class='num'>{e(_fmt_bytes(d.get('bytes_received', 0)))}</td></tr>" for d in ctx.get('top_talkers', []))
    remediation_items = []
    for a in alerts:
        rem = (a.get('remediation') or '').strip()
        if rem and rem not in remediation_items:
            remediation_items.append(rem)
    if hygiene.get('status') != 'clear':
        remediation_items.append('Replace cleartext protocols with encrypted equivalents and rotate any exposed credentials.')
    if not remediation_items:
        remediation_items.append('Continue monitoring; no rule-specific remediation is pending.')
    rem_html = ''.join(f'<li>{e(r)}</li>' for r in remediation_items[:20])

    ai_html = f'<section><h2>AI Analyst Assessment</h2><div class="ai">{_md_to_html(ai_text)}</div></section>' if ai_text else ''
    mitre_section = (
        '<section><h2>MITRE ATT&amp;CK Coverage</h2><table><thead><tr><th>Technique</th><th>Name</th><th>Tactic</th>'
        f'<th class="num">Alerts</th></tr></thead><tbody>{mitre_rows}</tbody></table></section>'
        if mitre_rows else '<section><h2>MITRE ATT&amp;CK Coverage</h2><p class="muted">No MITRE-mapped alerts recorded.</p></section>')
    alerts_section = (
        '<section><h2>Alert Details</h2><div class="table-wrap"><table><thead><tr><th>Time</th><th>Severity</th>'
        '<th>Rule / Technique</th><th>Alert</th><th>Flow</th><th>Status</th></tr></thead>'
        f'<tbody>{alert_rows}</tbody></table></div></section>'
        if alert_rows else '<section><h2>Alert Details</h2><p class="muted">No alerts recorded.</p></section>')
    leaks_section = (
        '<section><h2>Cleartext Exposure Findings (Redacted)</h2><div class="table-wrap"><table><thead><tr>'
        '<th>Kind</th><th>Source</th><th>Target</th><th>Location</th><th>Redacted detail</th></tr></thead>'
        f'<tbody>{leak_rows}</tbody></table></div></section>'
        if leak_rows else '<section><h2>Cleartext Exposure Findings</h2>'
                         '<p class="muted">No cleartext credential, API key, token or private key exposures detected.</p></section>')
    talkers_section = (
        '<section><h2>Top Talkers</h2><table><thead><tr><th>Device</th><th>IP</th><th>MAC</th>'
        f'<th class="num">Sent</th><th class="num">Received</th></tr></thead><tbody>{talker_rows}</tbody></table></section>'
        if talker_rows else '')

    det = ctx.get('detections') or {}
    det_line = ''
    if det:
        det_line = (f"<p class='muted'>Detection engine: {det.get('evaluated', 0):,} packets evaluated · "
                    f"{det.get('events', 0):,} events · {det.get('alerts', 0)} rule alerts · "
                    f"{det.get('suppressed', 0)} suppressed · {det.get('rules_loaded', 0)} rules loaded.</p>")
    title = e(ctx.get('title', 'WirePulse Incident Report'))
    generated = e(str(ctx.get('generated_at', '')))
    version = e(str(ctx.get('version', __version__)))
    stats = ctx.get('stats', {})
    hygiene_grade = e(str(hygiene.get('grade', '?')))
    enc_pct = e(str(hygiene.get('encryption_pct', 0)))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} — {generated}</title>
<style>
:root {{ --ink:#0f172a; --muted:#64748b; --line:#e2e8f0; --bg:#f8fafc; --accent:#0ea5e9; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--ink); font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }}
main {{ max-width:1080px; margin:0 auto; padding:36px 28px 60px; }}
header {{ border-bottom:3px solid var(--ink); padding-bottom:18px; margin-bottom:24px; }}
h1 {{ margin:0 0 6px; font-size:28px; letter-spacing:-.02em; }}
h2 {{ font-size:17px; margin:30px 0 10px; padding-bottom:6px; border-bottom:1px solid var(--line); }}
h3,h4,h5 {{ margin:16px 0 6px; }}
.muted, small {{ color:var(--muted); }}
.meta {{ display:flex; flex-wrap:wrap; gap:8px 22px; color:var(--muted); font-size:13px; }}
.kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin:20px 0; }}
.kpi {{ background:#fff; border:1px solid var(--line); border-radius:10px; padding:12px 14px; }}
.kpi .label {{ font-size:11px; text-transform:uppercase; letter-spacing:.06em; color:var(--muted); }}
.kpi .value {{ font-size:22px; font-weight:700; margin-top:2px; }}
table {{ width:100%; border-collapse:collapse; background:#fff; border:1px solid var(--line); border-radius:8px; overflow:hidden; font-size:13px; }}
th,td {{ text-align:left; padding:8px 10px; border-bottom:1px solid var(--line); vertical-align:top; }}
th {{ background:#f1f5f9; font-size:11.5px; text-transform:uppercase; letter-spacing:.04em; color:#475569; }}
tr:last-child td {{ border-bottom:none; }}
.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
.mono, code {{ font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12px; }}
code {{ background:#f1f5f9; padding:1px 5px; border-radius:4px; }}
.table-wrap {{ overflow-x:auto; }}
.badge {{ display:inline-block; padding:1px 7px; border-radius:999px; font-size:10.5px; font-weight:700; }}
.sev-critical {{ background:#7f1d1d; color:#fff; }}
.sev-high {{ background:#fee2e2; color:#b91c1c; }}
.sev-medium {{ background:#fef3c7; color:#b45309; }}
.sev-low {{ background:#e0f2fe; color:#0369a1; }}
.sev-info {{ background:#e2e8f0; color:#334155; }}
.nowrap {{ white-space:nowrap; }}
.ai {{ background:#fff; border:1px solid var(--line); border-left:4px solid var(--accent); border-radius:8px; padding:6px 18px 14px; }}
ol,ul {{ padding-left:22px; }}
li {{ margin:4px 0; }}
footer {{ margin-top:36px; padding-top:14px; border-top:1px solid var(--line); color:var(--muted); font-size:12px; }}
@media print {{ body {{ background:#fff; }} main {{ padding:0; max-width:none; }} section {{ break-inside:avoid; }} }}
</style>
</head>
<body>
<main>
<header>
  <h1>{title}</h1>
  <div class="meta">
    <span>Generated <strong>{generated}</strong></span>
    <span>WirePulse <strong>v{version}</strong></span>
    <span>{ctx.get('total_alerts', 0)} alert(s) in scope</span>
  </div>
</header>
<div class="kpis">
  <div class="kpi"><div class="label">Packets analyzed</div><div class="value">{stats.get('total_packets', 0):,}</div></div>
  <div class="kpi"><div class="label">Devices observed</div><div class="value">{ctx.get('devices_count', 0)}</div></div>
  <div class="kpi"><div class="label">Critical / High</div><div class="value">{sev.get('critical', 0)} / {sev.get('high', 0)}</div></div>
  <div class="kpi"><div class="label">Hygiene grade</div><div class="value">{hygiene_grade} <small>({enc_pct}% encrypted)</small></div></div>
</div>
<section>
  <h2>Severity Breakdown</h2>
  <table style="max-width:360px"><thead><tr><th>Severity</th><th class="num">Alerts</th></tr></thead><tbody>{sev_rows}</tbody></table>
  {det_line}
</section>
{ai_html}
{mitre_section}
{alerts_section}
{leaks_section}
{talkers_section}
<section><h2>Recommended Actions</h2><ol>{rem_html}</ol></section>
<footer>Generated by WirePulse {version}. Only monitor networks you own or are authorized to monitor. Secret values are never stored or reported.</footer>
</main>
</body>
</html>
"""
