"""Prometheus metrics in text exposition format (0.0.4) with no extra dependency."""
import threading
import time
from collections import defaultdict

from netmon import __version__
from netmon.state import monitor_data

_start_time = time.time()
_lock = threading.Lock()
_web_requests = defaultdict(int)   # (method, endpoint, status) -> count


def observe_request(method, endpoint, status):
    """Record an HTTP request served by the dashboard (called from web.after_request)."""
    with _lock:
        _web_requests[(method, endpoint, str(status))] += 1


def reset_web_requests():
    with _lock:
        _web_requests.clear()


def _esc(value):
    return str(value).replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')


def _labels(labels):
    if not labels:
        return ''
    parts = ','.join(f'{k}="{_esc(v)}"' for k, v in labels.items())
    return '{' + parts + '}'


def _metric(lines, name, value, labels=None, help_text=None, metric_type='gauge'):
    if help_text:
        lines.append(f'# HELP {name} {help_text}')
        lines.append(f'# TYPE {name} {metric_type}')
    lines.append(f'{name}{_labels(labels)} {value}')


def render(engine=None, jobs=None, notifier=None, ai=None):
    """Render all metrics as Prometheus text."""
    lines = []
    _metric(lines, 'netmon_build_info', 1, {'version': __version__}, 'Build information', 'gauge')
    _metric(lines, 'netmon_uptime_seconds', round(time.time() - _start_time, 3), None,
            'Seconds since process start', 'gauge')

    with monitor_data['lock']:
        stats = dict(monitor_data['stats'])
        protocols = dict(monitor_data['protocols'])
        devices = len(monitor_data['devices'])
        connections = len(monitor_data['connections'])
        alerts = list(monitor_data['alerts'])
        leaks = len(monitor_data['secret_leaks'])
        uptime = max((monitor_data['stats']['start_time'] and
                      (time.time() - monitor_data['stats']['start_time'].timestamp())), 1)

    _metric(lines, 'netmon_packets_total', stats.get('total_packets', 0), None, 'Captured packets', 'counter')
    _metric(lines, 'netmon_bytes_total', stats.get('total_bytes', 0), None, 'Captured bytes', 'counter')
    _metric(lines, 'netmon_errors_total', stats.get('errors', 0), None, 'Packet decode errors', 'counter')
    _metric(lines, 'netmon_secret_leaks_total', stats.get('secret_leaks', leaks), None,
            'Cleartext credential/secret exposure findings', 'counter')
    _metric(lines, 'netmon_devices', devices, None, 'Devices observed', 'gauge')
    _metric(lines, 'netmon_connections', connections, None, 'Tracked IP conversations', 'gauge')
    _metric(lines, 'netmon_packets_per_second', round(stats.get('total_packets', 0) / uptime, 3), None,
            'Average packets per second', 'gauge')

    lines.append('# HELP netmon_packets_by_protocol_total Captured packets by protocol')
    lines.append('# TYPE netmon_packets_by_protocol_total counter')
    for proto, count in sorted(protocols.items()):
        lines.append(f'netmon_packets_by_protocol_total{{protocol="{_esc(proto)}"}} {count}')

    sev_counts = defaultdict(int)
    for alert in alerts:
        sev_counts[str(alert.get('severity', 'medium')).lower()] += 1
    lines.append('# HELP netmon_alerts_in_buffer Alerts currently held in memory by severity')
    lines.append('# TYPE netmon_alerts_in_buffer gauge')
    for sev, count in sorted(sev_counts.items()):
        lines.append(f'netmon_alerts_in_buffer{{severity="{_esc(sev)}"}} {count}')

    if engine is not None:
        est = engine.stats
        _metric(lines, 'netmon_detections_evaluated_total', est.get('evaluated', 0), None,
                'Packets evaluated by the detection engine', 'counter')
        _metric(lines, 'netmon_detection_events_total', est.get('events', 0), None,
                'Normalized detection events produced', 'counter')
        _metric(lines, 'netmon_alerts_raised_total', est.get('alerts', 0), None,
                'Alerts raised by detection rules', 'counter')
        _metric(lines, 'netmon_alerts_suppressed_total', est.get('suppressed', 0), None,
                'Alerts suppressed by operator rules', 'counter')
        _metric(lines, 'netmon_alerts_allowlisted_total', est.get('allowlisted', 0), None,
                'Alerts skipped by trusted-asset allowlists', 'counter')
        lines.append('# HELP netmon_rule_hits_total Alerts raised per detection rule')
        lines.append('# TYPE netmon_rule_hits_total counter')
        for rule_id, count in sorted(dict(est.get('rule_hits', {})).items()):
            lines.append(f'netmon_rule_hits_total{{rule_id="{_esc(rule_id)}"}} {count}')

    if jobs is not None:
        try:
            job_list = jobs.list()
            job_counts = defaultdict(int)
            for job in job_list:
                job_counts[job.get('status', 'unknown')] += 1
            lines.append('# HELP netmon_pcap_jobs PCAP analysis jobs by status')
            lines.append('# TYPE netmon_pcap_jobs gauge')
            for status, count in sorted(job_counts.items()):
                lines.append(f'netmon_pcap_jobs{{status="{_esc(status)}"}} {count}')
        except Exception:
            pass

    if notifier is not None:
        lines.append('# HELP netmon_notifications_total Notification delivery outcomes')
        lines.append('# TYPE netmon_notifications_total counter')
        for key in ('queued', 'sent', 'failed', 'filtered', 'dropped'):
            lines.append(f'netmon_notifications_total{{outcome="{key}"}} {notifier.stats.get(key, 0)}')

    if ai is not None and hasattr(ai, 'stats'):
        lines.append('# HELP netmon_llm_calls_total LLM calls by outcome')
        lines.append('# TYPE netmon_llm_calls_total counter')
        for key, val in sorted(ai.stats.items()):
            lines.append(f'netmon_llm_calls_total{{outcome="{_esc(key)}"}} {val}')

    with _lock:
        requests = dict(_web_requests)
    lines.append('# HELP netmon_http_requests_total Dashboard HTTP requests')
    lines.append('# TYPE netmon_http_requests_total counter')
    for (method, endpoint, status), count in sorted(requests.items()):
        lines.append(
            f'netmon_http_requests_total{{method="{_esc(method)}",endpoint="{_esc(endpoint)}",'
            f'code="{_esc(status)}"}} {count}')
    return '\n'.join(lines) + '\n'
