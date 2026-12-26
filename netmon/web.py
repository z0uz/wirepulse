"""Flask dashboard and JSON API"""
import hmac
import io
import json
import os
import queue
import secrets
import shutil
import tempfile
import time
import uuid
from datetime import datetime
from urllib.parse import quote

import threading

from flask import Flask, Response, g, has_request_context, jsonify, redirect, render_template, request, send_file, stream_with_context
from scapy.all import IP, IPv6, TCP, UDP, wrpcap

from netmon import (__version__, alerts, allowlist, audit_log, auth, baseline, capture, carver, cases, config,
                    detections, diagnostics, dissect, display_filter, ebpf_probe, enrich, eta, events, fleet,
                    flight_recorder, incident, ingest, metrics, notify, oidc, pcap_analyzer, pcap_diff, proc_attrib,
                    proxy, respond, roles, rule_import, storage_backends, store, threat_feeds, workbench)
from netmon.ai import ai_analyzer
from netmon.jobs import JobManager
from netmon.llm import LLMError
from netmon.rules import RuleSet, validate_rule_dict
from netmon.secrets_audit import (REDACTED_PAYLOAD_NOTICE, compute_hygiene_posture, scan_packet_for_leaks)
from netmon.tshark_limit import run_tshark
from netmon.state import monitor_data

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = config.PCAP_MAX_UPLOAD_MB * 1024 * 1024
app.config['JSON_SORT_KEYS'] = False

AUTH = {
    'user': config.USERNAME,
    'password': config.PASSWORD or ('********' if config.PASSWORD_HASH else None),
    'password_hash': config.PASSWORD_HASH or None,
    'hashed': bool(config.PASSWORD_HASH and not config.PASSWORD),
}
LOOPBACK_HOSTS = {'localhost', '127.0.0.1', '::1', '[::1]'}
PUBLIC_PATHS = {'/login', '/logout', '/healthz', '/auth/oidc/login', '/auth/oidc/callback', '/api/fleet/heartbeat'}
_jobs = None
_custom_rules_lock = threading.Lock()
_decode_cache = {}
_decode_cache_lock = threading.Lock()
_tree_cache = {}
_tree_cache_lock = threading.Lock()
_objects_cache = {}
_objects_cache_lock = threading.Lock()
MAX_OBJECTS_CACHE_BYTES = 64 * 1024 * 1024  # cap reconstructed object cache at 64 MB
_runtime_keylog_path = {'path': config.TLS_KEYLOG_FILE or ''}
PACKET_DETAIL_FIELDS = ('layers', 'raw_hex', 'raw_frame_len')


def _active_keylog_path():
    p = _runtime_keylog_path.get('path') or config.TLS_KEYLOG_FILE or ''
    return p if (p and os.path.isfile(p)) else None


def _public_packet(pkt):
    """Packet dict for list/polling endpoints (omit verbose detail-only fields).

    Viewer/demo roles never receive raw payload/hex content, even though list
    endpoints remain available for sanitized telemetry.
    """
    out = {k: v for k, v in pkt.items() if k not in PACKET_DETAIL_FIELDS}
    if has_request_context():
        perms = g.get('auth_permissions')
        if perms is None:
            perms = roles.permissions_for_role(g.get('auth_role', 'admin'))
        if _is_demo_mode() or 'raw:read' not in perms:
            out.pop('payload', None)
            out.pop('hex_dump', None)
    out['color_rule'] = display_filter.classify_packet_color(pkt)
    return out


def _raw_packets_by_id(ids=None):
    """Map packet id -> original Scapy packet for the raw packet ring buffer."""
    with monitor_data['lock']:
        raw_ids = list(monitor_data['raw_packet_ids'])
        raw_pkts = list(monitor_data['raw_packets'])
    wanted = set(ids) if ids is not None else None
    return {pid: pkt for pid, pkt in zip(raw_ids, raw_pkts) if wanted is None or pid in wanted}


def _find_packet_info(packet_id):
    with monitor_data['lock']:
        for pkt in monitor_data['packets']:
            if pkt.get('id') == packet_id:
                out = dict(pkt)
                detail = monitor_data.get('packet_details', {}).get(packet_id)
                break
        else:
            return None
    if detail:
        out.update(detail)
        return out
    # Older packets may have fallen out of the small detail cache while still
    # being present in the raw ring. Rebuild frame metadata for deep inspection.
    if not out.get('frame_redacted') and not out.get('payload_redacted'):
        raw_pkt = _raw_packets_by_id({packet_id}).get(packet_id)
        if raw_pkt is not None:
            try:
                raw = bytes(raw_pkt)
                out['raw_hex'] = raw[:65535].hex()
                out['raw_frame_len'] = len(raw)
                monitor = capture.capture_state.get('monitor')
                if monitor is not None:
                    out['layers'] = monitor._serialize_layers(raw_pkt)
            except Exception:
                pass
    return out


def _layers_as_text(pkt_info):
    lines = [f'Packet #{pkt_info.get("id")} — {pkt_info.get("size", 0)} bytes on wire',
             f'Protocol: {pkt_info.get("protocol", "?")}   Time: {pkt_info.get("full_timestamp", "")}', '']
    for layer in pkt_info.get('layers') or []:
        lines.append(f'{layer.get("name", "Layer")} ({layer.get("class", "")})')
        for field in layer.get('fields') or []:
            lines.append(f'    {field.get("name")}: {field.get("value")}')
        lines.append('')
    if pkt_info.get('raw_hex'):
        raw = bytes.fromhex(pkt_info['raw_hex'])
        lines.append('Frame hex:')
        lines.extend(pcap_analyzer.hexdump(raw, 0, '  ').splitlines())
    return '\n'.join(lines)


def _json_body():
    """Return the request JSON object, or {} for malformed/non-object bodies."""
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) else {}


def _int_value(value, default, minimum=None, maximum=None):
    try:
        number = int(value)
    except (TypeError, ValueError):
        number = default
    if minimum is not None:
        number = max(minimum, number)
    if maximum is not None:
        number = min(maximum, number)
    return number

CSP = ("default-src 'self'; script-src 'self'; script-src-elem 'self'; script-src-attr 'unsafe-inline'; "
       "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self' data:; "
       "frame-ancestors 'none'; frame-src 'none'; object-src 'none'; worker-src 'self'; manifest-src 'self'; "
       "base-uri 'self'; form-action 'self'")


def jobs():
    global _jobs
    if _jobs is None:
        _jobs = JobManager()
    return _jobs


def configure_auth(host, password=None, no_auth=False):
    """Decide whether the dashboard needs a password. Returns the password in use (or None).

    A plaintext password is hashed in memory for session login verification while remaining
    available for HTTP Basic API compatibility. ``NETMON_PASSWORD_HASH`` may be used instead of
    a plaintext password; in that case the returned value is a placeholder.
    """
    pw = password or config.PASSWORD
    hash_only = config.PASSWORD_HASH if (not pw and config.PASSWORD_HASH and not (no_auth or config.NO_AUTH)) else None
    if not pw and not hash_only and not no_auth and not config.NO_AUTH and host not in LOOPBACK_HOSTS:
        pw = secrets.token_urlsafe(12)
    if (no_auth or config.NO_AUTH) and not password:
        AUTH.update(password=None, password_hash=None, hashed=False)
        return None
    if pw:
        AUTH.update(password=pw, password_hash=auth.hash_password(pw), hashed=False)
        return pw
    if hash_only:
        AUTH.update(password='********', password_hash=hash_only, hashed=True)
        return AUTH['password']
    AUTH.update(password=None, password_hash=None, hashed=False)
    return None


def _auth_required():
    if _is_demo_mode():
        return False
    return bool(AUTH.get('password'))


def _is_demo_mode():
    return str(os.environ.get('NETMON_DEMO_MODE', '')).strip().lower() in ('1', 'true', 'yes', 'on')


def _verify_credentials(username, password):
    if not AUTH.get('password'):
        return False
    user_ok = hmac.compare_digest(str(username or '').encode('utf-8'), str(AUTH['user']).encode('utf-8'))
    pass_ok = auth.verify_password(
        password or '',
        plain=None if AUTH.get('hashed') else AUTH.get('password'),
        hashed=AUTH.get('password_hash'))
    return bool(user_ok and pass_ok)


def _safe_next(url):
    if not url or not isinstance(url, str):
        return '/'
    if not url.startswith('/') or url.startswith('//') or '\\' in url:
        return '/'
    return url


def _normalize_host(value):
    host = str(value or '').strip().lower().rstrip('.')
    if host.startswith('[') and ']' in host:
        host = host[1:host.index(']')]
    elif host.count(':') == 1:
        host = host.split(':', 1)[0]
    return host


def _host_matches(host, allowed):
    allowed = str(allowed or '').strip().lower().rstrip('.')
    if allowed.startswith('[') and allowed.endswith(']'):
        allowed = allowed[1:-1]
    if allowed.startswith('*.'):
        suffix = allowed[1:]
        return host.endswith(suffix) and len(host) > len(suffix)
    return host == allowed


def _host_allowed():
    """Enforce NETMON_ALLOWED_HOSTS and fail closed for production without one."""
    hosts = config.ALLOWED_HOSTS
    host = _normalize_host(request.host)
    if not hosts:
        return not config.PRODUCTION
    if any(_host_matches(host, allowed) for allowed in hosts):
        return True
    # Local container/load-balancer health checks use a loopback Host and peer.
    if (_normalize_host(request.remote_addr) in ('127.0.0.1', '::1', 'localhost')
            or str(request.remote_addr or '').startswith('127.')):
        return host in ('127.0.0.1', '::1', 'localhost')
    return False


def _authenticate_request():
    """Return (ok, method, csrf_token, role, user, permissions) for the request identity."""
    a = request.authorization
    if a and (a.type or '').lower() == 'basic' and _verify_credentials(a.username, a.password):
        return True, 'basic', '', 'admin', str(AUTH.get('user') or a.username or 'admin'), roles.ALL_PERMISSIONS
    token = ''
    header = request.headers.get('Authorization', '')
    if header.lower().startswith('bearer '):
        token = header[7:].strip()
    if not token:
        token = (request.headers.get('X-API-Key') or '').strip()
    if token:
        record = auth.verify_api_token(token)
        if record:
            role = str(record.get('role') or 'admin').lower()
            if role not in auth.VALID_ROLES:
                role = 'viewer'
            scopes = record.get('scopes')
            if isinstance(scopes, str):
                scopes = [part.strip() for part in scopes.split(',') if part.strip()]
            elif scopes is not None and not isinstance(scopes, (list, tuple, set)):
                scopes = None
            perms = roles.resolve_permissions(role, scopes)
            user = str(record.get('label') or record.get('id') or 'token')
            return True, 'token', '', role, user, perms
    session = auth.verify_session(request.cookies.get(auth.SESSION_COOKIE))
    if session and session.get('u'):
        role = str(session.get('role') or 'admin').lower()
        if role not in auth.VALID_ROLES:
            role = 'viewer'
        return True, 'session', session.get('csrf', ''), role, str(session.get('u')), roles.permissions_for_role(role)
    return False, '', '', '', '', frozenset()


def _csrf_from_request():
    provided = request.headers.get(auth.CSRF_HEADER) or request.headers.get('X-CSRFToken') or ''
    if not provided and request.form:
        provided = request.form.get('csrf_token') or ''
    if not provided and request.is_json:
        body = request.get_json(silent=True)
        if isinstance(body, dict):
            provided = body.get('csrf_token') or ''
    return provided


_UPLOAD_PATHS = ('/api/pcap/analyze', '/api/workbench/open', '/api/tls/keylog')
_MAX_NON_UPLOAD_BYTES = 2 * 1024 * 1024  # 2 MB cap on non-PCAP-upload endpoints


def _is_privileged_raw_path(path):
    """True for endpoints returning raw PCAP frames, payloads, decrypted trees, or host secrets."""
    if path == '/api/export.pcap' or path == '/api/processes' or path.startswith('/api/tls/keylog'):
        return True
    if path.startswith('/api/recorder/snapshots/') and path.endswith('/download'):
        return True
    if path.startswith('/api/diagnostics/objects/') and path.endswith('/download'):
        return True
    # Raw packet detail, deep decode, protocol tree, follow-stream and workbench payloads/trees
    if path.startswith('/api/packet/') or path == '/api/stream':
        return True
    if path == '/api/packets/search':
        return True
    if path.startswith('/api/workbench/'):
        return True
    # Case/audit metadata is admin-only too (contains analyst notes, IOCs, actor/IP trails)
    if path == '/api/audit-log' or path.startswith('/api/audit-log/'):
        return True
    if path == '/api/cases' or path.startswith('/api/cases/'):
        return True
    return False


@app.before_request
def _check_access():
    # Resolve real client IP/scheme from trusted reverse proxies before any
    # Host, HTTPS, throttling, audit or access-control decision.
    proxy.apply_forwarded_headers()
    g.auth_via = 'none'
    g.csrf = ''
    g.auth_role = 'viewer' if _is_demo_mode() else 'admin'
    g.auth_permissions = roles.permissions_for_role(g.auth_role)
    g.auth_user = 'demo' if _is_demo_mode() else 'local'
    path = request.path
    if not _host_allowed():
        if path.startswith('/api/'):
            return jsonify({'error': 'invalid Host header'}), 400
        return Response('Invalid Host header\n', 400, content_type='text/plain')
    if config.REQUIRE_HTTPS and path != '/healthz' and not request.is_secure:
        if request.method in ('GET', 'HEAD'):
            target = 'https://' + request.host + (request.full_path if request.query_string else request.path)
            return redirect(target, code=308)
        if path.startswith('/api/'):
            return jsonify({'error': 'HTTPS required'}), 403
        return Response('HTTPS required\n', 403, content_type='text/plain')
    # Per-route body size guard (prevents 500 MB DoS on /login, /api/fleet/heartbeat, and JSON APIs)
    if request.content_length and request.content_length > _MAX_NON_UPLOAD_BYTES:
        if not any(path.startswith(p) for p in _UPLOAD_PATHS):
            return jsonify({'error': 'request body too large'}), 413
    if _is_demo_mode():
        if request.method not in ('GET', 'HEAD', 'OPTIONS'):
            return jsonify({'error': 'read-only demo mode'}), 403
        if _is_privileged_raw_path(path):
            return jsonify({'error': 'raw capture/evidence download restricted in public demo mode'}), 403
    # Cross-origin state-changing requests are always blocked (even in no-password mode).
    # Browsers send `Origin: null` for form submissions under a strict Referrer-Policy
    # (e.g. no-referrer) or from opaque origins; that carries no cross-origin signal, so it
    # is allowed through here and is still protected by the CSRF-token check below.
    if request.method not in ('GET', 'HEAD', 'OPTIONS'):
        origin = request.headers.get('Origin')
        if origin and origin != 'null' and origin.split('://', 1)[-1] != request.host:
            return jsonify({'error': 'cross-origin request blocked'}), 403
    if path.startswith('/static/') and request.method in ('GET', 'HEAD'):
        return None
    if path in PUBLIC_PATHS:
        return None
    if path == '/metrics' and config.METRICS_PUBLIC:
        return None
    if _auth_required():
        ok, via, csrf, role, user, perms = _authenticate_request()
        if not ok:
            if path.startswith('/api/') or path in ('/metrics', '/api'):
                return Response(json.dumps({'error': 'authentication required'}) + '\n', 401,
                                {'Content-Type': 'application/json', 'WWW-Authenticate': 'Basic realm="netmon"'})
            nxt = request.full_path if request.query_string else path
            return redirect('/login?next=' + quote(nxt))
        g.auth_via = via
        g.csrf = csrf
        g.auth_role = role
        g.auth_user = user
        g.auth_permissions = perms
        if via == 'session' and request.method not in ('GET', 'HEAD', 'OPTIONS'):
            if not auth.csrf_matches(csrf, _csrf_from_request()):
                return jsonify({'error': 'invalid or missing CSRF token'}), 403
    elif request.host.rsplit(':', 1)[0] not in LOOPBACK_HOSTS:
        # No password: only answer to localhost names (blocks DNS-rebinding from web pages)
        return Response('Dashboard has no password; set NETMON_PASSWORD to allow remote access\n', 403)
    required = roles.required_permissions(request.endpoint, request.method)
    if required is not None and not required.issubset(g.get('auth_permissions') or frozenset()):
        if path.startswith('/api/') or request.is_json:
            return jsonify({'error': 'insufficient permissions', 'required': sorted(required)}), 403
        return Response('Forbidden: insufficient permissions\n', 403, content_type='text/plain')
    return None


@app.after_request
def _security_headers(resp):
    resp.headers.pop('Server', None)
    resp.headers.pop('X-Powered-By', None)
    resp.headers.setdefault('X-Content-Type-Options', 'nosniff')
    resp.headers.setdefault('X-Frame-Options', 'DENY')
    resp.headers.setdefault('Referrer-Policy', 'same-origin')
    resp.headers.setdefault('Content-Security-Policy', CSP)
    resp.headers.setdefault('Cross-Origin-Opener-Policy', 'same-origin')
    resp.headers.setdefault('Cross-Origin-Resource-Policy', 'same-origin')
    resp.headers.setdefault('X-Permitted-Cross-Domain-Policies', 'none')
    resp.headers.setdefault('Permissions-Policy', 'geolocation=(), microphone=(), camera=(), payment=()')
    if request.is_secure:
        resp.headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    if resp.mimetype != 'text/event-stream':
        resp.headers.setdefault('Cache-Control', 'no-store')
    try:
        metrics.observe_request(request.method, request.endpoint or 'static', resp.status_code)
    except Exception:
        pass
    return resp


# ------------------------------------------------------------------ auth / session pages
@app.route('/login', methods=['GET', 'POST'])
def login():
    if not _auth_required():
        return redirect('/')
    next_url = _safe_next(request.values.get('next') or '/')
    if request.method == 'POST':
        ip = request.remote_addr or 'unknown'
        retry = auth.login_throttle.retry_after(ip)
        if retry:
            message = f'Too many failed attempts. Try again in {retry} seconds.'
            if request.is_json:
                resp = jsonify({'error': message, 'retry_after': retry})
                resp.status_code = 429
            else:
                resp = Response(render_template('login.html', error=message, next=next_url, username=''), 429)
            resp.headers['Retry-After'] = str(retry)
            return resp
        body = request.get_json(silent=True) if request.is_json else None
        if isinstance(body, dict):
            username, password = body.get('username'), body.get('password')
        else:
            username, password = request.form.get('username'), request.form.get('password')
        if _verify_credentials(username, password):
            auth.login_throttle.reset(ip)
            token = auth.create_session(AUTH['user'], role='admin')
            session = auth.verify_session(token) or {}
            if request.is_json:
                resp = jsonify({'ok': True, 'user': AUTH['user'], 'role': 'admin',
                                'csrf_token': session.get('csrf', '')})
            else:
                resp = redirect(next_url)
            resp.set_cookie(auth.SESSION_COOKIE, token, max_age=config.SESSION_HOURS * 3600, httponly=True,
                            samesite='Lax', secure=request.is_secure or config.REQUIRE_HTTPS, path='/')
            return resp
        auth.login_throttle.record_failure(ip)
        message = 'Invalid username or password.'
        if request.is_json:
            return jsonify({'error': message}), 401
        return render_template('login.html', error=message, next=next_url, username=username or ''), 401
    return render_template('login.html', error='', next=next_url, username='')


@app.route('/logout', methods=['GET', 'POST'])
@app.route('/api/logout', methods=['POST'])
def logout():
    if request.path.startswith('/api/') or request.is_json or 'application/json' in (request.headers.get('Accept') or ''):
        resp = jsonify({'ok': True})
    else:
        resp = redirect('/login')
    resp.delete_cookie(auth.SESSION_COOKIE, path='/')
    return resp


@app.route('/api/session')
def api_session():
    via = getattr(g, 'auth_via', 'none')
    required = _auth_required()
    return jsonify({
        'auth_required': required,
        'authenticated': (not required) or via != 'none',
        'user': getattr(g, 'auth_user', '') if required else '',
        'role': getattr(g, 'auth_role', 'admin'),
        'permissions': sorted(getattr(g, 'auth_permissions', frozenset())),
        'via': via,
        'csrf_token': getattr(g, 'csrf', ''),
        'hashed_password': bool(AUTH.get('hashed')),
        'version': __version__,
    })


# ------------------------------------------------------------------ core pages
@app.route('/')
def index():
    """Serve the dashboard"""
    return render_template('advanced_dashboard.html', version=__version__)


@app.route('/healthz')
def healthz():
    with monitor_data['lock']:
        start = monitor_data['stats'].get('start_time')
        uptime = (datetime.now() - start).total_seconds() if isinstance(start, datetime) else 0
        packets = monitor_data['stats']['total_packets']
        errors = monitor_data['stats']['errors']
    return jsonify({'status': 'ok', 'version': __version__, 'packets': packets, 'errors': errors,
                    'paused': capture.is_paused(), 'uptime_seconds': round(uptime, 1)})


@app.route('/metrics')
def prometheus_metrics():
    text = metrics.render(engine=detections.get_active_engine(), jobs=_jobs,
                          notifier=notify.get_notifier(), ai=ai_analyzer)
    return Response(text, mimetype='text/plain; version=0.0.4; charset=utf-8')


@app.route('/api/ai-analysis')
def get_ai_analysis():
    """API endpoint for AI analysis"""
    # Snapshot under the lock, then call the (slow) model without holding it
    snapshot = None
    with monitor_data['lock']:
        if ai_analyzer.should_analyze():
            ai_analyzer.last_analysis_time = datetime.now()
            snapshot = {
                'stats': dict(monitor_data['stats']),
                'devices': dict(monitor_data['devices']),
                'alerts': list(monitor_data['alerts']),
            }
    if snapshot is not None:
        analysis = ai_analyzer.analyze_traffic(snapshot)
        with monitor_data['lock']:
            monitor_data['ai_analysis'] = {
                **analysis,
                'last_update': datetime.now().isoformat()
            }
    with monitor_data['lock']:
        out = dict(monitor_data['ai_analysis'])
        out['paused'] = bool(ai_analyzer.paused)
        return jsonify(out)


@app.route('/api/packet/<int:packet_id>')
def get_packet_details(packet_id):
    """API endpoint for individual packet details (includes bounded detail cache)."""
    pkt = _find_packet_info(packet_id)
    if pkt is None:
        return jsonify({'error': 'Packet not found'}), 404
    return jsonify(pkt)


@app.route('/api/packet/<int:packet_id>/decode')
def decode_packet(packet_id):
    """Deep Wireshark-style dissection of a buffered packet (tshark when installed)."""
    pkt_info = _find_packet_info(packet_id)
    if pkt_info is None:
        return jsonify({'error': 'Packet not found'}), 404
    if pkt_info.get('frame_redacted') or pkt_info.get('payload_redacted') or not pkt_info.get('raw_hex'):
        return jsonify({
            'packet_id': packet_id,
            'engine': 'redacted',
            'redacted': True,
            'text': ('Raw frame withheld: cleartext credential material was detected in this packet. '
                     'Only sanitized metadata is shown — see the Secret Audit findings.'),
        })
    keylog = _active_keylog_path()
    cache_key = (packet_id, pkt_info.get('full_timestamp'), pkt_info.get('raw_frame_len'), keylog)
    with _decode_cache_lock:
        cached = _decode_cache.get(cache_key)
    if cached is not None:
        return jsonify(cached)
    text, engine = '', 'scapy'
    tshark = shutil.which('tshark')
    raw_pkt = _raw_packets_by_id({packet_id}).get(packet_id)
    if tshark and raw_pkt is not None:
        fd, tmp = tempfile.mkstemp(suffix='.pcap')
        os.close(fd)
        try:
            ctx = []
            if keylog:
                with monitor_data['lock']:
                    r_ids = list(monitor_data['raw_packet_ids'])
                    r_pkts = list(monitor_data['raw_packets'])
                ctx = dissect.flow_context_packets(r_ids, r_pkts, packet_id, raw_pkt)
            frames = ctx + [raw_pkt]
            wrpcap(tmp, frames)
            cmd = [tshark, '-n', '-r', tmp, '-V']
            if keylog:
                cmd.extend(['-o', f'tls.keylog_file:{keylog}'])
            if len(frames) > 1:
                cmd.extend(['-Y', f'frame.number == {len(frames)}'])
            res = run_tshark(cmd, capture_output=True, text=True,
                             errors='replace', timeout=20)
            if res.returncode == 0 and res.stdout.strip():
                text, engine = res.stdout, 'tshark'
        except Exception:
            pass
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    if not text:
        text, engine = _layers_as_text(pkt_info), 'scapy'
    payload = {'packet_id': packet_id, 'engine': engine, 'text': text, 'redacted': False}
    with _decode_cache_lock:
        if len(_decode_cache) > 128:
            _decode_cache.clear()
        _decode_cache[cache_key] = payload
    return jsonify(payload)


@app.route('/api/packet/<int:packet_id>/tree')
def packet_tree(packet_id):
    """Wireshark-style protocol tree with exact byte offsets for linked hex highlighting."""
    pkt_info = _find_packet_info(packet_id)
    if pkt_info is None:
        return jsonify({'error': 'Packet not found'}), 404
    keylog = _active_keylog_path()
    cache_key = (packet_id, pkt_info.get('full_timestamp'), pkt_info.get('raw_frame_len'), keylog)
    with _tree_cache_lock:
        cached = _tree_cache.get(cache_key)
    if cached is not None:
        return jsonify(cached)
    raw_pkt = _raw_packets_by_id({packet_id}).get(packet_id)
    ctx = []
    if keylog and raw_pkt is not None:
        with monitor_data['lock']:
            r_ids = list(monitor_data['raw_packet_ids'])
            r_pkts = list(monitor_data['raw_packets'])
        ctx = dissect.flow_context_packets(r_ids, r_pkts, packet_id, raw_pkt)
    payload = dissect.dissect_packet_tree(pkt_info, raw_pkt=raw_pkt, keylog_path=keylog, context_pkts=ctx)
    with _tree_cache_lock:
        if len(_tree_cache) > 256:
            _tree_cache.clear()
        _tree_cache[cache_key] = payload
    return jsonify(payload)


@app.route('/api/filter/fields')
def api_filter_fields():
    """Return Wireshark display filter field catalog for UI autocomplete."""
    prefix = (request.args.get('q') or '').strip().lower()
    fields = display_filter.FILTER_FIELDS
    if prefix:
        fields = [f for f in fields if prefix in f['name'].lower() or prefix in f['description'].lower()]
    return jsonify({'fields': fields, 'tshark': bool(shutil.which('tshark'))})


@app.route('/api/filter/validate')
def api_filter_validate():
    """Validate a Wireshark display filter expression without running a full search."""
    expr = (request.args.get('expr') or request.args.get('filter') or '').strip()
    return jsonify(display_filter.validate_filter(expr))


@app.route('/api/coloring-rules')
def api_coloring_rules():
    """Return Wireshark-style packet coloring rules."""
    return jsonify({'rules': display_filter.DEFAULT_COLOR_RULES})


# ------------------------------------------------------------------ Phase 2: TLS keylog & deep diagnostics
_KEYLOG_LABELS = ('CLIENT_RANDOM', 'CLIENT_HANDSHAKE_TRAFFIC_SECRET', 'SERVER_HANDSHAKE_TRAFFIC_SECRET',
                  'CLIENT_TRAFFIC_SECRET_0', 'SERVER_TRAFFIC_SECRET_0', 'EXPORTER_SECRET', 'EARLY_EXPORTER_SECRET')


@app.route('/api/tls/keylog', methods=['GET', 'POST', 'DELETE'])
def api_tls_keylog():
    """Manage SSLKEYLOGFILE for TLS decryption in tshark dissection & display filters."""
    if request.method in ('GET', 'HEAD'):
        path = _active_keylog_path()
        entries = 0
        if path:
            try:
                with open(path, encoding='utf-8', errors='ignore') as fh:
                    entries = sum(1 for ln in fh if ln.strip() and not ln.lstrip().startswith('#'))
            except OSError:
                entries = 0
        return jsonify({
            'active': bool(path),
            'entries': entries,
            'tshark_available': bool(shutil.which('tshark')),
            'source': 'uploaded' if (_runtime_keylog_path.get('path') and path == _runtime_keylog_path.get('path')) else ('config' if path else 'none'),
        })

    if request.method == 'DELETE':
        old = _runtime_keylog_path.get('path')
        _runtime_keylog_path['path'] = ''
        if old and old != config.TLS_KEYLOG_FILE and os.path.isfile(old):
            try:
                os.unlink(old)
            except OSError:
                pass
        with _decode_cache_lock:
            _decode_cache.clear()
        with _tree_cache_lock:
            _tree_cache.clear()
        return jsonify({'active': False, 'entries': 0})

    # POST: accept multipart file or JSON/raw text
    raw_text = ''
    if 'file' in request.files:
        raw_text = request.files['file'].read(2 * 1024 * 1024).decode('utf-8', errors='ignore')
    else:
        body = _json_body()
        raw_text = body.get('content') or request.get_data(as_text=True) or ''
    valid_lines = []
    for ln in raw_text.splitlines():
        s = ln.strip()
        if not s or s.startswith('#'):
            continue
        parts = s.split()
        if len(parts) == 3 and parts[0] in _KEYLOG_LABELS:
            valid_lines.append(s)
    if not valid_lines:
        return jsonify({'error': 'no valid SSLKEYLOGFILE entries found (expected CLIENT_RANDOM / *_TRAFFIC_SECRET lines)'}), 400
    os.makedirs(config.DATA_DIR, exist_ok=True)
    target = os.path.join(config.DATA_DIR, 'sslkeylog.log')
    with open(target, 'w', encoding='utf-8') as fh:
        fh.write('\n'.join(valid_lines) + '\n')
    try:
        os.chmod(target, 0o600)
    except OSError:
        pass
    _runtime_keylog_path['path'] = target
    with _decode_cache_lock:
        _decode_cache.clear()
    with _tree_cache_lock:
        _tree_cache.clear()
    return jsonify({'active': True, 'entries': len(valid_lines), 'tshark_available': bool(shutil.which('tshark'))})


@app.route('/api/diagnostics/expert')
def api_diagnostics_expert():
    """TCP Expert Info: retransmissions, dup ACKs, out-of-order, zero-window, RSTs, handshake RTT, HTTP/DNS errors."""
    with monitor_data['lock']:
        raw_ids = list(monitor_data['raw_packet_ids'])
        raw_pkts = list(monitor_data['raw_packets'])
        pkts = list(monitor_data['packets'])
    return jsonify(diagnostics.analyze_expert_info(raw_ids, raw_pkts, pkts))


@app.route('/api/diagnostics/objects')
def api_diagnostics_objects():
    """List reconstructed HTTP/FTP objects (Wireshark Export Objects) with SHA-256 hashes."""
    with monitor_data['lock']:
        raw_ids = list(monitor_data['raw_packet_ids'])
        raw_pkts = list(monitor_data['raw_packets'])
    metas, blobs = diagnostics.extract_objects(raw_ids, raw_pkts)
    cached = {}
    total_bytes = 0
    for meta in metas:
        blob = blobs.get(meta.get('id'))
        if not blob:
            meta['cached'] = False
            continue
        blob_size = len(blob[2])
        if total_bytes + blob_size > MAX_OBJECTS_CACHE_BYTES:
            meta['cached'] = False
            continue
        cached[meta['id']] = blob
        total_bytes += blob_size
        meta['cached'] = True
    with _objects_cache_lock:
        _objects_cache.clear()
        _objects_cache.update(cached)
    return jsonify({'objects': metas, 'total': len(metas), 'cached_bytes': total_bytes,
                    'cache_limit_bytes': MAX_OBJECTS_CACHE_BYTES})


@app.route('/api/diagnostics/objects/<obj_id>/download')
def api_diagnostics_object_download(obj_id):
    """Download a reconstructed object by ID."""
    with _objects_cache_lock:
        item = _objects_cache.get(obj_id)
    if item is None:
        return jsonify({'error': 'Object not found (refresh object list first)'}), 404
    filename, ctype, data = item
    safe_name = ''.join(c if c.isalnum() or c in '._-' else '_' for c in (filename or 'object.bin'))[:120] or 'object.bin'
    resp = Response(data, mimetype='application/octet-stream')
    resp.headers['Content-Disposition'] = f'attachment; filename="{safe_name}"'
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    return resp


@app.route('/api/diagnostics/hierarchy')
def api_diagnostics_hierarchy():
    """Live Protocol Hierarchy Statistics (Wireshark Statistics -> Protocol Hierarchy)."""
    with monitor_data['lock']:
        pkts = list(monitor_data['packets'])
    return jsonify(diagnostics.build_protocol_hierarchy(pkts))


@app.route('/api/diagnostics/io-graph', methods=['GET', 'POST'])
def api_diagnostics_io_graph():
    """Multi-series Wireshark IO Graph over time buckets."""
    body = _json_body() if request.method == 'POST' else {}
    bucket_sec = body.get('bucket_sec') or request.args.get('bucket_sec', 1.0, type=float)
    series_specs = body.get('series') if isinstance(body.get('series'), list) else None
    with monitor_data['lock']:
        pkts = list(monitor_data['packets'])
    raw_by_id = _raw_packets_by_id({p.get('id') for p in pkts})
    return jsonify(diagnostics.build_io_graph(
        pkts, raw_by_id, series_specs=series_specs, bucket_sec=bucket_sec, keylog_path=_active_keylog_path()))


@app.route('/api/diagnostics/flow-diagram')
def api_diagnostics_flow_diagram():
    """Wireshark-style Sequence / Ladder Flow Diagram."""
    limit = _int_value(request.args.get('limit'), 80, minimum=1, maximum=300)
    filter_expr = (request.args.get('filter') or '').strip()
    with monitor_data['lock']:
        pkts = list(monitor_data['packets'])
    if filter_expr:
        raw_by_id = _raw_packets_by_id({p.get('id') for p in pkts})
        try:
            pkts, _eng = display_filter.filter_packets(pkts, raw_by_id, filter_expr, keylog_path=_active_keylog_path())
        except display_filter.FilterError as exc:
            return jsonify({'error': f'invalid display filter: {exc}'}), 400
    return jsonify(diagnostics.build_flow_diagram(pkts, limit=limit))


# ------------------------------------------------------------------ Phase 3: Interactive PCAP Workbench, AI Filter & Topology
@app.route('/api/workbench/sessions')
def api_workbench_sessions():
    return jsonify({'sessions': workbench.workbench_manager.list_sessions()})


@app.route('/api/workbench/open', methods=['POST'])
def api_workbench_open():
    """Open an uploaded .pcap/.pcapng file as an isolated interactive workbench session."""
    if 'file' not in request.files:
        return jsonify({'error': 'missing file upload'}), 400
    up = request.files['file']
    name = os.path.basename(up.filename or 'capture.pcap')
    if not name.lower().endswith(('.pcap', '.pcapng', '.cap')):
        return jsonify({'error': 'file must be .pcap, .pcapng, or .cap'}), 400
    os.makedirs(config.REPORT_DIR, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix='wb_', suffix=os.path.splitext(name)[1], dir=config.REPORT_DIR)
    os.close(fd)
    try:
        up.save(tmp_path)
        sess = workbench.workbench_manager.open_file(name, tmp_path)
    except Exception as exc:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        return jsonify({'error': f'failed to read capture: {exc}'}), 400
    return jsonify({'session': sess.summary()}), 201


@app.route('/api/workbench/<sid>/packets')
def api_workbench_packets(sid):
    sess = workbench.workbench_manager.get(sid)
    if sess is None:
        return jsonify({'error': 'Workbench session not found'}), 404
    flt = (request.args.get('filter') or '').strip()
    q = (request.args.get('q') or '').strip()
    proto = (request.args.get('protocol') or '').strip()
    src = (request.args.get('src') or '').strip()
    dst = (request.args.get('dst') or '').strip()
    port = request.args.get('port', type=int)
    ts_from = request.args.get('ts_from', type=float)
    ts_to = request.args.get('ts_to', type=float)
    limit = _int_value(request.args.get('limit'), 500, minimum=1, maximum=2000)
    offset = _int_value(request.args.get('offset'), 0, minimum=0)
    try:
        data = sess.public_packets(filter_expr=flt, q=q, protocol=proto, src=src, dst=dst, port=port,
                                   ts_from=ts_from, ts_to=ts_to, limit=limit, offset=offset,
                                   keylog_path=_active_keylog_path())
    except display_filter.FilterError as exc:
        return jsonify({'error': f'invalid display filter: {exc}'}), 400
    data['session'] = sess.summary()
    return jsonify(data)


@app.route('/api/workbench/<sid>/packet/<int:pid>/tree')
def api_workbench_packet_tree(sid, pid):
    sess = workbench.workbench_manager.get(sid)
    if sess is None:
        return jsonify({'error': 'Workbench session not found'}), 404
    tree = sess.packet_tree(pid, keylog_path=_active_keylog_path())
    if tree is None:
        return jsonify({'error': 'Packet not found'}), 404
    return jsonify(tree)


@app.route('/api/workbench/<sid>/expert')
def api_workbench_expert(sid):
    sess = workbench.workbench_manager.get(sid)
    if sess is None:
        return jsonify({'error': 'Workbench session not found'}), 404
    return jsonify(sess.expert_info())


@app.route('/api/workbench/<sid>', methods=['DELETE'])
def api_workbench_delete(sid):
    if not workbench.workbench_manager.delete(sid):
        return jsonify({'error': 'Workbench session not found'}), 404
    return jsonify({'deleted': sid})


@app.route('/api/workbench/diff', methods=['POST'])
def api_workbench_diff():
    """Compare any two captures: 'live' or an uploaded Workbench session ID."""
    body = _json_body()
    left_id = str(body.get('left') or 'live').strip()
    right_id = str(body.get('right') or '').strip()
    if not right_id:
        return jsonify({'error': 'Select both a baseline (left) and comparison (right) capture'}), 400

    def _resolve(ref):
        if ref == 'live':
            with monitor_data['lock']:
                return list(monitor_data['packets']), 'Live Capture'
        sess = workbench.workbench_manager.get(ref)
        if sess is None:
            return None, None
        return list(sess.packets), sess.name

    left_pkts, left_label = _resolve(left_id)
    if left_pkts is None:
        return jsonify({'error': f'Baseline capture not found: {left_id}'}), 404
    right_pkts, right_label = _resolve(right_id)
    if right_pkts is None:
        return jsonify({'error': f'Comparison capture not found: {right_id}'}), 404

    return jsonify(pcap_diff.compare_captures(left_pkts, right_pkts, left_label=left_label, right_label=right_label))


@app.route('/api/timeline')
def api_timeline():
    """Time-Travel Scrubber buckets for live capture or an uploaded PCAP session."""
    sid = (request.args.get('session_id') or '').strip()
    buckets = _int_value(request.args.get('buckets'), 48, minimum=4, maximum=200)
    if sid:
        sess = workbench.workbench_manager.get(sid)
        if sess is None:
            return jsonify({'error': 'Workbench session not found'}), 404
        pkts = list(sess.packets)
    else:
        with monitor_data['lock']:
            pkts = list(monitor_data['packets'])
    return jsonify(pcap_diff.build_timeline_buckets(pkts, buckets=buckets))


@app.route('/api/processes')
def api_processes():
    """Host process & container network attribution summary (Linux /proc socket map)."""
    limit = _int_value(request.args.get('limit'), 50, minimum=1, maximum=200)
    with monitor_data['lock']:
        pkts = list(monitor_data['packets'])
    summary = proc_attrib.summarize_processes(pkts, limit=limit)
    summary['available'] = proc_attrib.default_attributor.available
    return jsonify(summary)


@app.route('/api/ai/filter', methods=['POST'])
def api_ai_filter():
    """Translate a natural-language query into a validated Wireshark display filter."""
    body = _json_body()
    prompt = (body.get('prompt') or body.get('q') or '').strip()
    if not prompt:
        return jsonify({'error': 'prompt is required'}), 400
    # Try configured LLM first when available; validate output before returning
    expr, note, engine = '', '', 'heuristic'
    try:
        st = ai_analyzer.status()
        if st.get('available'):
            sys_msg = ('Convert the user request into a single valid Wireshark display filter expression. '
                       'Reply ONLY with the raw display filter expression, no backticks or explanation.')
            raw = ai_analyzer.chat([
                {'role': 'system', 'content': sys_msg},
                {'role': 'user', 'content': prompt},
            ], temperature=0.0, max_tokens=120).strip().strip('`').splitlines()[0].strip()
            if raw and display_filter.validate_filter(raw).get('valid'):
                expr, note, engine = raw, f"Generated by {st.get('provider')}/{st.get('model')}", 'llm'
    except Exception:
        pass
    if not expr:
        expr, note = workbench.nl_to_display_filter_heuristic(prompt)
    val = display_filter.validate_filter(expr) if expr else {'valid': False, 'error': note}
    return jsonify({'filter': expr, 'valid': bool(val.get('valid')), 'note': note, 'engine': engine})


@app.route('/api/ai/explain-packet', methods=['POST'])
def api_ai_explain_packet():
    """Explain a captured packet (sanitized metadata only — never sends raw secrets to an LLM)."""
    body = _json_body()
    pid = _int_value(body.get('packet_id'), 0, minimum=0)
    sid = (body.get('session_id') or '').strip()
    pkt_info = None
    if sid:
        sess = workbench.workbench_manager.get(sid)
        if sess and 1 <= pid <= len(sess.packets):
            pkt_info = sess.packets[pid - 1]
    else:
        pkt_info = _find_packet_info(pid)
    if pkt_info is None:
        return jsonify({'error': 'Packet not found'}), 404

    explanation = workbench.explain_packet_deterministic(pkt_info)
    engine = 'builtin'
    try:
        st = ai_analyzer.status()
        if st.get('available'):
            det = pkt_info.get('details') if isinstance(pkt_info.get('details'), dict) else {}
            safe_meta = {
                'id': pkt_info.get('id'), 'protocol': pkt_info.get('protocol'), 'size': pkt_info.get('size'),
                'src_ip': pkt_info.get('src_ip'), 'dst_ip': pkt_info.get('dst_ip'),
                'src_port': pkt_info.get('src_port') or det.get('sport'),
                'dst_port': pkt_info.get('dst_port') or det.get('dport'),
                'tcp_flags': pkt_info.get('tcp_flags') or det.get('flags'),
                'dns_query': pkt_info.get('dns_query') or det.get('query') or det.get('dns_query'),
                'tls_sni': pkt_info.get('tls_sni') or det.get('sni'),
                'ja3': pkt_info.get('ja3') or det.get('ja3'),
                'ja4': pkt_info.get('ja4') or det.get('ja4'),
                'hassh': pkt_info.get('hassh') or det.get('hassh'),
                'os_guess': pkt_info.get('os_guess') or det.get('os_guess'),
                'details': pkt_info.get('details'), 'http_info': {
                    k: v for k, v in (pkt_info.get('http_info') or {}).items() if k != 'headers'
                } if pkt_info.get('http_info') else None,
                'frame_redacted': bool(pkt_info.get('frame_redacted')),
            }
            llm_out = ai_analyzer.chat([
                {'role': 'system', 'content': 'You are a concise network security analyst. Explain what this packet is doing, any security or performance implications, and recommended next checks in 3-5 clear sentences.'},
                {'role': 'user', 'content': json.dumps(safe_meta)},
            ], temperature=0.2, max_tokens=1500).strip()
            if llm_out:
                explanation = llm_out
                engine = f"{st.get('provider')}/{st.get('model')}"
    except Exception:
        pass
    return jsonify({'packet_id': pid, 'explanation': explanation, 'engine': engine})


@app.route('/api/topology')
def api_topology():
    """Return live Network Topology graph (nodes + edges with alert highlighting)."""
    with monitor_data['lock']:
        devices = dict(monitor_data['devices'])
        conns = dict(monitor_data['connections'])
        alrts = list(monitor_data['alerts'])
    return jsonify(workbench.build_topology(devices, conns, alrts))


@app.route('/api/packet/<int:packet_id>/stream')
def api_packet_stream_alias(packet_id):
    """Convenience route for the Packet Slide-Over Drawer's Follow TCP/UDP Stream tab."""
    with app.test_request_context(f'/api/stream?packet_id={packet_id}'):
        resp = follow_stream()
    if isinstance(resp, tuple):
        return resp
    data = resp.get_json(silent=True) or {}
    dirs = data.get('directions') or {}
    c2s = dirs.get('c2s') if isinstance(dirs.get('c2s'), dict) else {}
    s2c = dirs.get('s2c') if isinstance(dirs.get('s2c'), dict) else {}
    data.update({
        'client_to_server': c2s.get('text', ''),
        'server_to_client': s2c.get('text', ''),
        'c2s': c2s.get('text', ''),
        's2c': s2c.get('text', ''),
        'c2s_bytes': int(c2s.get('bytes') or 0),
        's2c_bytes': int(s2c.get('bytes') or 0),
    })
    return jsonify(data), resp.status_code


@app.route('/api/stream')
def follow_stream():
    """Follow a TCP/UDP conversation like Wireshark's Follow Stream (live or workbench session)."""
    packet_id = request.args.get('packet_id', type=int)
    session_id = (request.args.get('session_id') or '').strip()
    wb_sess = None
    if session_id:
        wb_sess = workbench.workbench_manager.get(session_id)
        if wb_sess is None:
            return jsonify({'error': 'Workbench session not found'}), 404
    client = (request.args.get('client') or '').strip()
    server = (request.args.get('server') or '').strip()
    cport = _int_value(request.args.get('cport'), 0)
    sport = _int_value(request.args.get('sport'), 0)
    proto = (request.args.get('proto') or '').lower()
    if packet_id is not None:
        if wb_sess is not None:
            pkt_info = wb_sess.packets[packet_id - 1] if 1 <= packet_id <= len(wb_sess.packets) else None
        else:
            pkt_info = _find_packet_info(packet_id)
        if pkt_info is None:
            return jsonify({'error': 'Packet not found'}), 404
        details = pkt_info.get('details') or {}
        client = client or str(pkt_info.get('src_ip') or '')
        server = server or str(pkt_info.get('dst_ip') or '')
        cport = cport or int(details.get('sport') or 0)
        sport = sport or int(details.get('dport') or 0)
        if not proto:
            proto = 'tcp' if ('flags' in details or 'seq' in details) else ('udp' if 'length' in details else '')
        # Orient client/server using the service port when possible.
        sport_service = sport < 1024 or sport in pcap_analyzer.PORT_NAMES
        cport_service = cport < 1024 or cport in pcap_analyzer.PORT_NAMES
        if cport_service and not sport_service:
            client, cport, server, sport = server, sport, client, cport
    if not (client and server and cport and sport):
        return jsonify({'error': 'provide packet_id or client/cport/server/sport'}), 400
    if proto not in ('tcp', 'udp'):
        return jsonify({'error': 'proto must be tcp or udp'}), 400
    if wb_sess is not None:
        raw_ids = list(wb_sess.raw_ids)
        raw_pkts = list(wb_sess.raw_pkts)
    else:
        with monitor_data['lock']:
            raw_ids = list(monitor_data['raw_packet_ids'])
            raw_pkts = list(monitor_data['raw_packets'])
    flow = pcap_analyzer.Flow(0, 'TCP' if proto == 'tcp' else 'UDP',
                              (client, cport), (server, sport), 0.0)
    segments = {'c2s': [], 's2c': []}
    syn_base = {}
    udp_payloads = {'c2s': [], 's2c': []}
    matched = 0
    flow_started = False
    for pid, pkt in zip(raw_ids, raw_pkts):
        ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        if ip is None:
            continue
        l4 = pkt.getlayer(TCP) if proto == 'tcp' else pkt.getlayer(UDP)
        if l4 is None:
            continue
        src, dst, sp, dp = ip.src, ip.dst, int(l4.sport), int(l4.dport)
        if (src, sp, dst, dp) == (client, cport, server, sport):
            direction = 'c2s'
        elif (src, sp, dst, dp) == (server, sport, client, cport):
            direction = 's2c'
        else:
            continue
        matched += 1
        ts = float(getattr(pkt, 'time', 0) or 0)
        if not flow_started:
            flow.first_ts = ts
            flow_started = True
        flow.last_ts = max(flow.last_ts, ts)
        data = bytes(l4.payload)
        if not data:
            continue
        if proto == 'tcp':
            seq = int(l4.seq)
            flags = int(l4.flags)
            if flags & 0x02 and direction not in syn_base:
                syn_base[direction] = (seq + 1) & 0xFFFFFFFF
            segments[direction].append((seq, data, ts, pid))
        else:
            udp_payloads[direction].append((ts, data, pid))
    for direction, segs in segments.items():
        flow.segs[direction] = segs
        if direction in syn_base:
            flow.isn[direction] = syn_base[direction]
        elif segs:
            flow.isn[direction] = segs[0][0]
    result = {
        'proto': proto, 'client': client, 'cport': cport, 'server': server, 'sport': sport,
        'packets': matched, 'redacted': False, 'directions': {},
    }
    for direction in ('c2s', 's2c'):
        if proto == 'tcp':
            data = flow.data(direction)
        else:
            data = b''.join(part for _ts, part, _pid in udp_payloads[direction])
        truncated = len(data) > 32768
        sample = data[:32768]
        redacted = False
        if sample:
            probe = {'protocol': 'TCP' if proto == 'tcp' else 'UDP', 'src_ip': client if direction == 'c2s' else server,
                     'dst_ip': server if direction == 'c2s' else client,
                     'details': {'sport': cport if direction == 'c2s' else sport,
                                 'dport': sport if direction == 'c2s' else cport},
                     'payload': None, 'content_type': 'Text'}
            if scan_packet_for_leaks(probe, sample):
                redacted = True
        if redacted:
            text = REDACTED_PAYLOAD_NOTICE
            result['redacted'] = True
        elif not sample:
            text = ''
        else:
            decoded = sample.decode('utf-8', errors='ignore')
            printable = sum(1 for c in decoded if c.isprintable() or c in '\r\n\t')
            if decoded and printable / max(len(decoded), 1) >= 0.7:
                text = decoded
            else:
                text = pcap_analyzer.hexdump(sample, 4096, '')
        result['directions'][direction] = {
            'bytes': len(data), 'text': text, 'truncated': truncated, 'redacted': redacted,
        }
    return jsonify(result)


@app.route('/packet/<int:packet_id>')
def packet_detail_page(packet_id):
    """Serve packet detail page"""
    return render_template('packet_detail.html', packet_id=packet_id)


@app.route('/api/full-stats')
def get_full_stats():
    """API endpoint for complete statistics"""
    with monitor_data['lock']:
        uptime = datetime.now() - monitor_data['stats']['start_time']

        top_talkers = []
        for ip, device in monitor_data['devices'].items():
            bytes_sent = device.get('bytes_sent', 0)
            bytes_received = device.get('bytes_received', 0)
            top_talkers.append({
                'ip': ip,
                'name': device.get('name', ip),
                'bytes_sent': bytes_sent,
                'bytes_received': bytes_received,
                'total_bytes': bytes_sent + bytes_received,
                'packets_sent': device.get('packets_sent', 0),
                'packets_received': device.get('packets_received', 0)
            })
        top_talkers.sort(key=lambda x: x['total_bytes'], reverse=True)

        top_connections = []
        for conn_key, conn in sorted(
            monitor_data['connections'].items(),
            key=lambda x: x[1].get('bytes', 0),
            reverse=True
        )[:20]:
            parts = conn_key.split(':', 1) if str(conn_key).count(':') == 1 else conn_key.rsplit(':', 1)
            src = conn.get('src') or (parts[0] if len(parts) > 0 else 'unknown')
            dst = conn.get('dst') or (parts[1] if len(parts) > 1 else 'unknown')
            top_connections.append({
                'src': src,
                'dst': dst,
                'packets': conn.get('packets', 0),
                'bytes': conn.get('bytes', 0),
                'protocols': list(conn.get('protocols', ())),
                'ports': list(conn.get('ports', ()))[:10],
                'duration': conn.get('last_seen')
            })

        top_ports = [
            {'port': port, 'count': count}
            for port, count in sorted(
                monitor_data['ports'].items(),
                key=lambda x: x[1],
                reverse=True
            )[:20]
        ]

        protocols = [
            {'name': proto, 'count': count}
            for proto, count in monitor_data['protocols'].items()
        ]

        visited_list = []
        for site, data in sorted(monitor_data['visited_sites'].items(), key=lambda x: x[1]['last_seen'] or '', reverse=True)[:50]:
            visited_list.append({
                'domain': site,
                'count': data['count'],
                'last_seen': data['last_seen'],
                'device_count': len(data['ips']),
                'type': data['type']
            })

        since = request.args.get('since', type=int)
        packets = [_public_packet(p) for p in monitor_data['packets'] if since is None or p.get('id', 0) > since]
        devices = [
            {**d, 'scope': d.get('scope') or capture.classify_ip_scope(d.get('ip')), 'vendor': enrich.vendor(d.get('mac'))}
            for d in monitor_data['devices'].values()
        ]
        device_counts = {'local': 0, 'external': 0, 'multicast': 0, 'total': len(devices)}
        for d in devices:
            sc = d.get('scope') or 'external'
            if sc in device_counts:
                device_counts[sc] += 1
        for tt in top_talkers[:10]:
            tt['geo'] = enrich.geo_label(tt['ip'])
        alert_counts = {}
        for alert in monitor_data['alerts']:
            status = alert.get('status', 'new')
            alert_counts[status] = alert_counts.get(status, 0) + 1
        payload = {
            'timestamp': datetime.now().isoformat(),
            'since': since,
            'version': __version__,
            'paused': capture.is_paused(),
            'packets': packets,
            'devices': devices,
            'device_counts': device_counts,
            'errors': list(monitor_data['errors'])[-20:],
            'top_talkers': top_talkers[:10],
            'top_connections': top_connections,
            'top_ports': top_ports,
            'protocols': protocols,
            'dns_queries': {
                ip: queries[-20:] for ip, queries in monitor_data['dns_queries'].items()
            },
            'http_requests': list(monitor_data['http_requests'])[-20:],
            'alerts': list(monitor_data['alerts']),
            'alert_counts': alert_counts,
            'secret_leaks': list(monitor_data['secret_leaks']),
            'hygiene': compute_hygiene_posture(monitor_data['stats'], monitor_data['protocols'], monitor_data['secret_leaks']),
            'stats': {
                **monitor_data['stats'],
                'uptime_seconds': uptime.total_seconds(),
                'packets_per_second': monitor_data['stats']['total_packets'] / max(uptime.total_seconds(), 1),
                'bytes_per_second': monitor_data['stats']['total_bytes'] / max(uptime.total_seconds(), 1)
            },
            'visited_sites': visited_list,
            'activity_stream': list(monitor_data['activity_stream'])
        }
    engine = detections.get_active_engine()
    if engine is not None:
        payload['detections'] = {
            'evaluated': engine.stats.get('evaluated', 0),
            'events': engine.stats.get('events', 0),
            'alerts': engine.stats.get('alerts', 0),
            'suppressed': engine.stats.get('suppressed', 0),
            'allowlisted': engine.stats.get('allowlisted', 0),
            'rules_loaded': len(engine.ruleset),
        }
    else:
        payload['detections'] = {
            'evaluated': 0, 'events': 0, 'alerts': 0, 'suppressed': 0,
            'allowlisted': 0, 'rules_loaded': 0,
        }
    return jsonify(payload)


# ------------------------------------------------------------------ server-sent events
def _sse(kind, data):
    return f"event: {kind}\ndata: {json.dumps(data, default=str)}\n\n"


def _live_snapshot():
    with monitor_data['lock']:
        alert_counts = {}
        for alert in monitor_data['alerts']:
            status = alert.get('status', 'new')
            alert_counts[status] = alert_counts.get(status, 0) + 1
        snap = {
            'timestamp': datetime.now().isoformat(),
            'stats': {
                'total_packets': monitor_data['stats']['total_packets'],
                'total_bytes': monitor_data['stats']['total_bytes'],
                'errors': monitor_data['stats']['errors'],
                'secret_leaks': monitor_data['stats']['secret_leaks'],
            },
            'alerts': [dict(a) for a in monitor_data['alerts']][-25:],
            'alert_counts': alert_counts,
            'paused': capture.is_paused(),
        }
    engine = detections.get_active_engine()
    if engine is not None:
        snap['detections'] = {'alerts': engine.stats.get('alerts', 0), 'events': engine.stats.get('events', 0),
                              'evaluated': engine.stats.get('evaluated', 0),
                              'suppressed': engine.stats.get('suppressed', 0),
                              'allowlisted': engine.stats.get('allowlisted', 0),
                              'rules_loaded': len(engine.ruleset)}
    return snap


@app.route('/api/events')
def sse_events():
    """Server-Sent Events stream: alert, secret_leak, alert_update, capture, rules and stats events."""
    def stream():
        q = events.bus.subscribe()
        try:
            yield 'retry: 3000\n\n'
            yield _sse('hello', {'version': __version__, 'ts': datetime.now().isoformat(timespec='seconds')})
            last_stats = 0.0
            last_ping = time.time()
            while True:
                try:
                    kind, data = q.get(timeout=1.0)
                    yield _sse(kind, data)
                except queue.Empty:
                    pass
                now = time.time()
                if now - last_stats >= 5:
                    last_stats = now
                    yield _sse('stats', _live_snapshot())
                elif now - last_ping >= 10:
                    last_ping = now
                    yield ': keep-alive\n\n'
        except GeneratorExit:
            pass
        finally:
            events.bus.unsubscribe(q)

    return Response(stream_with_context(stream()), mimetype='text/event-stream',
                    headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})


# ------------------------------------------------------------------ alerts & suppressions
@app.route('/api/alerts')
def api_alerts():
    """List alerts with filters: ?status=&severity=&rule_id=&q=&limit=&offset=&grouped=1"""
    status = request.args.get('status') or None
    severity = request.args.get('severity') or None
    rule_id = request.args.get('rule_id') or None
    q = request.args.get('q') or ''
    limit = request.args.get('limit', 200, type=int)
    offset = request.args.get('offset', 0, type=int)
    grouped = str(request.args.get('grouped', '')).lower() in ('1', 'true', 'yes', 'on')
    if grouped:
        rows = alerts.alert_manager.list_grouped(status=status, severity=severity, rule_id=rule_id, q=q,
                                                 limit=limit, offset=offset)
    else:
        rows = alerts.alert_manager.list_alerts(status=status, severity=severity, rule_id=rule_id, q=q,
                                                limit=limit, offset=offset)
    payload = {'alerts': rows, 'counts': alerts.alert_manager.counts()}
    if grouped:
        payload['grouped'] = True
    return jsonify(payload)


@app.route('/api/alerts/<uid>', methods=['GET', 'PATCH'])
def api_alert(uid):
    if request.method == 'GET':
        alert = alerts.alert_manager.get_alert(uid)
        if alert is None:
            return jsonify({'error': 'alert not found'}), 404
        return jsonify(alert)
    body = _json_body()
    status = body.get('status')
    note = body.get('note')
    if status is None and note is None:
        return jsonify({'error': 'provide "status" and/or "note"'}), 400
    try:
        updated = alerts.alert_manager.update_alert(uid, status=status, note=note)
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    if updated is None:
        return jsonify({'error': 'alert not found'}), 404
    events.bus.publish('alert_update', updated)
    return jsonify(updated)


@app.route('/api/alerts/<uid>/suppress', methods=['POST'])
def api_alert_suppress(uid):
    alert = alerts.alert_manager.get_alert(uid)
    if alert is None:
        return jsonify({'error': 'alert not found'}), 404
    body = _json_body()
    try:
        sup = alerts.alert_manager.add_suppression(
            rule_id=body.get('rule_id') or alert.get('rule_id') or '*',
            src=body.get('src', alert.get('src') or ''),
            dst=body.get('dst', alert.get('dst') or ''),
            minutes=body.get('minutes', 60),
            note=body.get('note') or f"Suppressed from alert {uid}")
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    events.bus.publish('suppression', sup)
    return jsonify({'suppression': sup}), 201


@app.route('/api/suppressions', methods=['GET', 'POST'])
def api_suppressions():
    if request.method == 'GET':
        return jsonify(alerts.alert_manager.list_suppressions())
    body = _json_body()
    try:
        sup = alerts.alert_manager.add_suppression(
            rule_id=body.get('rule_id') or '*', src=body.get('src') or '', dst=body.get('dst') or '',
            minutes=body.get('minutes', 60), note=body.get('note') or '')
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    events.bus.publish('suppression', sup)
    return jsonify(sup), 201


@app.route('/api/suppressions/<sup_id>', methods=['DELETE'])
def api_suppression_delete(sup_id):
    if not alerts.alert_manager.remove_suppression(sup_id):
        return jsonify({'error': 'suppression not found'}), 404
    events.bus.publish('suppression_removed', {'id': sup_id})
    return jsonify({'deleted': sup_id})


# ------------------------------------------------------------------ detection rules
def _ruleset():
    engine = detections.get_active_engine()
    if engine is not None:
        return engine.ruleset
    return RuleSet()


def _rules_payload(ruleset):
    return {
        'rules': ruleset.list_public(),
        'errors': list(ruleset.errors),
        'sources': list(ruleset.sources),
        'total': len(ruleset),
        'enabled': len(ruleset.enabled_rules()),
        'detections_enabled': bool(config.DETECTIONS),
    }


@app.route('/api/rules')
def api_rules():
    return jsonify(_rules_payload(_ruleset()))


@app.route('/api/rules/reload', methods=['POST'])
def api_rules_reload():
    engine = detections.get_active_engine()
    if engine is not None:
        ruleset = engine.reload_rules()
    else:
        ruleset = RuleSet()
    payload = _rules_payload(ruleset)
    events.bus.publish('rules', {'total': payload['total'], 'enabled': payload['enabled']})
    return jsonify(payload)


@app.route('/api/rules/validate', methods=['POST'])
def api_rules_validate():
    body = request.get_json(silent=True)
    if body is None:
        raw = request.get_data(as_text=True)
        try:
            import yaml
            body = yaml.safe_load(raw)
        except Exception as exc:
            return jsonify({'valid': False, 'error': f'could not parse YAML/JSON: {exc}'}), 400
    if isinstance(body, dict) and 'rules' in body and isinstance(body['rules'], list):
        items = body['rules']
    elif isinstance(body, list):
        items = body
    else:
        items = [body]
    valid, errors = [], []
    for item in items:
        rule, err = validate_rule_dict(item)
        if rule is not None:
            valid.append(rule.to_public())
        else:
            errors.append(err)
    return jsonify({'valid': not errors and bool(valid), 'rules': valid, 'errors': errors}), (200 if not errors else 400)


def _save_custom_rule(data):
    """Insert/replace a custom rule in $CUSTOM_RULES_DIR/custom.yml and reload the engine."""
    import tempfile
    import yaml
    rule, err = validate_rule_dict(data)
    if rule is None:
        return None, err
    custom_dir = config.CUSTOM_RULES_DIR
    with _custom_rules_lock:
        os.makedirs(custom_dir, exist_ok=True)
        path = os.path.join(custom_dir, 'custom.yml')
        existing = []
        if os.path.isfile(path):
            try:
                with open(path, encoding='utf-8') as fh:
                    loaded = yaml.safe_load(fh) or {}
                existing = loaded.get('rules', []) if isinstance(loaded, dict) else (loaded if isinstance(loaded, list) else [])
            except Exception:
                existing = []
        existing = [r for r in existing if not (isinstance(r, dict) and str(r.get('id')) == rule.id)]
        existing.append(dict(rule.raw))
        fd, tmp = tempfile.mkstemp(prefix='.custom-', suffix='.yml', dir=custom_dir)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as fh:
                yaml.safe_dump({'version': 1, 'rules': existing}, fh, sort_keys=False, allow_unicode=True)
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    engine = detections.get_active_engine()
    if engine is not None:
        engine.reload_rules()
    return rule, None


@app.route('/api/rules', methods=['POST'])
def api_rules_save():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({'error': 'expected a JSON rule object'}), 400
    rule, err = _save_custom_rule(body)
    if rule is None:
        return jsonify({'error': err}), 400
    ruleset = _ruleset()
    events.bus.publish('rules', {'total': len(ruleset), 'enabled': len(ruleset.enabled_rules())})
    return jsonify({'rule': rule.to_public(), 'reloaded': len(ruleset)}), 201


@app.route('/api/rules/<rule_id>')
def api_rule(rule_id):
    rule = _ruleset().get(rule_id)
    if rule is None:
        return jsonify({'error': 'rule not found'}), 404
    return jsonify(rule.to_public())


# ------------------------------------------------------------------ API tokens
@app.route('/api/tokens', methods=['GET', 'POST'])
def api_tokens():
    if request.method == 'GET':
        return jsonify(auth.list_api_tokens())
    body = _json_body()
    role = str(body.get('role') or 'admin').lower()
    scopes = body.get('scopes')
    if isinstance(scopes, str):
        scopes = [part.strip() for part in scopes.split(',') if part.strip()]
    expires_in_days = body.get('expires_in_days')
    try:
        record = auth.create_api_token(
            label=str(body.get('label') or 'token')[:80],
            role=role,
            scopes=scopes,
            expires_in_days=expires_in_days,
        )
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    _audit('token.create', record['id'], {'role': record['role'], 'scopes': record.get('scopes'),
                                          'expires_at': record.get('expires_at')})
    events.bus.publish('token_created', {
        'id': record['id'], 'label': record['label'], 'role': record['role'],
        'scopes': record.get('scopes'), 'expires_at': record.get('expires_at'),
    })
    return jsonify(record), 201


@app.route('/api/tokens/<int:token_id>', methods=['DELETE'])
def api_token_delete(token_id):
    if not auth.revoke_api_token(token_id):
        return jsonify({'error': 'token not found'}), 404
    _audit('token.revoke', token_id)
    return jsonify({'revoked': token_id})


# ------------------------------------------------------------------ AI analyst
def _chat_system_prompt():
    with monitor_data['lock']:
        stats = dict(monitor_data['stats'])
        devices = len(monitor_data['devices'])
        alert_count = len(monitor_data['alerts'])
        alerts = [dict(a) for a in monitor_data['alerts']][-15:]
        sites = [dom for dom, _ in sorted(monitor_data['visited_sites'].items(),
                                          key=lambda kv: kv[1].get('last_seen') or '', reverse=True)[:10]]
    lines = [
        'You are WirePulse AI, an expert network security analyst embedded in the WirePulse SOC dashboard.',
        'Answer concisely and practically. Reference concrete IPs, ports, rules and MITRE ATT&CK techniques from the context.',
        'Never invent telemetry that is not in the context. Secret values are redacted by design.',
        '',
        f"Live context: {stats.get('total_packets', 0)} packets, {stats.get('total_bytes', 0)} bytes, "
        f"{devices} devices, {alert_count} recent alerts in buffer, "
        f"{stats.get('secret_leaks', 0)} redacted cleartext leak findings.",
    ]
    if alerts:
        lines.append('Recent alerts:')
        for a in alerts:
            mitre_ids = ', '.join(t.get('id', '') for t in (a.get('mitre') or []) if isinstance(t, dict))
            lines.append(f"- [{str(a.get('severity', '')).upper()}] {a.get('rule_id', '')} {a.get('title') or a.get('type')}: "
                         f"{a.get('message')} (src={a.get('src')}, dst={a.get('dst')}, status={a.get('status', 'new')}"
                         + (f", MITRE={mitre_ids}" if mitre_ids else '') + ')')
    else:
        lines.append('No alerts are currently recorded.')
    if sites:
        lines.append('Recent domains: ' + ', '.join(sites))
    return '\n'.join(lines)


@app.route('/api/ai/status')
def api_ai_status():
    status = ai_analyzer.status()
    with monitor_data['lock']:
        status['last_analysis'] = monitor_data['ai_analysis'].get('last_update')
    return jsonify(status)


@app.route('/api/ai/toggle', methods=['POST'])
def api_ai_toggle():
    """Pause or resume automatic periodic AI traffic analysis."""
    body = _json_body()
    if 'paused' in body:
        ai_analyzer.paused = bool(body['paused'])
    else:
        ai_analyzer.paused = not ai_analyzer.paused
    return jsonify({'paused': bool(ai_analyzer.paused)})


@app.route('/api/ai/config', methods=['POST'])
def api_ai_config():
    """Configure AI provider (Ollama, Groq, Gemini, ChatGPT, DeepSeek, or custom external API) in memory."""
    body = _json_body()
    try:
        status = ai_analyzer.configure(
            preset=body.get('preset'),
            provider=body.get('provider'),
            model=body.get('model'),
            base_url=body.get('base_url'),
            api_key=body.get('api_key'),
            clear_key=bool(body.get('clear_key')),
        )
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    if body.get('verify'):
        ok, err, models = ai_analyzer.client.verify_connection()
        status['verified'] = ok
        status['available'] = ok
        status['configured'] = ok
        status['error'] = err
        if models:
            status['models'] = models
    with monitor_data['lock']:
        status['last_analysis'] = monitor_data['ai_analysis'].get('last_update')
    return jsonify(status)


@app.route('/api/chat', methods=['POST'])
def api_chat():
    """Chat with the capture: POST {"messages":[{"role":"user","content":"..."}],"stream":true}"""
    body = _json_body()
    raw_messages = body.get('messages')
    if not isinstance(raw_messages, list) or not raw_messages:
        return jsonify({'error': 'messages must be a non-empty list'}), 400
    messages = []
    for item in raw_messages[-20:]:
        if not isinstance(item, dict):
            continue
        role = item.get('role') if item.get('role') in ('user', 'assistant', 'system') else 'user'
        content = str(item.get('content') or '')[:8000]
        if content:
            messages.append({'role': role, 'content': content})
    if not messages:
        return jsonify({'error': 'no valid messages'}), 400
    if body.get('context', True) and not any(m['role'] == 'system' for m in messages):
        messages.insert(0, {'role': 'system', 'content': _chat_system_prompt()})
    stream = bool(body.get('stream'))
    client = ai_analyzer.client
    if not stream:
        try:
            reply = ai_analyzer.chat(messages, temperature=0.3)
        except LLMError as exc:
            return jsonify({'error': str(exc), 'provider': client.provider, 'model': client.model}), 503
        return jsonify({'reply': reply, 'provider': client.provider, 'model': client.model})

    def generate():
        try:
            for chunk in ai_analyzer.stream_chat(messages, temperature=0.3):
                yield f"data: {json.dumps({'delta': chunk})}\n\n"
            yield f"data: {json.dumps({'done': True, 'provider': client.provider, 'model': client.model})}\n\n"
        except LLMError as exc:
            yield f"data: {json.dumps({'error': str(exc)})}\n\n"
        except Exception as exc:  # pragma: no cover - defensive
            yield f"data: {json.dumps({'error': str(exc)})}\n\n"

    return Response(stream_with_context(generate()), mimetype='text/event-stream',
                    headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})


# ------------------------------------------------------------------ incident reports
@app.route('/api/incident', methods=['GET', 'POST'])
def api_incident():
    body = request.get_json(silent=True) if request.is_json else {}
    body = body if isinstance(body, dict) else {}
    fmt = str(body.get('format') or request.args.get('format') or 'md').lower()
    if fmt not in ('md', 'markdown', 'html', 'json'):
        return jsonify({'error': 'format must be md, html or json'}), 400
    use_ai = str(body.get('ai', request.args.get('ai', ''))).lower() in ('1', 'true', 'yes', 'on')
    engine = detections.get_active_engine()
    ctx = incident.build_context(engine=engine, include_ai=use_ai)
    ai_text = ai_analyzer.assess_incident(ctx) if use_ai else None
    if fmt == 'json':
        return jsonify({**ctx, 'ai_assessment': ai_text})
    stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    download = str(body.get('download', request.args.get('download', ''))).lower() in ('1', 'true', 'yes', 'on')
    if fmt in ('md', 'markdown'):
        text = incident.render_markdown(ctx, ai_text=ai_text)
        resp = Response(text, mimetype='text/markdown; charset=utf-8')
        filename = f'netmon_incident_{stamp}.md'
    else:
        text = incident.render_html(ctx, ai_text=ai_text)
        resp = Response(text, mimetype='text/html; charset=utf-8')
        filename = f'netmon_incident_{stamp}.html'
    resp.headers['Content-Disposition'] = f"{'attachment' if download else 'inline'}; filename=\"{filename}\""
    return resp


# ------------------------------------------------------------------ packet search & capture control
@app.route('/api/packets/search')
def api_packets_search():
    """Search the live packet buffer: ?q=&protocol=&src=&dst=&port=&filter=<display filter>&limit="""
    q = (request.args.get('q') or '').strip().lower()
    protocol = (request.args.get('protocol') or '').strip().lower()
    src = (request.args.get('src') or '').strip()
    dst = (request.args.get('dst') or '').strip()
    port = request.args.get('port', type=int)
    ts_from = request.args.get('ts_from', type=float)
    ts_to = request.args.get('ts_to', type=float)
    limit = max(1, min(request.args.get('limit', 100, type=int), 2000))
    offset = max(0, request.args.get('offset', 0, type=int))
    filter_expr = (request.args.get('filter') or request.args.get('display_filter') or '').strip()
    with monitor_data['lock']:
        packets = list(monitor_data['packets'])
    buffer_size = len(packets)
    if ts_from is not None or ts_to is not None:
        packets = pcap_diff.filter_packets_by_time(packets, ts_from=ts_from, ts_to=ts_to)
    filter_engine = 'none'
    if filter_expr:
        raw_by_id = _raw_packets_by_id({p.get('id') for p in packets})
        try:
            packets, filter_engine = display_filter.filter_packets(
                packets, raw_by_id, filter_expr, keylog_path=_active_keylog_path())
        except display_filter.FilterError as exc:
            return jsonify({'error': f'invalid display filter: {exc}', 'filter': filter_expr}), 400
    matched = []
    for pkt in reversed(packets):
        details = pkt.get('details') or {}
        if protocol and str(pkt.get('protocol', '')).lower() != protocol:
            continue
        if src and src not in str(pkt.get('src_ip', '')):
            continue
        if dst and dst not in str(pkt.get('dst_ip', '')):
            continue
        if port is not None and port not in (details.get('sport'), details.get('dport')):
            continue
        if q:
            http = pkt.get('http_info') or {}
            haystack = ' '.join(str(x) for x in (
                pkt.get('src_ip', ''), pkt.get('dst_ip', ''), pkt.get('protocol', ''),
                details.get('sni', ''), details.get('query', ''), details.get('sport', ''), details.get('dport', ''),
                http.get('host', ''), http.get('path', ''), http.get('method', ''), http.get('user_agent', ''),
                pkt.get('payload') or '')).lower()
            if q not in haystack:
                continue
        matched.append(pkt)
    return jsonify({'packets': [_public_packet(p) for p in matched[offset:offset + limit]],
                    'total': len(matched), 'limit': limit, 'offset': offset, 'buffer_size': buffer_size,
                    'filter': filter_expr, 'filter_engine': filter_engine})


@app.route('/api/capture/status')
def api_capture_status():
    with monitor_data['lock']:
        packets = monitor_data['stats']['total_packets']
    return jsonify({'paused': capture.is_paused(), 'packets': packets})


@app.route('/api/capture/engine')
def api_capture_engine():
    """Return capture engine capabilities, buffer limits and filter cache stats."""
    from netmon.ring_capture import DumpcapRunner
    with monitor_data['lock']:
        ui_buffered = len(monitor_data['packets'])
        raw_buffered = len(monitor_data['raw_packets'])
    return jsonify({
        'backend': capture.capture_state.get('backend', 'scapy'),
        'dumpcap_available': DumpcapRunner.available(),
        'tshark_available': bool(shutil.which('tshark')),
        'ui_packets_limit': config.UI_PACKETS,
        'raw_packets_limit': config.KEEP_PACKETS,
        'ui_buffered': ui_buffered,
        'raw_buffered': raw_buffered,
        'filter_cache': display_filter.filter_cache_stats(),
    })


@app.route('/api/capture/pause', methods=['POST'])
def api_capture_pause():
    capture.set_paused(True)
    events.bus.publish('capture', {'paused': True})
    return jsonify({'paused': True})


@app.route('/api/capture/resume', methods=['POST'])
def api_capture_resume():
    capture.set_paused(False)
    events.bus.publish('capture', {'paused': False})
    return jsonify({'paused': False})


# ------------------------------------------------------------------ config / notifications
def public_config():
    engine = detections.get_active_engine()
    rules_loaded = len(engine.ruleset) if engine is not None else len(RuleSet())
    ai_status = ai_analyzer.status()
    return {
        'version': __version__,
        'host': config.HOST,
        'port': config.PORT,
        'tls': bool(config.TLS_CERT and config.TLS_KEY),
        'data_dir': config.DATA_DIR,
        'persist': config.PERSIST,
        'retention_days': config.RETENTION_DAYS,
        'allowlist': {
            'cidrs': len(allowlist.get_allowlist().cidrs),
            'domains': len(allowlist.get_allowlist().domains),
            'macs': len(allowlist.get_allowlist().macs),
            'rules': len(allowlist.get_allowlist().rules),
        },
        'keep_packets': config.KEEP_PACKETS,
        'pcap_max_upload_mb': config.PCAP_MAX_UPLOAD_MB,
        'detections': config.DETECTIONS,
        'rules_loaded': rules_loaded,
        'custom_rules_dir': config.CUSTOM_RULES_DIR,
        'bpf': config.BPF,
        'interface': config.INTERFACE,
        'metrics_public': config.METRICS_PUBLIC,
        'llm': {k: ai_status.get(k) for k in ('provider', 'model', 'base_url', 'configured', 'available', 'error')},
        'notify': notify.get_notifier().info(),
        'thresholds': {
            'scan_port_threshold': config.SCAN_PORT_THRESHOLD,
            'scan_window': config.SCAN_WINDOW,
            'host_sweep_threshold': config.HOST_SWEEP_THRESHOLD,
            'alert_cooldown': config.ALERT_COOLDOWN,
            'beacon_min_connections': config.BEACON_MIN_CONNECTIONS,
            'beacon_max_jitter': config.BEACON_MAX_JITTER,
            'dns_tunnel_min_queries': config.DNS_TUNNEL_MIN_QUERIES,
            'nxdomain_threshold': config.NXDOMAIN_THRESHOLD,
            'exfil_bytes': config.EXFIL_BYTES,
            'icmp_tunnel_min': config.ICMP_TUNNEL_MIN,
            'rst_flood_threshold': config.RST_FLOOD_THRESHOLD,
        },
        'auth': {
            'mode': 'password' if _auth_required() else 'open',
            'hashed_password': bool(AUTH.get('hashed')),
            'session_hours': config.SESSION_HOURS,
            'login_max_failures': config.LOGIN_MAX_FAILURES,
            'roles': list(auth.VALID_ROLES),
            'role_labels': dict(roles.ROLE_LABELS),
        },
    }


@app.route('/api/config')
def api_config():
    return jsonify(public_config())


@app.route('/api/notify/test', methods=['POST'])
def api_notify_test():
    notifier = notify.get_notifier()
    if not notifier.channels:
        return jsonify({'error': 'no notification channels configured', 'notify': notifier.info()}), 400
    alert = {
        'title': 'WirePulse test notification',
        'type': 'WirePulse test notification',
        'severity': notifier.min_severity,
        'message': 'If you can read this, alert notifications are configured correctly.',
        'src': 'netmon', 'dst': 'operator', 'rule_id': 'TEST',
        'timestamp': datetime.now().isoformat(timespec='seconds'),
    }
    results = notifier.send_now(alert)
    return jsonify({'results': results, 'notify': notifier.info()})


# ------------------------------------------------------------------ history / enrichment / PCAP
@app.route('/api/history')
def history():
    """Search the persisted history: /api/history?type=alerts|dns|http|devices|sites&q=text&limit=200"""
    kind = request.args.get('type', 'alerts')
    if store.store is None:
        return jsonify({'error': 'history is disabled (NETMON_PERSIST=0)'}), 400
    if kind not in store.HISTORY:
        return jsonify({'error': f'type must be one of {sorted(store.HISTORY)}'}), 400
    store.store.flush()
    limit = _int_value(request.args.get('limit'), 200, 1, 2000)
    offset = _int_value(request.args.get('offset'), 0, 0)
    return jsonify(store.store.search(kind, request.args.get('q', ''), limit, offset))


@app.route('/api/enrich')
def enrich_lookup():
    """Look up GeoIP/ASN, blocklist status or MAC vendor: /api/enrich?q=8.8.8.8"""
    q = (request.args.get('q') or '').strip()
    bl = enrich.blocklist()
    return jsonify({'query': q, 'geo': enrich.geoip(q), 'vendor': enrich.vendor(q) if len(q) == 17 else '',
                    'blocklisted': bl.match_ip(q) or bl.match_domain(q), 'blocklist_entries': len(bl)})


def _pcap_opts(form):
    secs = pcap_analyzer.parse_sections(form.get('sections') or None, form.get('skip') or None)
    return {
        'sections': secs,
        'hex_in_packets': form.get('no_hex') not in ('1', 'true', 'on'),
        'display_filter': form.get('display_filter') or None,
        'max_packets': _int_value(form.get('max_packets'), 0, 0),
    }


def _job_response(job, sync, preview_bytes):
    if sync:
        job = jobs().wait(job['id'])
        if job['status'] == 'error':
            return jsonify({'error': job['error']}), 400
        return pcap_preview(job['id'], preview_bytes)
    return jsonify(jobs().public(job)), 202


@app.route('/api/pcap/analyze', methods=['POST'])
def pcap_analyze():
    """Upload a pcap/pcapng file; analysis runs in the background (poll /api/pcap/jobs/<id>).
    Pass sync=1 to wait and get the report preview in the response (handy for curl)."""
    f = request.files.get('file')
    if f is None or not f.filename:
        return jsonify({'error': 'no file uploaded (form field "file")'}), 400
    name = os.path.basename(f.filename)
    try:
        opts = _pcap_opts(request.form)
    except (SystemExit, ValueError) as e:
        return jsonify({'error': str(e)}), 400
    src = os.path.join(jobs().dir, uuid.uuid4().hex + '.upload')
    f.save(src)
    job = jobs().submit(src, name, opts, bpf=request.form.get('filter') or None)
    preview_bytes = _int_value(request.form.get('preview_bytes'), 5 * 1024 * 1024, 1, 64 * 1024 * 1024)
    return _job_response(job, request.values.get('sync') in ('1', 'true'), preview_bytes)


@app.route('/api/pcap/jobs')
def pcap_jobs():
    return jsonify(jobs().list())


@app.route('/api/pcap/jobs/<rid>')
def pcap_job(rid):
    job = jobs().get(rid)
    if not job:
        return jsonify({'error': 'job not found'}), 404
    return jsonify(jobs().public(job, with_summary=request.args.get('summary') == '1'))


@app.route('/api/pcap/preview/<rid>')
def pcap_preview(rid, limit=None):
    """First part of a finished report as JSON (the dashboard shows this)"""
    job = jobs().get(rid)
    if not job or job['status'] != 'done' or not os.path.exists(job['path']):
        return jsonify({'error': 'report not found'}), 404
    limit = limit or _int_value(request.args.get('bytes'), 5 * 1024 * 1024, 1, 64 * 1024 * 1024)
    size = os.path.getsize(job['path'])
    with open(job['path'], encoding='utf-8', errors='replace') as fh:
        text = fh.read(limit)
    return jsonify({'id': rid, 'name': job['name'], 'size': size, 'truncated': size > len(text.encode('utf-8')),
                    'report': text, 'summary': job.get('summary')})


@app.route('/api/pcap/report/<rid>', methods=['GET', 'DELETE'])
def pcap_report(rid):
    """Download (GET) or delete (DELETE) a generated report"""
    job = jobs().get(rid)
    if request.method == 'DELETE':
        return (jsonify({'deleted': rid}) if job and jobs().delete(rid) else (jsonify({'error': 'report not found'}), 404))
    if not job or job['status'] != 'done' or not os.path.exists(job['path']):
        return jsonify({'error': 'report not found'}), 404
    base = os.path.splitext(job['name'])[0] or 'capture'
    return send_file(job['path'], mimetype='text/plain', as_attachment=request.args.get('inline') != '1',
                     download_name=f'{base}_report.txt')


@app.route('/api/pcap/ai/<rid>', methods=['POST'])
def pcap_ai(rid):
    """Ask the AI model for a threat assessment of a finished report (credentials are redacted)"""
    job = jobs().get(rid)
    if not job or job['status'] != 'done' or not job.get('summary'):
        return jsonify({'error': 'report not found'}), 404
    if job.get('ai') and request.args.get('refresh') != '1':
        return jsonify(job['ai'])
    job['ai'] = ai_analyzer.analyze_pcap_summary(job['summary'])
    return jsonify(job['ai'])


def _live_snapshot_pcap():
    with monitor_data['lock']:
        pkts = list(monitor_data['raw_packets'])
    if not pkts:
        return None
    path = os.path.join(jobs().dir, uuid.uuid4().hex + '.pcap')
    wrpcap(path, pkts)
    return path


@app.route('/api/export.pcap')
def export_pcap():
    """Download the packets captured so far (last MONITOR_KEEP_PACKETS) as a pcap"""
    path = _live_snapshot_pcap()
    if not path:
        return jsonify({'error': 'no packets captured yet'}), 400
    with open(path, 'rb') as fh:
        data = fh.read()
    os.unlink(path)
    return send_file(io.BytesIO(data), mimetype='application/vnd.tcpdump.pcap', as_attachment=True,
                     download_name=f"capture_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap")


@app.route('/api/export/report', methods=['GET', 'POST'])
def export_report():
    """Analyze the live capture buffer. POST starts a background job; GET waits and downloads the .txt"""
    path = _live_snapshot_pcap()
    if not path:
        return jsonify({'error': 'no packets captured yet'}), 400
    job = jobs().submit(path, 'live_capture.pcap', {})
    if request.method == 'POST':
        return jsonify(jobs().public(job)), 202
    job = jobs().wait(job['id'])
    if job['status'] == 'error':
        return jsonify({'error': job['error']}), 400
    return pcap_report(job['id'])


@app.route('/api/audit/report')
def audit_report():
    """Export a redacted cleartext hygiene & secret-leak compliance report (JSON or Markdown)."""
    with monitor_data['lock']:
        leaks = list(monitor_data['secret_leaks'])
        hygiene = compute_hygiene_posture(monitor_data['stats'], monitor_data['protocols'], leaks)
        total_packets = monitor_data['stats']['total_packets']
        device_count = len(monitor_data['devices'])
    generated_at = datetime.now().isoformat(timespec='seconds')
    if request.args.get('format') == 'json':
        return jsonify({
            'generated_at': generated_at,
            'total_packets': total_packets,
            'devices_observed': device_count,
            'hygiene': hygiene,
            'findings': leaks,
        })
    lines = [
        '# WirePulse Network Hygiene & Cleartext Exposure Report',
        '',
        f'- **Generated:** {generated_at}',
        f'- **Hygiene Grade:** {hygiene["grade"]} ({hygiene["status"].replace("_", " ").upper()})',
        f'- **Encryption Ratio:** {hygiene["encryption_pct"]}% ({hygiene["encrypted_packets"]} encrypted vs {hygiene["cleartext_http_packets"]} cleartext HTTP packets)',
        f'- **Total Packets Analyzed:** {total_packets}',
        f'- **Devices Observed:** {device_count}',
        f'- **Cleartext Exposure Findings:** {len(leaks)} (all values strictly redacted)',
        '',
        '## Findings',
        '',
    ]
    if not leaks:
        lines.append('All clear — no cleartext passwords, API keys, tokens, or private keys were detected.')
    else:
        for i, l in enumerate(leaks, 1):
            target = l.get('host') or f"{l.get('dst_ip')}:{l.get('dst_port')}"
            lines.extend([
                f"### {i}. [{l.get('severity', '').upper()}] {l.get('kind')}",
                f"- **Time:** {l.get('timestamp', '')}",
                f"- **Flow:** `{l.get('src_ip')}` -> `{target}` ({l.get('protocol')})",
                f"- **Location:** `{l.get('location')}` — `{l.get('redacted_detail')}`",
                f"- **Remediation:** {l.get('remediation')}",
                '',
            ])
    body = '\n'.join(lines) + '\n'
    return Response(
        body,
        mimetype='text/markdown; charset=utf-8',
        headers={'Content-Disposition': f'attachment; filename="netmon_hygiene_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.md"'},
    )


# ---- Phase 1: Threat Intel Feeds, Immutable Audit Log & Active Response ----

def _actor():
    """Current authenticated identity for audit/containment attribution."""
    user = getattr(g, 'auth_user', None)
    if user:
        return str(user)
    return str(AUTH.get('user') or 'admin') if g.get('auth_via') != 'none' else 'local'


def _audit(action, target='', detail=''):
    try:
        audit_log.get_audit_log().record(
            action=action,
            target=target,
            detail=detail,
            actor=_actor(),
            role=g.get('auth_role', 'admin'),
            remote_ip=request.remote_addr or '',
        )
    except Exception:
        pass


@app.route('/api/threat-intel/status')
def api_threat_intel_status():
    return jsonify(threat_feeds.get_manager().status())


@app.route('/api/threat-intel/refresh', methods=['POST'])
def api_threat_intel_refresh():
    status = threat_feeds.get_manager().refresh()
    _audit('threat_intel.refresh', 'feeds', {'total': status.get('counts', {}).get('total', 0)})
    return jsonify(status)


@app.route('/api/audit-log')
def api_audit_log():
    limit = _int_value(request.args.get('limit'), 100, minimum=1, maximum=500)
    action = request.args.get('action') or None
    q = request.args.get('q') or None
    alog = audit_log.get_audit_log()
    return jsonify({
        'entries': alog.query(limit=limit, action=action, q=q),
        'chain': alog.verify_chain(),
    })


@app.route('/api/audit-log/verify')
def api_audit_log_verify():
    return jsonify(audit_log.get_audit_log().verify_chain())


@app.route('/api/respond/blocks')
def api_respond_blocks():
    return jsonify({'blocks': respond.get_responder().list_blocks()})


@app.route('/api/respond/block', methods=['POST'])
def api_respond_block():
    body = _json_body()
    raw_ip = body.get('ip')
    if not isinstance(raw_ip, str) or not raw_ip.strip():
        return jsonify({'error': 'ip must be a non-empty string'}), 400
    ip = raw_ip.strip()
    reason = body.get('reason') or 'Manual SOC containment'
    duration = _int_value(body.get('duration_minutes'), 60, minimum=1, maximum=43200)
    mode = body.get('mode') or None
    try:
        entry = respond.get_responder().block_ip(
            ip, reason=reason, duration_minutes=duration,
            actor=_actor(), mode=mode,
        )
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    except PermissionError as exc:
        return jsonify({'error': str(exc)}), 403
    except RuntimeError as exc:
        return jsonify({'error': str(exc)}), 502
    _audit('respond.block', entry['ip'], {'mode': entry['mode'], 'minutes': duration, 'reason': reason})
    events.bus.publish('response', {'action': 'block', **entry})
    return jsonify(entry), 201


@app.route('/api/respond/block/<path:ip>', methods=['DELETE'])
def api_respond_unblock(ip):
    try:
        removed = respond.get_responder().unblock_ip(ip, actor=_actor())
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    except PermissionError as exc:
        return jsonify({'error': str(exc)}), 403
    except RuntimeError as exc:
        return jsonify({'error': str(exc)}), 502
    if not removed:
        return jsonify({'error': 'IP is not currently blocked'}), 404
    _audit('respond.unblock', removed['ip'], {'mode': removed.get('mode', '')})
    events.bus.publish('response', {'action': 'unblock', 'ip': removed['ip']})
    return jsonify({'unblocked': True, 'ip': removed['ip']})


# ---- Phase 2: EVE/Zeek Ingestion, Baselines, Case Locker, Rule Import & OIDC ----

@app.route('/api/ingest/eve', methods=['POST'])
@app.route('/api/ingest/zeek', methods=['POST'])
def api_ingest_eve():
    fmt = request.args.get('format', 'auto')
    log_type = request.args.get('log_type') or None
    if request.is_json:
        body = request.get_json(silent=True)
        lines = body if isinstance(body, list) else ([body] if isinstance(body, dict) else [])
    else:
        lines = request.get_data(as_text=True).splitlines()
    res = ingest.ingest_lines(lines, fmt=fmt, log_type=log_type)
    _audit('ingest.eve', fmt, res)
    return jsonify(res)


@app.route('/api/baselines')
def api_baselines():
    limit = _int_value(request.args.get('limit'), 100, minimum=1, maximum=500)
    return jsonify({'hosts': baseline.get_profiler().snapshot(limit=limit)})


@app.route('/api/baselines/reset', methods=['POST'])
def api_baselines_reset():
    baseline.get_profiler().reset()
    _audit('baselines.reset', 'all')
    return jsonify({'reset': True})


@app.route('/api/cases', methods=['GET', 'POST'])
def api_cases():
    mgr = cases.get_case_manager()
    if request.method == 'GET':
        status = request.args.get('status') or None
        limit = _int_value(request.args.get('limit'), 100, minimum=1, maximum=500)
        return jsonify({'cases': mgr.list_cases(status=status, limit=limit)})
    body = _json_body()
    created = mgr.create(
        title=body.get('title') or 'Untitled Incident',
        severity=body.get('severity') or 'high',
        assignee=body.get('assignee') or _actor(),
        summary=body.get('summary') or '',
        hosts=body.get('hosts') or [],
        alert_uids=body.get('alert_uids') or [],
        iocs=body.get('iocs') or [],
    )
    _audit('case.create', created['id'], {'severity': created['severity']})
    return jsonify(created), 201


@app.route('/api/cases/<case_id>', methods=['GET', 'PATCH'])
def api_case_detail(case_id):
    mgr = cases.get_case_manager()
    if request.method == 'GET':
        c = mgr.get(case_id)
        return (jsonify(c), 200) if c else (jsonify({'error': 'case not found'}), 404)
    body = _json_body()
    updated = mgr.update(
        case_id,
        status=body.get('status'),
        severity=body.get('severity'),
        assignee=body.get('assignee'),
        summary=body.get('summary'),
        add_note=body.get('note'),
        add_host=body.get('host'),
        add_alert_uid=body.get('alert_uid'),
        add_ioc=body.get('ioc'),
        author=_actor(),
    )
    if not updated:
        return jsonify({'error': 'case not found'}), 404
    _audit('case.update', case_id, {'status': updated['status']})
    return jsonify(updated)


@app.route('/api/cases/<case_id>/export')
def api_case_export(case_id):
    mgr = cases.get_case_manager()
    fmt = (request.args.get('format') or 'stix').lower()
    if fmt == 'md':
        md = mgr.export_markdown(case_id)
        if not md:
            return jsonify({'error': 'case not found'}), 404
        return Response(md, mimetype='text/markdown; charset=utf-8')
    if fmt == 'json':
        c = mgr.get(case_id)
        return (jsonify(c), 200) if c else (jsonify({'error': 'case not found'}), 404)
    bundle = mgr.export_stix(case_id)
    if not bundle:
        return jsonify({'error': 'case not found'}), 404
    return jsonify(bundle)


@app.route('/api/rules/import', methods=['POST'])
def api_rules_import():
    body = _json_body()
    fmt = str(body.get('format') or 'suricata').lower()
    content = body.get('content') or ''
    if fmt == 'sigma':
        imported = rule_import.import_sigma_rules(content)
    elif fmt == 'suricata':
        imported = rule_import.import_suricata_rules(content)
    else:
        return jsonify({'error': 'format must be suricata or sigma'}), 400
    valid_rules, errors = [], []
    for rdict in imported:
        _rule_obj, errs = validate_rule_dict(rdict)
        if errs:
            if isinstance(errs, str):
                errors.append(errs)
            else:
                errors.extend(errs)
        else:
            valid_rules.append(rdict)
    _audit('rules.import', fmt, {'parsed': len(imported), 'valid': len(valid_rules)})
    return jsonify({'format': fmt, 'count': len(valid_rules), 'rules': valid_rules, 'errors': errors})


@app.route('/auth/oidc/login')
def auth_oidc_login():
    client = oidc.get_oidc_client()
    if not client.enabled():
        return jsonify({'error': 'OIDC is not configured (set NETMON_OIDC_ISSUER and NETMON_OIDC_CLIENT_ID)'}), 404
    redirect_uri = request.url_root.rstrip('/') + '/auth/oidc/callback'
    nxt = _safe_next(request.args.get('next', '/'))
    try:
        url, _state = client.start_login(redirect_uri, next_path=nxt)
    except Exception as exc:
        return jsonify({'error': f'OIDC discovery failed: {exc}'}), 502
    return redirect(url)


@app.route('/auth/oidc/callback')
def auth_oidc_callback():
    client = oidc.get_oidc_client()
    if not client.enabled():
        return jsonify({'error': 'OIDC is not configured'}), 404
    code = request.args.get('code') or ''
    state = request.args.get('state') or ''
    if not code or not state:
        return jsonify({'error': 'missing code or state'}), 400
    try:
        info = client.complete_login(code, state)
    except Exception as exc:
        return jsonify({'error': f'OIDC callback failed: {exc}'}), 400
    subject = info.get('subject') or info.get('user') or 'oidc-user'
    tok = auth.create_session(subject, role=info['role'])
    g.auth_user = subject
    _audit('auth.oidc_login', info['user'], {'role': info['role'], 'subject': subject})
    resp = redirect(_safe_next(info['next']))
    resp.set_cookie(auth.SESSION_COOKIE, tok, httponly=True, samesite='Lax',
                    secure=request.is_secure or config.REQUIRE_HTTPS, max_age=config.SESSION_HOURS * 3600)
    return resp


# ---- Phase 3: Distributed Fleet Hub, Pluggable Storage & eBPF Capabilities ----

@app.route('/api/fleet/sensors')
def api_fleet_sensors():
    return jsonify({'sensors': fleet.get_fleet_manager().list_sensors()})


@app.route('/api/fleet/register', methods=['POST'])
def api_fleet_register():
    body = _json_body()
    reg = fleet.get_fleet_manager().register_sensor(
        name=body.get('name') or 'edge-sensor',
        site=body.get('site') or 'default',
        tags=body.get('tags') or [],
    )
    _audit('fleet.register', reg['sensor_id'], {'name': reg['name'], 'site': reg['site']})
    return jsonify(reg), 201


@app.route('/api/fleet/heartbeat', methods=['POST'])
def api_fleet_heartbeat():
    body = _json_body()
    sid = (request.headers.get('X-NetMon-Sensor-Id') or body.get('sensor_id') or '').strip()
    skey = (request.headers.get('X-NetMon-Sensor-Key') or '').strip()
    fm = fleet.get_fleet_manager()
    if not fm.authenticate_sensor(sid, skey):
        return jsonify({'error': 'invalid sensor credentials'}), 401
    res = fm.record_heartbeat(sid, body)
    return jsonify(res)


@app.route('/api/fleet/sensors/<sensor_id>', methods=['DELETE'])
def api_fleet_remove(sensor_id):
    ok = fleet.get_fleet_manager().remove_sensor(sensor_id)
    if not ok:
        return jsonify({'error': 'sensor not found'}), 404
    _audit('fleet.remove', sensor_id)
    return jsonify({'removed': True, 'sensor_id': sensor_id})


@app.route('/api/storage/status')
def api_storage_status():
    return jsonify(storage_backends.get_backend().status())


@app.route('/api/ebpf/status')
def api_ebpf_status():
    caps = ebpf_probe.detect_ebpf_capabilities()
    return jsonify({**caps, 'sample_script': ebpf_probe.generate_tls_uprobe_script()})


# ------------------------------------------------------------------ Flight Recorder (Auto-PCAP Snapshots)
@app.route('/api/recorder/snapshots')
def api_recorder_snapshots():
    return jsonify(flight_recorder.recorder.status())


@app.route('/api/recorder/snapshot', methods=['POST'])
def api_recorder_capture():
    body = _json_body()
    snap = flight_recorder.recorder.capture_snapshot(
        reason=body.get('reason') or 'manual_snapshot',
        rule_id=body.get('rule_id') or '',
        severity=body.get('severity') or 'info',
        max_packets=_int_value(body.get('max_packets'), 500, minimum=1, maximum=5000),
    )
    if snap is None:
        return jsonify({'error': 'no raw packets in ring buffer yet'}), 400
    return jsonify(snap), 201


@app.route('/api/recorder/snapshots/<filename>/download')
def api_recorder_download(filename):
    fpath = flight_recorder.recorder.resolve_path(filename)
    if not fpath:
        return jsonify({'error': 'snapshot not found'}), 404
    return send_file(fpath, mimetype='application/vnd.tcpdump.pcap', as_attachment=True, download_name=os.path.basename(fpath))


@app.route('/api/recorder/snapshots/<filename>', methods=['DELETE'])
def api_recorder_delete(filename):
    if not flight_recorder.recorder.delete_snapshot(filename):
        return jsonify({'error': 'snapshot not found'}), 404
    _audit('flight_recorder.delete', filename)
    return jsonify({'deleted': True, 'filename': filename})


# ------------------------------------------------------------------ Live BPF Capture Profiles
_active_capture_profile = {'name': 'full', 'bpf': config.BPF or ''}


@app.route('/api/capture/profiles')
def api_capture_profiles():
    return jsonify({
        'active': _active_capture_profile['name'],
        'bpf': config.BPF or _active_capture_profile['bpf'],
        'profiles': flight_recorder.CAPTURE_PROFILES,
    })


@app.route('/api/capture/profile', methods=['POST'])
def api_capture_profile_set():
    body = _json_body()
    name = str(body.get('profile') or '').strip().lower()
    if name in flight_recorder.CAPTURE_PROFILES:
        bpf = flight_recorder.CAPTURE_PROFILES[name]['bpf']
    elif name == 'custom':
        bpf = str(body.get('bpf') or '').strip()[:300]
    else:
        return jsonify({'error': f'unknown capture profile: {name!r}'}), 400
    _active_capture_profile['name'] = name
    _active_capture_profile['bpf'] = bpf
    config.BPF = bpf
    _audit('capture.profile', name, {'bpf': bpf})
    return jsonify({'active': name, 'bpf': bpf, 'note': 'Profile saved (takes effect on next live interface capture start)'})


# ------------------------------------------------------------------ Multi-Protocol File Carver & Malware Triage
@app.route('/api/carver/objects')
def api_carver_objects():
    limit = _int_value(request.args.get('limit'), 60, minimum=1, maximum=200)
    return jsonify(carver.carve_live_artifacts(limit=limit))


@app.route('/api/carver/lookup', methods=['POST'])
def api_carver_lookup():
    body = _json_body()
    sha = str(body.get('sha256') or '').strip()
    try:
        res = carver.lookup_hash(sha)
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    _audit('carver.lookup', sha[:16], {'malicious': res.get('malicious')})
    return jsonify(res)


# ------------------------------------------------------------------ Encrypted Traffic Analysis (ETA - No Decryption)
@app.route('/api/eta/report')
def api_eta_report():
    return jsonify(eta.analyze_encrypted_traffic())


# ------------------------------------------------------------------ MITRE ATT&CK Coverage Matrix
_MITRE_TACTICS_ORDER = [
    'Reconnaissance',
    'Discovery',
    'Initial Access',
    'Lateral Movement',
    'Credential Access',
    'Collection',
    'Command and Control',
    'Exfiltration',
    'Impact',
]

_MITRE_TECHNIQUE_META = {
    'T1595.001': ('Active Scanning: IP Blocks', 'Reconnaissance'),
    'T1595.002': ('Vulnerability Scanning', 'Reconnaissance'),
    'T1046': ('Network Service Discovery', 'Discovery'),
    'T1018': ('Remote System Discovery', 'Discovery'),
    'T1021': ('Remote Services (Cleartext)', 'Lateral Movement'),
    'T1021.004': ('SSH / Malicious HASSH', 'Lateral Movement'),
    'T1552': ('Unsecured Credentials', 'Credential Access'),
    'T1040': ('Network Sniffing / Cleartext', 'Credential Access'),
    'T1557.002': ('ARP Cache Poisoning', 'Collection'),
    'T1071': ('Application Layer Protocol', 'Command and Control'),
    'T1071.001': ('Web Protocols / Malicious JA3', 'Command and Control'),
    'T1071.004': ('DNS Tunneling / C2', 'Command and Control'),
    'T1571': ('Non-Standard Port Beaconing', 'Command and Control'),
    'T1572': ('Protocol Tunneling', 'Command and Control'),
    'T1573': ('Encrypted Channel / Legacy TLS', 'Command and Control'),
    'T1568': ('Dynamic Resolution / NXDOMAIN', 'Command and Control'),
    'T1568.002': ('Domain Generation Algorithms', 'Command and Control'),
    'T1095': ('Non-Application Layer (ICMP)', 'Command and Control'),
    'T1041': ('Exfiltration Over C2 Channel', 'Exfiltration'),
    'T1048': ('Exfiltration Over Alt Protocol', 'Exfiltration'),
    'T1498.001': ('Direct Network Flood (RST)', 'Impact'),
}


@app.route('/api/mitre/matrix')
def api_mitre_matrix():
    """Return interactive MITRE ATT&CK coverage & live hit heatmap grouped by tactic."""
    engine = detections.get_active_engine()
    rules_list = engine.ruleset.rules if (engine and getattr(engine, 'ruleset', None)) else []
    techs = {}
    for tid, (tname, tactic) in _MITRE_TECHNIQUE_META.items():
        techs[tid] = {
            'id': tid, 'name': tname, 'tactic': tactic,
            'rules': [], 'hits': 0, 'max_severity': 'none', 'hosts': set(),
        }
    for rule in rules_list:
        for m in (getattr(rule, 'mitre', None) or []):
            tid = m.get('id') if isinstance(m, dict) else str(m)
            if not tid:
                continue
            if tid not in techs:
                tname = m.get('technique', tid) if isinstance(m, dict) else tid
                tactic = m.get('tactic', 'Command and Control') if isinstance(m, dict) else 'Command and Control'
                techs[tid] = {
                    'id': tid, 'name': tname, 'tactic': tactic,
                    'rules': [], 'hits': 0, 'max_severity': 'none', 'hosts': set(),
                }
            if rule.id not in techs[tid]['rules']:
                techs[tid]['rules'].append(rule.id)

    sev_rank = {'none': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
    with monitor_data['lock']:
        live_alerts = [dict(a) for a in monitor_data['alerts']]
    for al in live_alerts:
        sev = str(al.get('severity') or 'low').lower()
        for m in (al.get('mitre') or []):
            tid = m.get('id') if isinstance(m, dict) else str(m)
            if not tid:
                continue
            if tid not in techs:
                tname = m.get('technique', tid) if isinstance(m, dict) else tid
                tactic = m.get('tactic', 'Command and Control') if isinstance(m, dict) else 'Command and Control'
                techs[tid] = {
                    'id': tid, 'name': tname, 'tactic': tactic,
                    'rules': [], 'hits': 0, 'max_severity': 'none', 'hosts': set(),
                }
            entry = techs[tid]
            entry['hits'] += 1
            if sev_rank.get(sev, 0) > sev_rank.get(entry['max_severity'], 0):
                entry['max_severity'] = sev
            if al.get('src'):
                entry['hosts'].add(al['src'])

    columns = []
    for tactic in _MITRE_TACTICS_ORDER:
        t_items = []
        for entry in techs.values():
            if entry['tactic'] == tactic:
                t_items.append({
                    'id': entry['id'],
                    'name': entry['name'],
                    'tactic': entry['tactic'],
                    'rules': entry['rules'],
                    'rule_count': len(entry['rules']),
                    'hits': entry['hits'],
                    'max_severity': entry['max_severity'],
                    'hosts': sorted(entry['hosts'])[:10],
                })
        t_items.sort(key=lambda x: (-x['hits'], x['id']))
        if t_items:
            columns.append({
                'tactic': tactic,
                'total_hits': sum(x['hits'] for x in t_items),
                'techniques': t_items,
            })
    return jsonify({
        'columns': columns,
        'total_techniques': len(techs),
        'active_techniques': sum(1 for x in techs.values() if x['hits'] > 0),
        'total_alerts': len(live_alerts),
    })


# ------------------------------------------------------------------ 1-Click AI Auto-Investigate -> Case Builder
@app.route('/api/ai/investigate', methods=['POST'])
def api_ai_investigate():
    """Autonomously correlate an alert or host, run AI/deterministic triage, and create a Case with IOCs."""
    import base64 as _b64
    body = _json_body()
    alert_uid = (body.get('alert_uid') or '').strip()
    target_host = (body.get('host') or '').strip()

    with monitor_data['lock']:
        all_alerts = [dict(a) for a in monitor_data['alerts']]
        all_pkts = [dict(p) for p in monitor_data['packets']]

    primary = None
    if alert_uid:
        primary = next((a for a in all_alerts if a.get('uid') == alert_uid), None)
    if primary is None and all_alerts:
        sev_rank = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
        primary = max(all_alerts, key=lambda a: sev_rank.get(str(a.get('severity') or 'low').lower(), 0))
    if primary is None and not target_host:
        return jsonify({'error': 'no alerts or host available to investigate'}), 400

    focus_ip = target_host or (primary.get('src') if primary else '') or (primary.get('dst') if primary else '')
    related_alerts = [a for a in all_alerts if not focus_ip or a.get('src') == focus_ip or a.get('dst') == focus_ip][-20:]
    related_pkts = []
    for p in all_pkts:
        if focus_ip and p.get('src_ip') != focus_ip and p.get('dst_ip') != focus_ip:
            continue
        det = p.get('details') if isinstance(p.get('details'), dict) else {}
        related_pkts.append({
            'id': p.get('id'), 'protocol': p.get('protocol'), 'size': p.get('size'),
            'src_ip': p.get('src_ip'), 'dst_ip': p.get('dst_ip'),
            'src_port': p.get('src_port') or det.get('sport'),
            'dst_port': p.get('dst_port') or det.get('dport'),
            'dns_query': p.get('dns_query') or det.get('query') or det.get('dns_query'),
            'tls_sni': p.get('tls_sni') or det.get('sni'),
            'ja4': p.get('ja4') or det.get('ja4'),
            'hassh': p.get('hassh') or det.get('hassh'),
            'details': str(p.get('details') or '')[:160],
        })
    related_pkts = related_pkts[-25:]

    # Extract IOCs + deterministically decode any suspicious Base64 DNS labels
    iocs = []
    decoded_payloads = []
    if focus_ip:
        iocs.append(focus_ip)
    mitre_ids = set()
    for a in related_alerts:
        for ip in (a.get('src'), a.get('dst')):
            if ip and ip not in iocs:
                iocs.append(ip)
        for m in (a.get('mitre') or []):
            tid = m.get('id') if isinstance(m, dict) else str(m)
            if tid:
                mitre_ids.add(tid)
    for p in related_pkts:
        dom = p.get('dns_query') or ''
        if dom and len(dom) >= 32:
            if dom not in iocs:
                iocs.append(dom)
            label = dom.split('.')[0]
            if len(label) >= 16:
                try:
                    pad = '=' * (-len(label) % 4)
                    raw = _b64.b64decode(label + pad, validate=False)
                    txt = raw.decode('utf-8', errors='strict')
                    if sum(32 <= ord(ch) <= 126 for ch in txt) / max(1, len(txt)) > 0.85:
                        decoded_payloads.append({'domain': dom, 'decoded': txt[:200]})
                except Exception:
                    pass

    sev_rank = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
    top_sev = 'medium'
    for a in related_alerts:
        s = str(a.get('severity') or 'low').lower()
        if sev_rank.get(s, 0) > sev_rank.get(top_sev, 0):
            top_sev = s

    # Build rich structured deterministic fallback report
    title_base = (primary.get('title') or primary.get('type') or 'Automated Threat Investigation') if primary else f'Host Investigation: {focus_ip}'
    alert_bullets = '\n'.join(
        f"- [{str(a.get('severity') or 'low').upper()}] {a.get('rule_id') or 'ALERT'}: {a.get('title') or a.get('type') or 'Alert'} — {a.get('message') or ''} ({a.get('src') or '?'} → {a.get('dst') or '?'})"
        for a in related_alerts[-10:]
    ) or '- None correlated'
    pkt_protos = sorted({str(p.get('protocol') or 'UNK') for p in related_pkts})
    det_sections = [
        f'## 1. Executive Verdict\n- **Focus Host:** `{focus_ip or "capture"}` ({capture.classify_ip_scope(focus_ip) if focus_ip else "mixed"})\n- **Overall Severity:** `{top_sev.upper()}`\n- **Correlated Scope:** {len(related_alerts)} alerts · {len(related_pkts)} packets · Protocols: {", ".join(pkt_protos) or "N/A"}',
        f'## 2. Attack Kill-Chain & MITRE ATT&CK\n- **Techniques Observed:** {", ".join(sorted(mitre_ids)) or "None mapped"}\n\n{alert_bullets}',
        '## 3. Forensic Evidence & Decoded Payloads\n' + (
            '\n'.join(f'- **DNS Tunnel Decoded:** `{d["domain"]}` → `"{d["decoded"]}"`' for d in decoded_payloads)
            if decoded_payloads else '- No Base64 DNS tunnel payloads decoded in this window. Inspect full packet hex & Follow Stream in Packets.'
        ),
        f'## 4. Extracted Indicators of Compromise (IOCs)\n- {", ".join(f"`{x}`" for x in iocs[:16]) or "None"}',
        '## 5. Recommended Containment & Remediation Playbook\n'
        f'1. **Contain:** Apply a temporary containment block on `{focus_ip or "the offending host"}` via **Audit & Intel → Active Containment**.\n'
        '2. **Preserve Evidence:** Download the latest SHA-256 verified `.pcap` snapshot from **Audit & Intel → Flight Recorder**.\n'
        '3. **Rotate Credentials:** If cleartext protocols (FTP/SMTP/Telnet/HTTP/SNMP) were observed, rotate all exposed credentials immediately.\n'
        '4. **Share Intel:** Export this case as a **STIX 2.1 JSON** bundle for SIEM/EDR ingestion.',
    ]
    report = '\n\n'.join(det_sections)
    engine_used = 'deterministic'

    try:
        st = ai_analyzer.status()
        if st.get('available'):
            ctx_payload = {
                'focus_host': focus_ip,
                'host_scope': capture.classify_ip_scope(focus_ip) if focus_ip else 'mixed',
                'severity': top_sev,
                'mitre_techniques': sorted(mitre_ids),
                'iocs': iocs[:16],
                'decoded_dns_payloads': decoded_payloads,
                'alerts': [{'rule_id': a.get('rule_id'), 'severity': a.get('severity'), 'title': a.get('title'), 'message': a.get('message'), 'src': a.get('src'), 'dst': a.get('dst')} for a in related_alerts[-12:]],
                'sample_packets': related_pkts[-15:],
            }
            llm_out = ai_analyzer.chat([
                {'role': 'system', 'content': (
                    'You are WirePulse Autonomous Tier-1 SOC Investigator. Write a comprehensive, structured incident investigation report with these exact Markdown sections:\n'
                    '## 1. Executive Verdict & Confidence\n'
                    '## 2. Attack Kill-Chain & MITRE ATT&CK Timeline\n'
                    '## 3. Forensic Evidence & Decoded Payloads\n'
                    '## 4. Extracted IOCs\n'
                    '## 5. Containment & Remediation Playbook\n'
                    'Be concrete, cite exact IPs, ports, rule IDs, and decoded payloads. Keep it clear and actionable (350-650 words).'
                )},
                {'role': 'user', 'content': json.dumps(ctx_payload)},
            ], temperature=0.2, max_tokens=2800).strip()
            if llm_out:
                report = llm_out
                engine_used = f"{st.get('preset') or st.get('provider')}/{st.get('model')}"
    except Exception:
        pass

    cm = cases.get_case_manager()
    created_case = cm.create(
        title=f'[AI] {title_base} ({focus_ip})' if focus_ip else f'[AI] {title_base}',
        severity=top_sev,
        summary=report[:8000],
        hosts=[focus_ip] if focus_ip else [],
        alert_uids=[a.get('uid') for a in related_alerts if a.get('uid')],
        iocs=iocs[:20],
    )
    created_case = cm.update(
        created_case['id'],
        add_note=f'Auto-investigated by {engine_used}. MITRE: {", ".join(sorted(mitre_ids)) or "N/A"}.',
    ) or created_case
    _audit('ai.investigate', created_case['id'], {'host': focus_ip, 'engine': engine_used, 'iocs': len(iocs)})
    return jsonify({
        'case': created_case,
        'engine': engine_used,
        'report': report,
        'iocs': iocs[:20],
        'decoded_payloads': decoded_payloads,
        'mitre': sorted(mitre_ids),
    }), 201
