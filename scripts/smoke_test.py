#!/usr/bin/env python3
"""End-to-end smoke test: CLI version, PCAP report, live replay server, auth, API, SSE.

Runs entirely offline against samples/demo.pcap and a temporary data directory.
Usage: python3 scripts/smoke_test.py
"""
import base64
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENTRY = os.path.join(ROOT, 'advanced_packet_monitor.py')
DEMO = os.path.join(ROOT, 'samples', 'demo.pcap')
PASSWORD = 'smoke-test-password'


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


def run(cmd, env=None, timeout=120):
    proc = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout + '\n' + proc.stderr + '\n')
        raise SystemExit(f'command failed ({proc.returncode}): {" ".join(cmd)}')
    return proc.stdout


def request(base, path, method='GET', body=None, headers=None, opener=None):
    url = base + path
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode()
        hdrs.setdefault('Content-Type', 'application/json')
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with (opener or urllib.request.build_opener()).open(req, timeout=10) as resp:
            raw = resp.read()
            return resp.status, dict(resp.headers), raw
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


def get_json(base, path, **kw):
    status, headers, raw = request(base, path, **kw)
    try:
        return status, headers, json.loads(raw.decode() or 'null')
    except ValueError:
        return status, headers, raw.decode(errors='replace')


def main():
    tmp = tempfile.mkdtemp(prefix='netmon-smoke-')
    env = dict(os.environ, NETMON_DATA_DIR=os.path.join(tmp, 'data'), NETMON_PERSIST='1')
    server = None
    try:
        # 1. CLI version
        out = run([sys.executable, ENTRY, '--version'], env=env)
        assert '4.0.0' in out, out
        print('[ok] --version ->', out.strip())

        # 2. Offline PCAP analysis
        report = os.path.join(tmp, 'report.txt')
        run([sys.executable, ENTRY, '--pcap', DEMO, '--skip', 'packets', '-o', report], env=env)
        text = open(report, encoding='utf-8', errors='replace').read()
        assert 'END OF REPORT' in text, 'report missing end marker'
        assert 'HTTP' in text, 'report missing HTTP section'
        print(f'[ok] --pcap report ({len(text)} bytes)')

        # 3. Start replay server
        port = free_port()
        base = f'http://127.0.0.1:{port}'
        server_log = open(os.path.join(tmp, 'server.log'), 'w')
        server = subprocess.Popen(
            [sys.executable, ENTRY, '--replay', DEMO, '--host', '127.0.0.1', '--port', str(port),
             '--password', PASSWORD, '--server', 'werkzeug'],
            cwd=ROOT, env=env, stdout=server_log, stderr=subprocess.STDOUT,
        )
        deadline = time.time() + 30
        healthy = False
        while time.time() < deadline:
            if server.poll() is not None:
                break
            try:
                status, _h, body = get_json(base, '/healthz')
                if status == 200 and body.get('status') == 'ok':
                    healthy = True
                    break
            except Exception:
                pass
            time.sleep(0.25)
        if not healthy:
            server_log.flush()
            sys.stderr.write(open(os.path.join(tmp, 'server.log')).read())
            raise SystemExit('server did not become healthy')
        print('[ok] server healthy on', base)

        # 4. Unauthenticated API -> 401; HTML -> redirect to /login
        status, headers, _ = request(base, '/api/full-stats')
        assert status == 401 and 'Basic' in headers.get('WWW-Authenticate', ''), (status, headers)
        print('[ok] unauthenticated API rejected with 401')

        # 5. Login (JSON) -> session cookie + CSRF
        status, headers, body = get_json(base, '/login', method='POST',
                                         body={'username': 'admin', 'password': PASSWORD})
        assert status == 200 and body.get('ok') and body.get('csrf_token'), (status, body)
        cookie = headers.get('Set-Cookie', '').split(';', 1)[0]
        csrf = body['csrf_token']
        opener = urllib.request.build_opener()
        opener.addheaders = [('Cookie', cookie)]
        status, _h, session = get_json(base, '/api/session', opener=opener)
        assert status == 200 and session['via'] == 'session' and session['version'] == '4.0.0', session
        print('[ok] login + session cookie + CSRF token')

        # 6. Wait for replay to produce detections
        alerts = []
        deadline = time.time() + 20
        while time.time() < deadline:
            status, _h, body = get_json(base, '/api/alerts?limit=300', opener=opener)
            if status == 200 and body.get('alerts'):
                alerts = body['alerts']
                break
            time.sleep(0.25)
        assert alerts, 'replay produced no alerts'
        rule_ids = {a.get('rule_id') for a in alerts}
        assert 'NETMON-006' in rule_ids, rule_ids
        print(f'[ok] replay alerts: {len(alerts)} alerts, rules {sorted(r for r in rule_ids if r)}')

        # 7. full-stats shape
        status, _h, full = get_json(base, '/api/full-stats', opener=opener)
        assert status == 200 and full['version'] == '4.0.0'
        assert full['detections']['rules_loaded'] >= 18
        for key in ('packets', 'devices', 'alerts', 'stats', 'alert_counts', 'paused', 'hygiene'):
            assert key in full, key
        print('[ok] /api/full-stats v3 shape')

        # 8. Alert lifecycle + suppression (CSRF protected)
        uid = alerts[0]['uid']
        status, _h, _b = request(base, f'/api/alerts/{uid}', method='PATCH',
                                 body={'status': 'acked', 'note': 'smoke'}, opener=opener)
        assert status == 403, 'cookie mutation without CSRF must be rejected'
        status, _h, updated = get_json(base, f'/api/alerts/{uid}', method='PATCH',
                                       body={'status': 'acked', 'note': 'smoke'},
                                       headers={'X-CSRF-Token': csrf}, opener=opener)
        assert status == 200 and updated['status'] == 'acked' and updated['note'] == 'smoke', updated
        status, _h, sup = get_json(base, f'/api/alerts/{uid}/suppress', method='POST',
                                   body={'minutes': 5}, headers={'X-CSRF-Token': csrf}, opener=opener)
        assert status == 201 and sup['suppression']['rule_id'], sup
        sid = sup['suppression']['id']
        status, _h, _b = get_json(base, f'/api/suppressions/{sid}', method='DELETE',
                                  headers={'X-CSRF-Token': csrf}, opener=opener)
        assert status == 200
        print('[ok] alert PATCH, CSRF enforcement and suppression')

        # 9. Rules + validation
        status, _h, rules = get_json(base, '/api/rules', opener=opener)
        assert status == 200 and rules['total'] >= 18 and rules['enabled'] >= 18
        status, _h, val = get_json(base, '/api/rules/validate', method='POST',
                                   body={'id': 'SMOKE-1', 'title': 'Smoke', 'severity': 'low', 'event': 'dns_query',
                                         'when': {'all': [{'field': 'domain', 'endswith': '.smoke'}]}},
                                   headers={'X-CSRF-Token': csrf}, opener=opener)
        assert status == 200 and val['valid'] is True, val
        print('[ok] rules API')

        # 10. Token auth
        status, _h, tok = get_json(base, '/api/tokens', method='POST', body={'label': 'smoke'},
                                   headers={'X-CSRF-Token': csrf}, opener=opener)
        assert status == 201 and tok['token'].startswith('nm_'), tok
        status, _h, cfg = get_json(base, '/api/config', headers={'Authorization': 'Bearer ' + tok['token']})
        assert status == 200 and cfg['version'] == '4.0.0' and 'api_key' not in json.dumps(cfg).lower()
        status, _h, _b = get_json(base, f"/api/tokens/{tok['id']}", method='DELETE',
                                  headers={'X-CSRF-Token': csrf}, opener=opener)
        assert status == 200
        status, _h, _b = get_json(base, '/api/config', headers={'Authorization': 'Bearer ' + tok['token']})
        assert status == 401
        print('[ok] API token create/use/revoke')

        # 11. Metrics with Basic auth
        basic = 'Basic ' + base64.b64encode(f'admin:{PASSWORD}'.encode()).decode()
        status, _h, raw = request(base, '/metrics', headers={'Authorization': basic})
        assert status == 200 and b'netmon_build_info{version="4.0.0"} 1' in raw
        assert b'netmon_alerts_raised_total' in raw
        print('[ok] /metrics')

        # 12. Incident report (markdown) + packet search + pause/resume
        status, headers, raw = request(base, '/api/incident?format=md', opener=opener)
        assert status == 200 and b'# WirePulse Incident Report' in raw and b'NETMON-006' in raw
        status, _h, found = get_json(base, '/api/packets/search?q=demo&limit=5', opener=opener)
        assert status == 200 and 'packets' in found
        status, _h, paused = get_json(base, '/api/capture/pause', method='POST',
                                      headers={'X-CSRF-Token': csrf}, opener=opener)
        assert status == 200 and paused['paused'] is True
        status, _h, resumed = get_json(base, '/api/capture/resume', method='POST',
                                       headers={'X-CSRF-Token': csrf}, opener=opener)
        assert status == 200 and resumed['paused'] is False
        print('[ok] incident report, packet search, pause/resume')

        # 13. SSE stream delivers hello + stats
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=15)
        conn.request('GET', '/api/events', headers={'Cookie': cookie, 'Accept': 'text/event-stream'})
        resp = conn.getresponse()
        assert resp.status == 200 and 'text/event-stream' in resp.getheader('Content-Type', '')
        buf = b''
        deadline = time.time() + 12
        while time.time() < deadline and b'event: stats' not in buf:
            chunk = resp.fp.read1(4096)
            if not chunk:
                break
            buf += chunk
        conn.close()
        assert b'event: hello' in buf and b'event: stats' in buf, buf[:400]
        print('[ok] SSE /api/events delivers hello + stats')

        print('\nSMOKE TEST PASSED')
    finally:
        if server is not None and server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    main()
