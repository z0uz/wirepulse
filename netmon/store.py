"""SQLite persistence: devices, alerts, DNS queries, HTTP requests, visited sites, API tokens
and alert suppression rules survive restarts."""
import json
import logging
import os
import queue
import sqlite3
import threading
import time
import uuid
from datetime import datetime

from netmon import config
from netmon.state import monitor_data

log = logging.getLogger('netmon.store')
MAX_SITES = 5000

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (key TEXT PRIMARY KEY, ip TEXT, mac TEXT, name TEXT, vendor TEXT,
    first_seen TEXT, last_seen TEXT, packets INTEGER, bytes INTEGER);
CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY, ts TEXT, type TEXT, severity TEXT, message TEXT);
CREATE TABLE IF NOT EXISTS dns (id INTEGER PRIMARY KEY, ts TEXT, client TEXT, domain TEXT);
CREATE TABLE IF NOT EXISTS http (id INTEGER PRIMARY KEY, ts TEXT, src TEXT, dst TEXT, kind TEXT, method TEXT,
    host TEXT, path TEXT, status TEXT, user_agent TEXT);
CREATE TABLE IF NOT EXISTS sites (domain TEXT PRIMARY KEY, type TEXT, count INTEGER, last_seen TEXT);
CREATE TABLE IF NOT EXISTS api_tokens (id INTEGER PRIMARY KEY, label TEXT, token_hash TEXT UNIQUE, role TEXT,
    created TEXT, last_used TEXT, revoked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS suppressions (id TEXT PRIMARY KEY, rule_id TEXT, src TEXT, dst TEXT, until REAL,
    minutes INTEGER, created TEXT, note TEXT);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS dns_domain ON dns(domain);
CREATE INDEX IF NOT EXISTS http_host ON http(host);
"""

# Columns added to the alerts table in v3 (migrated in place on existing databases)
ALERT_COLUMNS = [
    ('uid', 'TEXT'), ('rule_id', 'TEXT'), ('status', "TEXT DEFAULT 'new'"), ('mitre', 'TEXT'),
    ('src', 'TEXT'), ('dst', 'TEXT'), ('fingerprint', 'TEXT'), ('note', "TEXT DEFAULT ''"),
    ('updated_at', 'TEXT'),
]

HISTORY = {
    'alerts': ('alerts', ['uid', 'ts', 'type', 'severity', 'message', 'rule_id', 'status', 'mitre'],
               ['type', 'message', 'rule_id', 'src', 'dst', 'mitre'], 'id'),
    'dns': ('dns', ['ts', 'client', 'domain'], ['client', 'domain'], 'id'),
    'http': ('http', ['ts', 'src', 'dst', 'kind', 'method', 'host', 'path', 'status', 'user_agent'],
             ['src', 'dst', 'host', 'path', 'user_agent'], 'id'),
    'devices': ('devices', ['ip', 'mac', 'name', 'vendor', 'first_seen', 'last_seen', 'packets', 'bytes'],
                ['ip', 'mac', 'name', 'vendor'], 'last_seen'),
    'sites': ('sites', ['domain', 'type', 'count', 'last_seen'], ['domain'], 'last_seen'),
}


def _parse_mitre(raw):
    if not raw:
        return []
    if isinstance(raw, list):
        return raw
    try:
        value = json.loads(raw)
        return value if isinstance(value, list) else []
    except (ValueError, TypeError):
        return []


class Store:
    def __init__(self, path=None):
        self.path = path or config.DB_PATH
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self.q = queue.Queue(maxsize=50000)
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.executescript(SCHEMA)
        self.db_lock = threading.Lock()
        self._migrate()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _migrate(self):
        with self.db_lock, self.db:
            cols = {row[1] for row in self.db.execute('PRAGMA table_info(alerts)').fetchall()}
            for name, ddl in ALERT_COLUMNS:
                if name not in cols:
                    self.db.execute(f'ALTER TABLE alerts ADD COLUMN {name} {ddl}')
            self.db.execute("UPDATE alerts SET uid = 'legacy-' || id WHERE uid IS NULL")
            self.db.execute("UPDATE alerts SET status = 'new' WHERE status IS NULL")
            self.db.execute('CREATE UNIQUE INDEX IF NOT EXISTS alerts_uid ON alerts(uid)')

    # called from the capture thread: never blocks on disk
    def enqueue(self, kind, item):
        try:
            self.q.put_nowait((kind, item))
        except queue.Full:
            pass

    def flush(self):
        rows = {'alert': [], 'dns': [], 'http': []}
        while True:
            try:
                kind, item = self.q.get_nowait()
            except queue.Empty:
                break
            if kind in rows:
                rows[kind].append(item)
        with monitor_data['lock']:
            devices = [dict(d) for d in monitor_data['devices'].values()]
            sites = monitor_data['visited_sites']
            if len(sites) > MAX_SITES:
                for dom, _ in sorted(sites.items(), key=lambda kv: kv[1]['last_seen'] or '')[:len(sites) - MAX_SITES]:
                    del sites[dom]
            site_rows = [(d, v['type'], v['count'], v['last_seen']) for d, v in sites.items()]
        from netmon.enrich import vendor
        with self.db_lock, self.db:
            alert_rows = []
            for a in rows['alert']:
                ts = a.get('timestamp') or a.get('ts') or datetime.now().isoformat(timespec='seconds')
                alert_rows.append((
                    a.get('uid') or 'legacy-' + uuid.uuid4().hex[:10], ts, a.get('type') or a.get('title'),
                    a.get('severity'), a.get('message'), a.get('rule_id'), a.get('status', 'new'),
                    json.dumps(a.get('mitre') or []), a.get('src', ''), a.get('dst', ''),
                    a.get('fingerprint', ''), a.get('note', ''), a.get('updated_at') or ts,
                ))
            self.db.executemany(
                'INSERT OR IGNORE INTO alerts(uid, ts, type, severity, message, rule_id, status, mitre, src, dst, '
                'fingerprint, note, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)', alert_rows)
            self.db.executemany('INSERT INTO dns(ts,client,domain) VALUES (?,?,?)', rows['dns'])
            self.db.executemany('INSERT INTO http(ts,src,dst,kind,method,host,path,status,user_agent) VALUES (?,?,?,?,?,?,?,?,?)',
                                rows['http'])
            self.db.executemany(
                'INSERT INTO devices VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET ip=excluded.ip, '
                'mac=excluded.mac, name=excluded.name, vendor=excluded.vendor, last_seen=excluded.last_seen, '
                'packets=excluded.packets, bytes=excluded.bytes',
                [(d.get('mac') if d.get('mac') not in (None, 'unknown') else d.get('ip'), d.get('ip'), d.get('mac'),
                  d.get('name'), vendor(d.get('mac')), d.get('first_seen'), d.get('last_seen'),
                  d.get('packets_sent', 0) + d.get('packets_received', 0),
                  d.get('bytes_sent', 0) + d.get('bytes_received', 0)) for d in devices])
            self.db.executemany('INSERT INTO sites VALUES (?,?,?,?) ON CONFLICT(domain) DO UPDATE SET '
                                'type=excluded.type, count=excluded.count, last_seen=excluded.last_seen', site_rows)

    def restore(self):
        """Load recent alerts and visited sites back into the dashboard after a restart"""
        with self.db_lock:
            alerts = self.db.execute(
                'SELECT uid, ts, type, severity, message, rule_id, status, mitre, src, dst, note FROM alerts '
                'ORDER BY id DESC LIMIT 50').fetchall()
            sites = self.db.execute('SELECT domain,type,count,last_seen FROM sites ORDER BY last_seen DESC LIMIT 500').fetchall()
        with monitor_data['lock']:
            for uid, ts, typ, sev, msg, rule_id, status, mitre, src, dst, note in reversed(alerts):
                monitor_data['alerts'].append({
                    'uid': uid, 'timestamp': ts, 'type': typ, 'title': typ, 'severity': sev, 'message': msg,
                    'rule_id': rule_id or '', 'status': status or 'new', 'mitre': _parse_mitre(mitre),
                    'src': src or '', 'dst': dst or '', 'note': note or '', 'restored': True,
                })
            for dom, typ, cnt, last in sites:
                s = monitor_data['visited_sites'][dom]
                s.update(type=typ, count=cnt, last_seen=last)
        return len(alerts), len(sites)

    def search(self, kind, q='', limit=200, offset=0):
        table, cols, searchable, order = HISTORY[kind]
        sql = f'SELECT {",".join(cols)} FROM {table}'
        args = []
        if q:
            sql += ' WHERE ' + ' OR '.join(f'{c} LIKE ?' for c in searchable)
            args = [f'%{q}%'] * len(searchable)
        sql += f' ORDER BY {order} DESC LIMIT ? OFFSET ?'
        args += [max(1, min(int(limit), 2000)), max(0, int(offset))]
        with self.db_lock:
            rows = [dict(zip(cols, r)) for r in self.db.execute(sql, args).fetchall()]
        for row in rows:
            if 'mitre' in row:
                row['mitre'] = _parse_mitre(row['mitre'])
        return rows

    # ------------------------------------------------------------ alert lifecycle
    _ALERT_FIELDS = ('uid', 'ts', 'type', 'severity', 'message', 'rule_id', 'status', 'mitre', 'src', 'dst',
                     'fingerprint', 'note', 'updated_at')

    def _alert_dict(self, row):
        d = dict(zip(self._ALERT_FIELDS, row))
        d['mitre'] = _parse_mitre(d.get('mitre'))
        d['title'] = d.get('type') or ''
        d['timestamp'] = d.get('ts')
        return d

    def list_alerts(self, status=None, severity=None, rule_id=None, q='', limit=200, offset=0):
        sql = f'SELECT {",".join(self._ALERT_FIELDS)} FROM alerts'
        clauses, args = [], []
        if status:
            clauses.append('status = ?')
            args.append(status)
        if severity:
            clauses.append('severity = ?')
            args.append(severity)
        if rule_id:
            clauses.append('rule_id = ?')
            args.append(rule_id)
        if q:
            clauses.append('(' + ' OR '.join(f'{c} LIKE ?' for c in ('type', 'message', 'rule_id', 'src', 'dst', 'mitre')) + ')')
            args += [f'%{q}%'] * 6
        if clauses:
            sql += ' WHERE ' + ' AND '.join(clauses)
        sql += ' ORDER BY id DESC LIMIT ? OFFSET ?'
        args += [max(1, min(int(limit or 200), 2000)), max(0, int(offset or 0))]
        with self.db_lock:
            rows = self.db.execute(sql, args).fetchall()
        return [self._alert_dict(r) for r in rows]

    def get_alert(self, uid):
        with self.db_lock:
            row = self.db.execute(f'SELECT {",".join(self._ALERT_FIELDS)} FROM alerts WHERE uid = ?', (uid,)).fetchone()
        return self._alert_dict(row) if row else None

    def update_alert(self, uid, status=None, note=None, updated_at=None):
        sets, args = [], []
        if status is not None:
            sets.append('status = ?')
            args.append(status)
        if note is not None:
            sets.append('note = ?')
            args.append(note)
        sets.append('updated_at = ?')
        args.append(updated_at or datetime.now().isoformat(timespec='seconds'))
        args.append(uid)
        with self.db_lock, self.db:
            cur = self.db.execute(f'UPDATE alerts SET {", ".join(sets)} WHERE uid = ?', args)
        return cur.rowcount > 0

    def alert_counts(self):
        out = {'new': 0, 'acked': 0, 'resolved': 0}
        with self.db_lock:
            for status, count in self.db.execute('SELECT status, COUNT(*) FROM alerts GROUP BY status').fetchall():
                out[status or 'new'] = count
        return out

    def count_alerts(self):
        with self.db_lock:
            return self.db.execute('SELECT COUNT(*) FROM alerts').fetchone()[0]

    # ------------------------------------------------------------ suppressions
    def list_suppressions(self):
        with self.db_lock:
            rows = self.db.execute(
                'SELECT id, rule_id, src, dst, until, minutes, created, note FROM suppressions ORDER BY created').fetchall()
        keys = ('id', 'rule_id', 'src', 'dst', 'until', 'minutes', 'created', 'note')
        return [dict(zip(keys, r)) for r in rows]

    def add_suppression(self, sup):
        with self.db_lock, self.db:
            self.db.execute(
                'INSERT OR REPLACE INTO suppressions(id, rule_id, src, dst, until, minutes, created, note) '
                'VALUES (?,?,?,?,?,?,?,?)',
                (sup['id'], sup.get('rule_id', '*'), sup.get('src', ''), sup.get('dst', ''),
                 sup.get('until', 0), sup.get('minutes', 60), sup.get('created', ''), sup.get('note', '')))

    def delete_suppression(self, sup_id):
        with self.db_lock, self.db:
            cur = self.db.execute('DELETE FROM suppressions WHERE id = ?', (sup_id,))
        return cur.rowcount > 0

    # ------------------------------------------------------------ API tokens
    def create_token(self, label, token_hash, role='admin'):
        created = datetime.now().isoformat(timespec='seconds')
        with self.db_lock, self.db:
            cur = self.db.execute(
                'INSERT INTO api_tokens(label, token_hash, role, created, revoked) VALUES (?,?,?,?,0)',
                (label or 'token', token_hash, role or 'admin', created))
        return {'id': cur.lastrowid, 'label': label or 'token', 'role': role or 'admin', 'created': created,
                'last_used': None, 'revoked': 0}

    def list_tokens(self):
        with self.db_lock:
            rows = self.db.execute(
                'SELECT id, label, role, created, last_used, revoked FROM api_tokens ORDER BY id DESC').fetchall()
        keys = ('id', 'label', 'role', 'created', 'last_used', 'revoked')
        return [dict(zip(keys, r)) for r in rows]

    def find_token(self, token_hash):
        with self.db_lock:
            row = self.db.execute(
                'SELECT id, label, role, created, last_used, revoked FROM api_tokens WHERE token_hash = ? AND revoked = 0',
                (token_hash,)).fetchone()
        if not row:
            return None
        return dict(zip(('id', 'label', 'role', 'created', 'last_used', 'revoked'), row))

    def touch_token(self, token_id):
        with self.db_lock, self.db:
            self.db.execute('UPDATE api_tokens SET last_used = ? WHERE id = ?',
                            (datetime.now().isoformat(timespec='seconds'), token_id))

    def revoke_token(self, token_id):
        with self.db_lock, self.db:
            cur = self.db.execute('UPDATE api_tokens SET revoked = 1 WHERE id = ?', (token_id,))
        return cur.rowcount > 0

    def run(self, interval=10):
        while True:
            time.sleep(interval)
            try:
                self.flush()
            except Exception:
                log.exception('history flush failed')


store = None


def start():
    global store
    if not config.PERSIST:
        return None
    if store is not None:
        return store
    store = Store()
    n_alerts, n_sites = store.restore()
    threading.Thread(target=store.run, daemon=True, name='store').start()
    print(f"[+] History database: {store.path} (restored {n_alerts} alerts, {n_sites} sites)")
    return store


def enqueue(kind, item):
    if store is not None:
        store.enqueue(kind, item)
