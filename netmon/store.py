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
    scopes TEXT, expires_at TEXT, created TEXT, last_used TEXT, revoked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS suppressions (id TEXT PRIMARY KEY, rule_id TEXT, src TEXT, dst TEXT, until REAL,
    minutes INTEGER, created TEXT, note TEXT);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS dns_domain ON dns(domain);
CREATE INDEX IF NOT EXISTS dns_client ON dns(client);
CREATE INDEX IF NOT EXISTS http_host ON http(host);
CREATE INDEX IF NOT EXISTS http_src ON http(src);
CREATE INDEX IF NOT EXISTS sites_last_seen ON sites(last_seen);
"""

# Columns added to the alerts table in v3 (migrated in place on existing databases)
ALERT_COLUMNS = [
    ('uid', 'TEXT'), ('rule_id', 'TEXT'), ('status', "TEXT DEFAULT 'new'"), ('mitre', 'TEXT'),
    ('src', 'TEXT'), ('dst', 'TEXT'), ('fingerprint', 'TEXT'), ('note', "TEXT DEFAULT ''"),
    ('updated_at', 'TEXT'),
]

TOKEN_COLUMNS = [('scopes', 'TEXT'), ('expires_at', 'TEXT')]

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
        self.closed = False
        try:
            self.db.execute('PRAGMA journal_mode=WAL')
            self.db.execute('PRAGMA synchronous=NORMAL')
            self.db.execute('PRAGMA busy_timeout=5000')
        except sqlite3.Error:
            pass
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
            self.db.execute('CREATE INDEX IF NOT EXISTS alerts_status ON alerts(status)')
            self.db.execute('CREATE INDEX IF NOT EXISTS alerts_fingerprint ON alerts(fingerprint)')
            token_cols = {row[1] for row in self.db.execute('PRAGMA table_info(api_tokens)').fetchall()}
            for name, ddl in TOKEN_COLUMNS:
                if name not in token_cols:
                    self.db.execute(f'ALTER TABLE api_tokens ADD COLUMN {name} {ddl}')

    def close(self):
        """Close the SQLite connection (idempotent)."""
        with self.db_lock:
            if self.closed:
                return
            self.closed = True
            try:
                self.db.close()
            except sqlite3.Error:
                pass

    # called from the capture thread: never blocks on disk
    def enqueue(self, kind, item):
        try:
            self.q.put_nowait((kind, item))
        except queue.Full:
            pass

    def flush(self):
        if self.closed:
            return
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
        with self.db_lock:
            if self.closed:
                return
            alert_rows = []
            for a in rows['alert']:
                ts = a.get('timestamp') or a.get('ts') or datetime.now().isoformat(timespec='seconds')
                alert_rows.append((
                    a.get('uid') or 'legacy-' + uuid.uuid4().hex[:10], ts, a.get('type') or a.get('title'),
                    a.get('severity'), a.get('message'), a.get('rule_id'), a.get('status', 'new'),
                    json.dumps(a.get('mitre') or []), a.get('src', ''), a.get('dst', ''),
                    a.get('fingerprint', ''), a.get('note', ''), a.get('updated_at') or ts,
                ))
            with self.db:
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
        self._mirror_external_backend(rows)

    def _mirror_external_backend(self, rows):
        """Best-effort mirror of queued telemetry to an optional external export backend."""
        selected = os.environ.get('NETMON_STORAGE_BACKEND', 'sqlite').strip().lower()
        if selected in ('', 'sqlite'):
            return
        try:
            from netmon import storage_backends
            backend = storage_backends.get_backend(selected)
            if rows.get('alert'):
                backend.write_events('alerts', rows['alert'])
            if rows.get('dns'):
                backend.write_events('dns', [{'ts': t, 'client': c, 'domain': d} for t, c, d in rows['dns']])
            if rows.get('http'):
                backend.write_events('http', [
                    {'ts': t, 'src': s, 'dst': d, 'kind': k, 'method': m, 'host': h, 'path': p,
                     'status': st, 'user_agent': ua}
                    for t, s, d, k, m, h, p, st, ua in rows['http']
                ])
        except Exception as exc:
            log.warning('External telemetry backend mirror failed: %s', exc)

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
        try:
            limit_n = int(limit)
        except (TypeError, ValueError):
            limit_n = 200
        try:
            offset_n = int(offset)
        except (TypeError, ValueError):
            offset_n = 0
        sql += f' ORDER BY {order} DESC LIMIT ? OFFSET ?'
        args += [max(1, min(limit_n, 2000)), max(0, offset_n)]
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

    def list_alert_groups(self, status=None, severity=None, rule_id=None, q='', limit=200, offset=0):
        """Return alerts grouped by fingerprint (fallback rule/src/dst) with counts and time span."""
        where, args = [], []
        if status:
            where.append('status = ?')
            args.append(status)
        if severity:
            where.append('severity = ?')
            args.append(severity)
        if rule_id:
            where.append('rule_id = ?')
            args.append(rule_id)
        if q:
            where.append('(' + ' OR '.join(f'{c} LIKE ?' for c in ('type', 'message', 'rule_id', 'src', 'dst', 'mitre')) + ')')
            args += [f'%{q}%'] * 6
        clause = (' WHERE ' + ' AND '.join(where)) if where else ''
        group_expr = ("COALESCE(NULLIF(fingerprint, ''), "
                      "COALESCE(rule_id, '') || '|' || COALESCE(src, '') || '|' || COALESCE(dst, ''))")
        try:
            limit_n = max(1, min(int(limit or 200), 2000))
        except (TypeError, ValueError):
            limit_n = 200
        try:
            offset_n = max(0, int(offset or 0))
        except (TypeError, ValueError):
            offset_n = 0
        sql = (f'SELECT {group_expr} AS gkey, COUNT(*) AS cnt, MIN(ts) AS first_seen, '
               f'MAX(ts) AS last_seen, MAX(id) AS latest_id FROM alerts{clause} '
               f'GROUP BY gkey ORDER BY last_seen DESC LIMIT ? OFFSET ?')
        with self.db_lock:
            if self.closed:
                return []
            groups = self.db.execute(sql, args + [limit_n, offset_n]).fetchall()
            if not groups:
                return []
            ids = [g[4] for g in groups]
            placeholders = ','.join('?' for _ in ids)
            id_rows = self.db.execute(
                f'SELECT id, {",".join(self._ALERT_FIELDS)} FROM alerts WHERE id IN ({placeholders})', ids).fetchall()
        by_id = {row[0]: self._alert_dict(row[1:]) for row in id_rows}
        out = []
        for gkey, count, first_seen, last_seen, latest_id in groups:
            alert = by_id.get(latest_id)
            if alert is None:
                continue
            alert = dict(alert)
            alert.update({'count': count, 'first_seen': first_seen, 'last_seen': last_seen, 'group_key': gkey})
            out.append(alert)
        return out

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
    @staticmethod
    def _token_row(row):
        keys = ('id', 'label', 'role', 'scopes', 'expires_at', 'created', 'last_used', 'revoked')
        item = dict(zip(keys, row))
        raw_scopes = item.get('scopes')
        if raw_scopes:
            try:
                parsed = json.loads(raw_scopes)
                item['scopes'] = parsed if isinstance(parsed, list) else None
            except (TypeError, ValueError):
                item['scopes'] = None
        else:
            item['scopes'] = None
        return item

    def create_token(self, label, token_hash, role='admin', scopes=None, expires_at=None):
        created = datetime.now().isoformat(timespec='seconds')
        scopes_json = json.dumps(sorted(set(scopes))) if scopes is not None else None
        with self.db_lock, self.db:
            cur = self.db.execute(
                'INSERT INTO api_tokens(label, token_hash, role, scopes, expires_at, created, revoked) '
                'VALUES (?,?,?,?,?,?,0)',
                (label or 'token', token_hash, role or 'admin', scopes_json, expires_at, created))
        return {'id': cur.lastrowid, 'label': label or 'token', 'role': role or 'admin',
                'scopes': sorted(set(scopes)) if scopes is not None else None,
                'expires_at': expires_at, 'created': created, 'last_used': None, 'revoked': 0}

    def list_tokens(self):
        with self.db_lock:
            rows = self.db.execute(
                'SELECT id, label, role, scopes, expires_at, created, last_used, revoked '
                'FROM api_tokens ORDER BY id DESC').fetchall()
        return [self._token_row(r) for r in rows]

    def find_token(self, token_hash):
        with self.db_lock:
            row = self.db.execute(
                'SELECT id, label, role, scopes, expires_at, created, last_used, revoked '
                'FROM api_tokens WHERE token_hash = ? AND revoked = 0',
                (token_hash,)).fetchone()
        if not row:
            return None
        return self._token_row(row)

    def touch_token(self, token_id):
        with self.db_lock, self.db:
            self.db.execute('UPDATE api_tokens SET last_used = ? WHERE id = ?',
                            (datetime.now().isoformat(timespec='seconds'), token_id))

    def revoke_token(self, token_id):
        with self.db_lock, self.db:
            cur = self.db.execute('UPDATE api_tokens SET revoked = 1 WHERE id = ?', (token_id,))
        return cur.rowcount > 0

    def prune(self, retention_days=None, now=None):
        """Delete history rows older than retention_days (0/negative disables pruning)."""
        days = config.RETENTION_DAYS if retention_days is None else retention_days
        try:
            days = float(days)
        except (TypeError, ValueError):
            days = 0
        if days <= 0:
            return {}
        cutoff = datetime.fromtimestamp((time.time() if now is None else now) - days * 86400).isoformat()
        removed = {}
        with self.db_lock:
            if self.closed:
                return {}
            with self.db:
                for table, column, extra in (
                    ('alerts', 'ts', ''),
                    ('dns', 'ts', ''),
                    ('http', 'ts', ''),
                    ('sites', 'last_seen', ''),
                    ('devices', 'last_seen', ''),
                ):
                    cur = self.db.execute(
                        f'DELETE FROM {table} WHERE {column} IS NOT NULL AND {column} < ?{extra}', (cutoff,))
                    removed[table] = cur.rowcount
        return removed

    def run(self, interval=10):
        last_prune = 0.0
        while not self.closed:
            time.sleep(interval)
            if self.closed:
                break
            try:
                self.flush()
                if time.time() - last_prune >= 3600:
                    last_prune = time.time()
                    self.prune()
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


import atexit  # noqa: E402
atexit.register(lambda: shutdown())


def shutdown():
    """Flush queued history and close SQLite cleanly on process shutdown."""
    global store
    current = store
    store = None
    if current is None:
        return
    try:
        current.flush()
    except Exception:
        log.exception('final history flush failed')
    try:
        current.close()
    except Exception:
        log.exception('history database close failed')


def enqueue(kind, item):
    if store is not None:
        store.enqueue(kind, item)
