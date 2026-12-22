"""Immutable, SHA-256 hash-chained operator audit log stored in SQLite.

Every sensitive action (login, token creation/revocation, alert updates, rule edits,
containment blocks, PCAP exports, threat-intel refreshes) appends a row linked to the
previous row's SHA-256 hash so post-hoc tampering is detectable via ``verify_chain()``.
"""
import hashlib
import hmac
import json
import os
import sqlite3
import threading
import urllib.request
from datetime import datetime, timezone

from netmon import config

GENESIS_HASH = '0' * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT NOT NULL,
    remote_ip TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_log_ts ON audit_log(ts);
CREATE INDEX IF NOT EXISTS audit_log_action ON audit_log(action);
"""


def _compute_hash(ts, actor, role, action, target, detail, remote_ip, prev_hash):
    material = json.dumps(
        [ts, actor, role, action, target, detail, remote_ip, prev_hash],
        separators=(',', ':'),
        ensure_ascii=True,
    ).encode('utf-8')
    return hashlib.sha256(material).hexdigest()


class AuditLog:
    def __init__(self, path=None, anchor_path=None):
        self.path = path or os.path.join(config.DATA_DIR, 'audit_log.db')
        if anchor_path is None:
            anchor_path = os.environ.get('NETMON_AUDIT_ANCHOR_FILE', '').strip()
            if not anchor_path:
                # Default to a sibling anchor file so DB-only chain recomputation is detected.
                anchor_path = self.path + '.anchor.json'
        self.anchor_path = anchor_path or None
        self.anchor_url = os.environ.get('NETMON_AUDIT_ANCHOR_URL', '').strip()
        self.anchor_secret = os.environ.get('NETMON_AUDIT_ANCHOR_SECRET', '').strip()
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self._lock = threading.Lock()
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        try:
            self.db.execute('PRAGMA journal_mode=WAL')
            self.db.execute('PRAGMA synchronous=NORMAL')
        except sqlite3.Error:
            pass
        self.db.executescript(SCHEMA)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def record(self, action, target='', detail='', actor='admin', role='admin', remote_ip=''):
        ts = datetime.now(timezone.utc).isoformat()
        actor = str(actor or 'admin')[:64]
        role = str(role or 'admin')[:32]
        action = str(action or 'unknown')[:64]
        target = str(target or '')[:256]
        if isinstance(detail, (dict, list)):
            detail = json.dumps(detail, separators=(',', ':'), default=str)[:512]
        else:
            detail = str(detail or '')[:512]
        remote_ip = str(remote_ip or '')[:64]

        with self._lock:
            row = self.db.execute(
                'SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1'
            ).fetchone()
            prev_hash = row[0] if row else GENESIS_HASH
            entry_hash = _compute_hash(ts, actor, role, action, target, detail, remote_ip, prev_hash)
            cur = self.db.execute(
                'INSERT INTO audit_log (ts, actor, role, action, target, detail, remote_ip, prev_hash, entry_hash) '
                'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                (ts, actor, role, action, target, detail, remote_ip, prev_hash, entry_hash),
            )
            self.db.commit()
            entry = {
                'id': cur.lastrowid,
                'ts': ts,
                'actor': actor,
                'role': role,
                'action': action,
                'target': target,
                'detail': detail,
                'remote_ip': remote_ip,
                'prev_hash': prev_hash,
                'entry_hash': entry_hash,
            }
        self._write_anchor(entry)
        return entry

    def _write_anchor(self, entry):
        """Persist the latest chain tip to a local anchor file and/or remote anchor URL."""
        anchor = {'id': entry['id'], 'entry_hash': entry['entry_hash'], 'ts': entry['ts']}
        if self.anchor_path:
            try:
                os.makedirs(os.path.dirname(os.path.abspath(self.anchor_path)), exist_ok=True)
                tmp = f'{self.anchor_path}.{os.getpid()}.tmp'
                with open(tmp, 'w', encoding='utf-8') as fh:
                    json.dump(anchor, fh)
                try:
                    os.chmod(tmp, 0o600)
                except OSError:
                    pass
                os.replace(tmp, self.anchor_path)
            except OSError:
                pass
        if self.anchor_url:
            try:
                body = json.dumps(anchor, separators=(',', ':')).encode('utf-8')
                headers = {'Content-Type': 'application/json', 'User-Agent': 'WirePulse-AuditAnchor/4.0'}
                if self.anchor_secret:
                    sig = hmac.new(self.anchor_secret.encode('utf-8'), body, hashlib.sha256).hexdigest()
                    headers['X-WirePulse-Anchor-Signature'] = f'sha256={sig}'
                req = urllib.request.Request(self.anchor_url, data=body, headers=headers, method='POST')
                with urllib.request.urlopen(req, timeout=3) as resp:
                    resp.read(1024)
            except Exception:
                pass

    def query(self, limit=100, action=None, q=None):
        limit = max(1, min(int(limit or 100), 1000))
        clauses, params = [], []
        if action:
            clauses.append('action = ?')
            params.append(str(action))
        if q:
            like = f'%{q}%'
            clauses.append('(actor LIKE ? OR action LIKE ? OR target LIKE ? OR detail LIKE ? OR remote_ip LIKE ?)')
            params.extend([like] * 5)
        where = ('WHERE ' + ' AND '.join(clauses)) if clauses else ''
        sql = (
            'SELECT id, ts, actor, role, action, target, detail, remote_ip, prev_hash, entry_hash '
            f'FROM audit_log {where} ORDER BY id DESC LIMIT ?'
        )
        params.append(limit)
        with self._lock:
            rows = self.db.execute(sql, params).fetchall()
        cols = ('id', 'ts', 'actor', 'role', 'action', 'target', 'detail', 'remote_ip', 'prev_hash', 'entry_hash')
        return [dict(zip(cols, r)) for r in rows]

    def verify_chain(self):
        """Verify the entire SHA-256 hash chain. Returns ``{'valid': bool, 'checked': int, 'broken_id': int|None}``."""
        with self._lock:
            rows = self.db.execute(
                'SELECT id, ts, actor, role, action, target, detail, remote_ip, prev_hash, entry_hash '
                'FROM audit_log ORDER BY id ASC'
            ).fetchall()
        expected_prev = GENESIS_HASH
        for row in rows:
            rid, ts, actor, role, action, target, detail, remote_ip, prev_hash, entry_hash = row
            if prev_hash != expected_prev:
                return {'valid': False, 'checked': len(rows), 'broken_id': rid}
            computed = _compute_hash(ts, actor, role, action, target, detail, remote_ip, prev_hash)
            if computed != entry_hash:
                return {'valid': False, 'checked': len(rows), 'broken_id': rid}
            expected_prev = entry_hash
        if self.anchor_path and os.path.isfile(self.anchor_path):
            try:
                with open(self.anchor_path, 'r', encoding='utf-8') as fh:
                    anchor = json.load(fh)
                anchor_id = int(anchor.get('id'))
                anchor_hash = str(anchor.get('entry_hash') or '')
            except (OSError, ValueError, TypeError):
                return {'valid': False, 'checked': len(rows), 'broken_id': None}
            by_id = {r[0]: r[9] for r in rows}
            if by_id.get(anchor_id) != anchor_hash:
                return {'valid': False, 'checked': len(rows), 'broken_id': anchor_id}
        return {'valid': True, 'checked': len(rows), 'broken_id': None}

    def close(self):
        with self._lock:
            try:
                self.db.close()
            except sqlite3.Error:
                pass


_audit = None
_audit_lock = threading.Lock()


def get_audit_log():
    global _audit
    with _audit_lock:
        if _audit is None:
            _audit = AuditLog()
        return _audit


def record(action, target='', detail='', actor='system', role='system', remote_ip=''):
    """Module-level convenience wrapper for recording an immutable audit entry."""
    return get_audit_log().record(action, target=target, detail=detail, actor=actor, role=role, remote_ip=remote_ip)
