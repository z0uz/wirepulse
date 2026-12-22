"""Incident Case Locker: correlate alerts, hosts, IOCs, notes, and export STIX 2.1 / Markdown."""
import hashlib
import json
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timezone

from netmon import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    assignee TEXT NOT NULL,
    summary TEXT NOT NULL,
    hosts TEXT NOT NULL,
    alert_uids TEXT NOT NULL,
    iocs TEXT NOT NULL,
    notes TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS cases_updated ON cases(updated_at);
"""

VALID_STATUSES = {'open', 'investigating', 'contained', 'closed'}
VALID_SEVERITIES = {'critical', 'high', 'medium', 'low', 'info'}


class CaseManager:
    def __init__(self, path=None):
        self.path = path or os.path.join(config.DATA_DIR, 'cases.db')
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self._lock = threading.Lock()
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        try:
            self.db.execute('PRAGMA journal_mode=WAL')
            self.db.execute('PRAGMA synchronous=NORMAL')
            self.db.execute('PRAGMA busy_timeout=5000')
        except sqlite3.Error:
            pass
        self.db.executescript(SCHEMA)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def _row_to_dict(self, row):
        cols = ('id', 'title', 'severity', 'status', 'assignee', 'summary',
                'hosts', 'alert_uids', 'iocs', 'notes', 'created_at', 'updated_at')
        d = dict(zip(cols, row))
        for k in ('hosts', 'alert_uids', 'iocs', 'notes'):
            try:
                d[k] = json.loads(d[k])
            except (ValueError, TypeError):
                d[k] = []
        return d

    def create(self, title, severity='high', assignee='unassigned', summary='', hosts=None, alert_uids=None, iocs=None):
        cid = f'CASE-{uuid.uuid4().hex[:8].upper()}'
        now = datetime.now(timezone.utc).isoformat()
        sev = str(severity or 'high').lower()
        if sev not in VALID_SEVERITIES:
            sev = 'high'
        rec = (
            cid,
            str(title or 'Untitled Incident')[:180],
            sev,
            'open',
            str(assignee or 'unassigned')[:64],
            str(summary or '')[:8000],
            json.dumps(list(hosts or [])),
            json.dumps(list(alert_uids or [])),
            json.dumps(list(iocs or [])),
            json.dumps([]),
            now,
            now,
        )
        with self._lock:
            self.db.execute(
                'INSERT INTO cases VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                rec,
            )
            self.db.commit()
        return self.get(cid)

    def get(self, case_id):
        with self._lock:
            row = self.db.execute('SELECT * FROM cases WHERE id = ?', (case_id,)).fetchone()
        return self._row_to_dict(row) if row else None

    def list_cases(self, status=None, limit=100):
        limit = max(1, min(int(limit or 100), 500))
        with self._lock:
            if status:
                rows = self.db.execute(
                    'SELECT * FROM cases WHERE status = ? ORDER BY updated_at DESC LIMIT ?',
                    (status, limit),
                ).fetchall()
            else:
                rows = self.db.execute(
                    'SELECT * FROM cases ORDER BY updated_at DESC LIMIT ?',
                    (limit,),
                ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def update(self, case_id, status=None, severity=None, assignee=None, summary=None,
               add_note=None, add_host=None, add_alert_uid=None, add_ioc=None, author='admin'):
        existing = self.get(case_id)
        if not existing:
            return None
        if status and str(status).lower() in VALID_STATUSES:
            existing['status'] = str(status).lower()
        if severity and str(severity).lower() in VALID_SEVERITIES:
            existing['severity'] = str(severity).lower()
        if assignee is not None:
            existing['assignee'] = str(assignee)[:64]
        if summary is not None:
            existing['summary'] = str(summary)[:8000]
        if add_note:
            existing['notes'].append({
                'ts': datetime.now(timezone.utc).isoformat(),
                'author': str(author or 'admin')[:64],
                'text': str(add_note)[:1000],
            })
        if add_host and add_host not in existing['hosts']:
            existing['hosts'].append(str(add_host))
        if add_alert_uid and add_alert_uid not in existing['alert_uids']:
            existing['alert_uids'].append(str(add_alert_uid))
        if add_ioc and add_ioc not in existing['iocs']:
            existing['iocs'].append(str(add_ioc))
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self.db.execute(
                'UPDATE cases SET severity=?, status=?, assignee=?, summary=?, hosts=?, alert_uids=?, iocs=?, notes=?, updated_at=? WHERE id=?',
                (
                    existing['severity'], existing['status'], existing['assignee'], existing['summary'],
                    json.dumps(existing['hosts']), json.dumps(existing['alert_uids']),
                    json.dumps(existing['iocs']), json.dumps(existing['notes']), now, case_id,
                ),
            )
            self.db.commit()
        return self.get(case_id)

    def export_stix(self, case_id):
        """Export case as a STIX 2.1 JSON bundle with SHA-256 evidence digest."""
        c = self.get(case_id)
        if not c:
            return None
        now = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.000Z')
        objects = [{
            'type': 'incident',
            'spec_version': '2.1',
            'id': f'incident--{uuid.uuid5(uuid.NAMESPACE_DNS, c["id"])}',
            'created': now,
            'modified': now,
            'name': c['title'],
            'description': c['summary'] or f"NetMon case {c['id']} ({c['severity']})",
            'labels': [c['severity'], c['status']],
        }]
        for ioc in c['iocs']:
            pat = f"[ipv4-addr:value = '{ioc}']" if ioc.replace('.', '').isdigit() else f"[domain-name:value = '{ioc}']"
            objects.append({
                'type': 'indicator',
                'spec_version': '2.1',
                'id': f'indicator--{uuid.uuid5(uuid.NAMESPACE_DNS, c["id"] + ":" + ioc)}',
                'created': now,
                'modified': now,
                'name': f'IOC {ioc}',
                'pattern': pat,
                'pattern_type': 'stix',
                'valid_from': now,
            })
        bundle = {
            'type': 'bundle',
            'id': f'bundle--{uuid.uuid4()}',
            'objects': objects,
        }
        digest = hashlib.sha256(json.dumps(bundle, sort_keys=True).encode('utf-8')).hexdigest()
        bundle['x_netmon_evidence_sha256'] = digest
        return bundle

    def export_markdown(self, case_id):
        c = self.get(case_id)
        if not c:
            return None
        lines = [
            f"# {c['id']} — {c['title']}",
            f"- **Severity:** {c['severity'].upper()} | **Status:** {c['status']} | **Assignee:** {c['assignee']}",
            f"- **Created:** {c['created_at']} | **Updated:** {c['updated_at']}",
            '',
            '## Summary',
            c['summary'] or '_No summary provided._',
            '',
            f"## Affected Hosts ({len(c['hosts'])})",
            *([f'- `{h}`' for h in c['hosts']] or ['_None recorded._']),
            '',
            f"## Indicators of Compromise ({len(c['iocs'])})",
            *([f'- `{i}`' for i in c['iocs']] or ['_None recorded._']),
            '',
            f"## Linked Alerts ({len(c['alert_uids'])})",
            *([f'- `{a}`' for a in c['alert_uids']] or ['_None linked._']),
            '',
            f"## Analyst Notes ({len(c['notes'])})",
            *([f"- **{n['ts']}** ({n['author']}): {n['text']}" for n in c['notes']] or ['_No notes._']),
        ]
        return '\n'.join(lines) + '\n'


_cases = None
_cases_lock = threading.Lock()


def get_case_manager():
    global _cases
    with _cases_lock:
        if _cases is None:
            _cases = CaseManager()
        return _cases
