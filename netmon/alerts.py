"""Alert lifecycle management: acknowledge/resolve status, notes and suppression rules.

Live alerts live in ``monitor_data['alerts']``; every alert is also written to SQLite (when
persistence is enabled) so status changes survive restarts and older alerts stay queryable.
"""
import threading
import time
import uuid
from datetime import datetime

from netmon import store
from netmon.state import monitor_data

STATUSES = ('new', 'acked', 'resolved')
MAX_ALERTS_IN_MEMORY = 500


class AlertManager:
    def __init__(self):
        self.lock = threading.RLock()
        self.suppressions = []
        self._loaded = False

    # ------------------------------------------------------------ suppressions
    def ensure_loaded(self):
        if self._loaded:
            return
        self._loaded = True
        if store.store is not None:
            try:
                self.suppressions = store.store.list_suppressions()
            except Exception:
                self.suppressions = []

    def reload(self):
        self._loaded = False
        self.ensure_loaded()

    def _prune(self, now=None):
        now = time.time() if now is None else now
        expired = [s for s in self.suppressions if s.get('until') and s['until'] < now]
        for sup in expired:
            self.suppressions = [s for s in self.suppressions if s['id'] != sup['id']]
            if store.store is not None:
                try:
                    store.store.delete_suppression(sup['id'])
                except Exception:
                    pass
        return expired

    def is_suppressed(self, rule_id, src=None, dst=None, now=None):
        self.ensure_loaded()
        with self.lock:
            self._prune(now)
            for sup in self.suppressions:
                if sup.get('rule_id') not in (None, '', '*', rule_id):
                    continue
                if sup.get('src') and sup['src'] != src:
                    continue
                if sup.get('dst') and sup['dst'] != dst:
                    continue
                return True
        return False

    def add_suppression(self, rule_id=None, src=None, dst=None, minutes=60, note=''):
        self.ensure_loaded()
        try:
            minutes = int(minutes if minutes is not None else 60)
        except (TypeError, ValueError) as exc:
            raise ValueError('minutes must be an integer') from exc
        minutes = max(1, min(minutes, 60 * 24 * 365))
        sup = {
            'id': uuid.uuid4().hex[:12],
            'rule_id': rule_id or '*',
            'src': src or '',
            'dst': dst or '',
            'until': time.time() + minutes * 60,
            'minutes': minutes,
            'created': datetime.now().isoformat(timespec='seconds'),
            'note': note or '',
        }
        with self.lock:
            self.suppressions.append(sup)
        if store.store is not None:
            store.store.add_suppression(sup)
        return dict(sup)

    def remove_suppression(self, sup_id):
        self.ensure_loaded()
        with self.lock:
            before = len(self.suppressions)
            self.suppressions = [s for s in self.suppressions if s['id'] != sup_id]
            removed = len(self.suppressions) != before
        if store.store is not None:
            try:
                store.store.delete_suppression(sup_id)
            except Exception:
                pass
        return removed

    def list_suppressions(self):
        self.ensure_loaded()
        with self.lock:
            self._prune()
            return [dict(s) for s in self.suppressions]

    # ------------------------------------------------------------ alert lifecycle
    def _in_memory(self, uid):
        for alert in list(monitor_data['alerts']):
            if alert.get('uid') == uid:
                return alert
        return None

    def get_alert(self, uid):
        alert = self._in_memory(uid)
        if alert is not None:
            return dict(alert)
        if store.store is not None:
            return store.store.get_alert(uid)
        return None

    def update_alert(self, uid, status=None, note=None):
        """Update status and/or note; returns the updated alert dict or None if unknown."""
        if status is not None and status not in STATUSES:
            raise ValueError(f'status must be one of {", ".join(STATUSES)}')
        now = datetime.now().isoformat(timespec='seconds')
        updates = {'updated_at': now}
        if status is not None:
            updates['status'] = status
        if note is not None:
            updates['note'] = str(note)[:2000]
        with monitor_data['lock']:
            live = self._in_memory(uid)
            if live is not None:
                live.update(updates)
                alert = dict(live)
            else:
                alert = None
        if alert is None:
            if store.store is None:
                return None
            alert = store.store.get_alert(uid)
            if alert is None:
                return None
            alert.update(updates)
        if store.store is not None:
            # Flush queued writes first so a just-raised live alert exists in SQLite
            # before we update it (otherwise the queued INSERT would overwrite status).
            try:
                store.store.flush()
            except Exception:
                pass
            store.store.update_alert(uid, status=status, note=updates.get('note'), updated_at=now)
        return alert

    def list_alerts(self, status=None, severity=None, rule_id=None, q='', limit=200, offset=0):
        if store.store is not None:
            store.store.flush()
            rows = store.store.list_alerts(status=status, severity=severity, rule_id=rule_id, q=q,
                                           limit=limit, offset=offset)
            if rows or store.store.count_alerts() > 0:
                return rows
        with monitor_data['lock']:
            alerts = [dict(a) for a in monitor_data['alerts']]
        if status:
            alerts = [a for a in alerts if a.get('status', 'new') == status]
        if severity:
            alerts = [a for a in alerts if a.get('severity') == severity]
        if rule_id:
            alerts = [a for a in alerts if a.get('rule_id') == rule_id]
        if q:
            needle = q.lower()
            alerts = [a for a in alerts if needle in ' '.join(
                str(a.get(k, '')) for k in ('title', 'type', 'message', 'src', 'dst', 'rule_id')).lower()]
        alerts.reverse()
        return alerts[max(0, offset):max(0, offset) + max(1, min(int(limit or 200), 2000))]

    @staticmethod
    def _group_rows(rows):
        """Group already-filtered alert rows (newest first) by fingerprint."""
        groups = {}
        order = []
        for alert in rows:
            key = alert.get('fingerprint') or '|'.join(str(alert.get(k) or '') for k in ('rule_id', 'src', 'dst'))
            ts = alert.get('timestamp') or alert.get('ts') or ''
            group = groups.get(key)
            if group is None:
                group = dict(alert)
                group.update({'count': 1, 'first_seen': ts, 'last_seen': ts,
                              'group_key': alert.get('fingerprint') or key})
                groups[key] = group
                order.append(key)
            else:
                group['count'] += 1
                if ts and (not group['first_seen'] or ts < group['first_seen']):
                    group['first_seen'] = ts
                if ts and (not group['last_seen'] or ts > group['last_seen']):
                    group['last_seen'] = ts
        return [groups[key] for key in order]

    def list_grouped(self, status=None, severity=None, rule_id=None, q='', limit=200, offset=0):
        """List alerts grouped by fingerprint with count and first/last seen timestamps."""
        try:
            limit_n = max(1, min(int(limit or 200), 2000))
        except (TypeError, ValueError):
            limit_n = 200
        try:
            offset_n = max(0, int(offset or 0))
        except (TypeError, ValueError):
            offset_n = 0
        if store.store is not None:
            store.store.flush()
            try:
                if store.store.count_alerts() > 0:
                    return store.store.list_alert_groups(
                        status=status, severity=severity, rule_id=rule_id, q=q,
                        limit=limit_n, offset=offset_n)
            except Exception:
                pass
        rows = self.list_alerts(status=status, severity=severity, rule_id=rule_id, q=q,
                                limit=2000, offset=0)
        groups = self._group_rows(rows)
        return groups[offset_n:offset_n + limit_n]

    def counts(self):
        if store.store is not None:
            try:
                return store.store.alert_counts()
            except Exception:
                pass
        with monitor_data['lock']:
            out = {s: 0 for s in STATUSES}
            for alert in monitor_data['alerts']:
                status = alert.get('status', 'new')
                out[status] = out.get(status, 0) + 1
            return out


alert_manager = AlertManager()
