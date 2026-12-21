import time

import pytest

from netmon.alerts import AlertManager
from netmon.state import monitor_data


@pytest.fixture()
def live_alerts():
    with monitor_data['lock']:
        saved = list(monitor_data['alerts'])
        monitor_data['alerts'].clear()
    yield
    with monitor_data['lock']:
        monitor_data['alerts'].clear()
        monitor_data['alerts'].extend(saved)


def seed():
    with monitor_data['lock']:
        monitor_data['alerts'].extend([
            {'uid': 'a1', 'rule_id': 'R-1', 'title': 'Scan', 'severity': 'high', 'message': 'scan from 10.0.0.5',
             'status': 'new', 'src': '10.0.0.5', 'dst': '10.0.0.9'},
            {'uid': 'a2', 'rule_id': 'R-2', 'title': 'Beacon', 'severity': 'medium', 'message': 'beacon',
             'status': 'new', 'src': '10.0.0.6', 'dst': '1.2.3.4'},
        ])


def test_update_status_note_and_counts(live_alerts):
    seed()
    mgr = AlertManager()
    updated = mgr.update_alert('a1', status='acked', note='investigating')
    assert updated['status'] == 'acked' and updated['note'] == 'investigating'
    assert mgr.get_alert('a1')['status'] == 'acked'
    assert mgr.counts() == {'new': 1, 'acked': 1, 'resolved': 0}
    with pytest.raises(ValueError):
        mgr.update_alert('a1', status='bogus')
    assert mgr.update_alert('missing', status='resolved') is None
    resolved = mgr.update_alert('a1', status='resolved')
    assert resolved['status'] == 'resolved' and resolved['note'] == 'investigating'


def test_list_alerts_filters(live_alerts):
    seed()
    mgr = AlertManager()
    assert [a['uid'] for a in mgr.list_alerts()] == ['a2', 'a1']
    assert [a['uid'] for a in mgr.list_alerts(severity='high')] == ['a1']
    assert [a['uid'] for a in mgr.list_alerts(q='10.0.0.6')] == ['a2']
    assert [a['uid'] for a in mgr.list_alerts(rule_id='R-2')] == ['a2']
    mgr.update_alert('a2', status='resolved')
    assert [a['uid'] for a in mgr.list_alerts(status='new')] == ['a1']
    assert [a['uid'] for a in mgr.list_alerts(limit=1)] == ['a2']


def test_suppressions(live_alerts):
    mgr = AlertManager()
    sup = mgr.add_suppression(rule_id='R-1', src='10.0.0.5', minutes=5, note='known scanner')
    assert mgr.is_suppressed('R-1', '10.0.0.5', '10.0.0.9')
    assert not mgr.is_suppressed('R-1', '10.0.0.99')
    assert not mgr.is_suppressed('R-2', '10.0.0.5')
    assert any(s['id'] == sup['id'] for s in mgr.list_suppressions())
    # wildcard rule + destination
    wild = mgr.add_suppression(rule_id='*', dst='1.2.3.4', minutes=1)
    assert mgr.is_suppressed('ANY', 'x', '1.2.3.4')
    assert mgr.remove_suppression(sup['id']) is True
    assert mgr.remove_suppression('nope') is False
    assert not mgr.is_suppressed('R-1', '10.0.0.5', '10.0.0.9')
    # expired suppressions are pruned
    assert mgr.is_suppressed('ANY', 'x', '1.2.3.4', now=time.time() + 3600) is False
    assert all(s['id'] != wild['id'] for s in mgr.list_suppressions())
