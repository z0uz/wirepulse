import textwrap

import pytest

from netmon import mitre
from netmon.rules import Rule, RuleSet, SafeFormat, validate_rule_dict


def make_rule(**overrides):
    data = {
        'id': 'TEST-001', 'title': 'Test rule', 'severity': 'high', 'event': 'demo',
        'when': {'all': [{'field': 'count', 'gte': 5}]},
        'message': '{src} count={count}', 'mitre': ['T1046'], 'tags': ['test'],
    }
    data.update(overrides)
    return Rule(data)


def test_builtin_rules_load_cleanly():
    rs = RuleSet(load_defaults=True, custom_dir=None)
    assert len(rs) >= 18
    assert rs.errors == []
    ids = {r.id for r in rs.rules.values()}
    assert 'NETMON-001' in ids and 'NETMON-018' in ids
    for rule in rs.rules.values():
        assert rule.severity in ('info', 'low', 'medium', 'high', 'critical')
        assert rule.title and rule.message
        assert rule.mitre, f'{rule.id} has no MITRE mapping'


def test_rule_matching_basic_and_disabled():
    rule = make_rule()
    assert rule.matches({'type': 'demo', 'count': 5})
    assert not rule.matches({'type': 'demo', 'count': 4})
    assert not rule.matches({'type': 'other', 'count': 9})
    assert not make_rule(enabled=False).matches({'type': 'demo', 'count': 9})


@pytest.mark.parametrize('condition,event,expected', [
    ({'field': 'proto', 'eq': 'tcp'}, {'proto': 'tcp'}, True),
    ({'field': 'proto', 'ne': 'udp'}, {'proto': 'tcp'}, True),
    ({'field': 'proto', 'in': ['TCP', 'UDP']}, {'proto': 'tcp'}, True),
    ({'field': 'proto', 'not_in': ['UDP']}, {'proto': 'tcp'}, True),
    ({'field': 'domain', 'contains': 'evil'}, {'domain': 'my-evil-host.com'}, True),
    ({'field': 'domain', 'not_contains': 'good'}, {'domain': 'evil.com'}, True),
    ({'field': 'domain', 'startswith': 'api.'}, {'domain': 'api.example.com'}, True),
    ({'field': 'domain', 'endswith': '.example.com'}, {'domain': 'api.example.com'}, True),
    ({'field': 'domain', 'regex': r'^[a-z0-9-]+\.ru$'}, {'domain': 'bad-host.ru'}, True),
    ({'field': 'domain', 'not_regex': r'\.(com|org)$'}, {'domain': 'bad.ru'}, True),
    ({'field': 'count', 'gt': 4}, {'count': 5}, True),
    ({'field': 'count', 'lte': 5}, {'count': 5}, True),
    ({'field': 'count', 'lt': 5}, {'count': 5}, False),
    ({'field': 'note', 'exists': True}, {'note': 'x'}, True),
    ({'field': 'note', 'exists': False}, {}, True),
    ({'field': 'src', 'cidr': '10.0.0.0/8'}, {'src': '10.1.2.3'}, True),
    ({'field': 'src', 'not_cidr': '10.0.0.0/8'}, {'src': '8.8.8.8'}, True),
])
def test_condition_operators(condition, event, expected):
    rule = make_rule(when={'all': [condition]})
    assert rule.matches({'type': 'demo', **event}) is expected


def test_when_any_and_nested_field():
    rule = make_rule(when={
        'all': [{'field': 'http.method', 'eq': 'POST'}],
        'any': [{'field': 'http.path', 'contains': 'login'}, {'field': 'http.path', 'contains': 'admin'}],
    })
    assert rule.matches({'type': 'demo', 'http': {'method': 'POST', 'path': '/admin/x'}})
    assert not rule.matches({'type': 'demo', 'http': {'method': 'GET', 'path': '/admin/x'}})


def test_render_and_fingerprint():
    rule = make_rule(dedupe=['src', 'count'])
    event = {'type': 'demo', 'src': '10.0.0.5', 'count': 7}
    assert rule.render(rule.message, event) == '10.0.0.5 count=7'
    assert rule.render('{missing} {title}', event) == ' Test rule'
    assert rule.render('{missing}-{src}', event) == '-10.0.0.5'
    assert rule.fingerprint(event) == 'TEST-001|10.0.0.5|7'
    assert SafeFormat()['nope'] == ''


def test_validate_rule_dict_errors():
    rule, err = validate_rule_dict({'id': 'X-1', 'title': 'ok', 'severity': 'low', 'event': 'x'})
    assert rule is not None and err is None
    rule, err = validate_rule_dict({'id': 'X-2', 'severity': 'bogus'})
    assert rule is None and 'severity' in err
    rule, err = validate_rule_dict({'title': 'no id'})
    assert rule is None and err
    rule, err = validate_rule_dict({'id': 'X-3', 'when': {'all': [{'field': 'a', 'nope': 1}]}})
    assert rule is None and 'unknown operator' in err
    rule, err = validate_rule_dict({'id': 'X-4', 'when': {'all': [{'gte': 1}]}})
    assert rule is None and 'field' in err


def test_custom_rule_override_and_disable(tmp_path):
    custom = tmp_path / 'custom.yml'
    custom.write_text(textwrap.dedent('''
        rules:
          - id: NETMON-001
            title: Overridden scan rule
            severity: low
            event: syn_scan
            when: {all: [{field: ports, gte: 99}]}
            enabled: false
          - id: CUSTOM-001
            title: Custom DNS rule
            severity: medium
            event: dns_query
            when: {all: [{field: domain, endswith: ".test"}]}
            message: "queried {domain}"
    '''))
    rs = RuleSet(custom_dir=str(tmp_path))
    assert rs.errors == []
    assert rs.get('NETMON-001').enabled is False
    assert rs.get('NETMON-001').title == 'Overridden scan rule'
    assert rs.get('CUSTOM-001').source == 'custom'
    hits = rs.match({'type': 'dns_query', 'domain': 'foo.test'})
    assert [r.id for r, _ in hits] == ['CUSTOM-001']
    assert rs.get('NETMON-001').to_public()['enabled'] is False


def test_ruleset_reports_bad_files(tmp_path):
    bad = tmp_path / 'bad.yml'
    bad.write_text('rules:\n  - id: BAD\n    severity: not-a-severity\n')
    rs = RuleSet(paths=[str(bad)], custom_dir=None)
    assert rs.errors and 'invalid severity' in rs.errors[0]
    rs2 = RuleSet(paths=[str(tmp_path / 'missing.yml')], custom_dir=None)
    assert any('not found' in e for e in rs2.errors)


def test_mitre_lookup_and_expand():
    tech = mitre.lookup('T1046')
    assert tech and tech['id'] == 'T1046' and tech['tactic']
    expanded = mitre.expand(['T1046', 'T1557.002', 'T9999'])
    assert {t['id'] for t in expanded} == {'T1046', 'T1557.002', 'T9999'}
    assert mitre.label(expanded)
