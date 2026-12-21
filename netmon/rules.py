"""YAML detection rules: loading, validation and field matching.

A rule matches a normalized *event* produced by the detection engine and turns it into an alert.
Built-in rules live in ``netmon/rules/``; custom rules in ``$NETMON_DATA_DIR/rules/`` (or the
directory given with ``--rules``). A custom rule with the same ``id`` overrides the built-in one,
and ``enabled: false`` disables a rule.

Rule schema (see docs/RULES.md)::

    - id: NETMON-001
      title: TCP SYN Port Scan
      description: One source probed many destination ports on a single host.
      severity: high                  # info | low | medium | high | critical
      event: syn_scan                 # event type emitted by the engine, or "*"
      when:                           # optional; all/any lists of field conditions
        all:
          - field: ports
            gte: 15
        any:
          - field: proto
            in: [TCP]
      dedupe: [src, dst]              # cooldown fingerprint fields
      message: "{src} scanned {ports} ports on {dst} in {window}s"
      mitre: [T1046]
      tags: [scan, discovery]
      remediation: Restrict exposed services...
      references: [https://attack.mitre.org/techniques/T1046/]
      enabled: true
"""
import ipaddress
import logging
import os
import re

from netmon import config, mitre

log = logging.getLogger('netmon.rules')

SEVERITIES = ('info', 'low', 'medium', 'high', 'critical')
SEVERITY_RANK = {name: i for i, name in enumerate(SEVERITIES)}
VALID_OPERATORS = (
    'eq', 'ne', 'in', 'not_in', 'contains', 'not_contains', 'startswith', 'endswith',
    'regex', 'not_regex', 'gte', 'lte', 'gt', 'lt', 'exists', 'cidr', 'not_cidr',
)


class SafeFormat(dict):
    """format_map helper: missing keys render as empty strings instead of raising."""

    def __missing__(self, key):
        return ''


def _get(event, field):
    if field in event:
        return event[field]
    cur = event
    for part in str(field).split('.'):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _as_number(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value))
    except (TypeError, ValueError):
        return None


def _ip_in(value, networks):
    if not value:
        return False
    try:
        addr = ipaddress.ip_address(str(value))
    except ValueError:
        return False
    for net in networks:
        try:
            if addr in ipaddress.ip_network(str(net), strict=False):
                return True
        except ValueError:
            continue
    return False


def _check_condition(event, cond):
    if not isinstance(cond, dict) or 'field' not in cond:
        return False
    value = _get(event, cond['field'])
    for op, expected in cond.items():
        if op == 'field':
            continue
        if op not in VALID_OPERATORS:
            return False
        if op == 'eq':
            if isinstance(expected, bool) or isinstance(value, bool):
                if bool(value) is not bool(expected):
                    return False
            elif _as_number(expected) is not None and _as_number(value) is not None:
                if _as_number(value) != _as_number(expected):
                    return False
            elif str(value) != str(expected):
                return False
        elif op == 'ne':
            if not _check_condition(event, {'field': cond['field'], 'eq': expected}):
                continue
            return False
        elif op == 'in':
            choices = expected if isinstance(expected, (list, tuple, set)) else [expected]
            if isinstance(value, str) and isinstance(choices, (list, tuple, set)) and \
                    not any(isinstance(c, str) and c == value for c in choices):
                # case-insensitive fallback for string lists
                if not any(isinstance(c, str) and c.lower() == value.lower() for c in choices):
                    return False
            elif value not in choices:
                return False
        elif op == 'not_in':
            choices = expected if isinstance(expected, (list, tuple, set)) else [expected]
            if value in choices:
                return False
        elif op == 'contains':
            if value is None or str(expected).lower() not in str(value).lower():
                return False
        elif op == 'not_contains':
            if value is not None and str(expected).lower() in str(value).lower():
                return False
        elif op == 'startswith':
            if value is None or not str(value).lower().startswith(str(expected).lower()):
                return False
        elif op == 'endswith':
            if value is None or not str(value).lower().endswith(str(expected).lower()):
                return False
        elif op == 'regex':
            try:
                if value is None or not re.search(str(expected), str(value)):
                    return False
            except re.error:
                return False
        elif op == 'not_regex':
            try:
                if value is not None and re.search(str(expected), str(value)):
                    return False
            except re.error:
                return False
        elif op in ('gte', 'lte', 'gt', 'lt'):
            a, b = _as_number(value), _as_number(expected)
            if a is None or b is None:
                return False
            if op == 'gte' and not a >= b:
                return False
            if op == 'lte' and not a <= b:
                return False
            if op == 'gt' and not a > b:
                return False
            if op == 'lt' and not a < b:
                return False
        elif op == 'exists':
            present = value is not None and value != ''
            if bool(expected) != present:
                return False
        elif op == 'cidr':
            nets = expected if isinstance(expected, (list, tuple, set)) else [expected]
            if not _ip_in(value, nets):
                return False
        elif op == 'not_cidr':
            nets = expected if isinstance(expected, (list, tuple, set)) else [expected]
            if _ip_in(value, nets):
                return False
    return True


def _list_field(value):
    """Normalize a rule list field that might be written as a single scalar."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


class Rule:
    def __init__(self, data, source='builtin'):
        if not isinstance(data, dict):
            raise TypeError('rule must be a mapping')
        self.id = str(data['id']).strip()
        if not self.id:
            raise ValueError('rule id must not be empty')
        self.title = str(data.get('title') or self.id)
        self.description = str(data.get('description') or '')
        self.severity = str(data.get('severity') or 'medium').lower()
        if self.severity not in SEVERITIES:
            raise ValueError(f'rule {self.id}: invalid severity {self.severity!r}')
        self.event = str(data.get('event') or '*')
        self.when = data.get('when') or {}
        self.dedupe = [str(field) for field in _list_field(data.get('dedupe') or ['src', 'dst'])]
        self.message = str(data.get('message') or '{title}')
        self.mitre = mitre.expand(_list_field(data.get('mitre')))
        self.tags = [str(t) for t in _list_field(data.get('tags'))]
        self.remediation = str(data.get('remediation') or '')
        self.references = [str(r) for r in _list_field(data.get('references'))]
        self.enabled = bool(data.get('enabled', True))
        self.source = source
        self.raw = data
        if not isinstance(self.when, dict):
            raise ValueError(f'rule {self.id}: "when" must be a mapping with all/any lists')
        for key in ('all', 'any'):
            conds = self.when.get(key, [])
            if not isinstance(conds, list):
                raise ValueError(f'rule {self.id}: "when.{key}" must be a list')
            for cond in conds:
                if not isinstance(cond, dict) or 'field' not in cond:
                    raise ValueError(f'rule {self.id}: every condition needs a "field"')
                bad = [op for op in cond if op != 'field' and op not in VALID_OPERATORS]
                if bad:
                    raise ValueError(f'rule {self.id}: unknown operator(s) {", ".join(bad)}')
        if not isinstance(self.dedupe, list):
            raise ValueError(f'rule {self.id}: "dedupe" must be a list of field names')

    def matches(self, event):
        if not self.enabled:
            return False
        if self.event not in ('*', event.get('type')):
            return False
        all_conds = self.when.get('all') or []
        any_conds = self.when.get('any') or []
        if all_conds and not all(_check_condition(event, c) for c in all_conds):
            return False
        if any_conds and not any(_check_condition(event, c) for c in any_conds):
            return False
        return True

    def fingerprint(self, event):
        parts = [self.id]
        for field in self.dedupe:
            value = _get(event, field)
            parts.append('' if value is None else str(value))
        return '|'.join(parts)

    def render(self, template, event):
        ctx = SafeFormat(event)
        ctx.setdefault('title', self.title)
        ctx.setdefault('rule_id', self.id)
        try:
            return str(template).format_map(ctx)
        except (ValueError, IndexError, KeyError):
            return str(template)

    def to_public(self):
        return {
            'id': self.id, 'title': self.title, 'description': self.description, 'severity': self.severity,
            'event': self.event, 'enabled': self.enabled, 'source': self.source, 'tags': self.tags,
            'mitre': self.mitre, 'remediation': self.remediation, 'references': self.references,
            'when': self.when, 'dedupe': self.dedupe,
        }


class RuleSet:
    """Loads built-in + custom YAML rule files and matches events against them."""

    def __init__(self, paths=None, custom_dir=None, load_defaults=True):
        self.rules = {}
        self.errors = []
        self.sources = []
        if load_defaults:
            self.load(config.RULES_DIR, source='builtin')
            if custom_dir is None:
                custom_dir = config.CUSTOM_RULES_DIR
            if custom_dir and os.path.isdir(custom_dir):
                self.load(custom_dir, source='custom')
        for path in paths or []:
            self.load(path, source='custom')

    def load(self, path, source='custom'):
        """Load one YAML/JSON file or every *.yml/*.yaml/*.json file in a directory."""
        if not path:
            return 0
        files = []
        if os.path.isdir(path):
            for name in sorted(os.listdir(path)):
                if name.lower().endswith(('.yml', '.yaml', '.json')):
                    files.append(os.path.join(path, name))
        elif os.path.isfile(path):
            files.append(path)
        else:
            self.errors.append(f'rules path not found: {path}')
            return 0
        loaded = 0
        for file_path in files:
            loaded += self._load_file(file_path, source)
        return loaded

    def _load_file(self, path, source):
        try:
            with open(path, encoding='utf-8') as fh:
                text = fh.read()
            if path.lower().endswith('.json'):
                import json
                data = json.loads(text or '{}')
            else:
                import yaml
                data = yaml.safe_load(text) or {}
        except Exception as exc:
            self.errors.append(f'{path}: {exc}')
            log.warning('could not load rules from %s: %s', path, exc)
            return 0
        if isinstance(data, dict) and 'rules' in data:
            items = data.get('rules') or []
        elif isinstance(data, dict) and 'id' in data:
            items = [data]
        elif isinstance(data, list):
            items = data
        else:
            self.errors.append(f'{path}: expected a list of rules or a mapping with "rules"')
            return 0
        count = 0
        for item in items:
            if not isinstance(item, dict):
                self.errors.append(f'{path}: rule entries must be mappings')
                continue
            try:
                rule = Rule(item, source=source)
            except (KeyError, ValueError, TypeError) as exc:
                msg = f'{path}: invalid rule: {exc}'
                self.errors.append(msg)
                log.warning(msg)
                continue
            self.rules[rule.id] = rule
            count += 1
        self.sources.append(path)
        return count

    def reload(self, paths=None, custom_dir=None):
        self.rules.clear()
        self.errors.clear()
        self.sources.clear()
        self.load(config.RULES_DIR, source='builtin')
        if custom_dir is None:
            custom_dir = config.CUSTOM_RULES_DIR
        if custom_dir and os.path.isdir(custom_dir):
            self.load(custom_dir, source='custom')
        for path in paths or []:
            self.load(path, source='custom')
        return self

    def match(self, event):
        """Return [(rule, fingerprint), ...] for every enabled rule matching the event."""
        out = []
        for rule in self.rules.values():
            if rule.matches(event):
                out.append((rule, rule.fingerprint(event)))
        return out

    def get(self, rule_id):
        return self.rules.get(rule_id)

    def enabled_rules(self):
        return [r for r in self.rules.values() if r.enabled]

    def list_public(self):
        return [r.to_public() for r in sorted(self.rules.values(), key=lambda r: r.id)]

    def __len__(self):
        return len(self.rules)


def validate_rule_dict(data):
    """Validate a raw rule mapping; returns (rule, None) or (None, error)."""
    try:
        return Rule(data, source='custom'), None
    except (KeyError, ValueError, TypeError) as exc:
        return None, str(exc)
