"""Import community Suricata `.rules` and Sigma YAML rules into NetMon YAML rule format."""
import re
import yaml

_SURICATA_HEADER = re.compile(
    r'^\s*alert\s+(tcp|udp|http|dns|tls|icmp|ip)\s+(\S+)\s+(\S+)\s+->\s+(\S+)\s+(\S+)\s*\((.+)\)\s*$',
    re.I,
)
_SURICATA_OPT = re.compile(r'([a-zA-Z0-9_.-]+)\s*(?::\s*("[^"]*"|[^;]+))?;')

_SIGMA_LEVEL_MAP = {
    'critical': 'critical',
    'high': 'high',
    'medium': 'medium',
    'low': 'low',
    'informational': 'info',
}


def import_suricata_rules(text):
    """Parse Suricata `.rules` text and return a list of NetMon rule dicts."""
    rules = []
    for raw in (text or '').splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        m = _SURICATA_HEADER.match(line)
        if not m:
            continue
        proto, _src, _sport, _dst, dport, opts_str = m.groups()
        opts = {}
        contents = []
        for om in _SURICATA_OPT.finditer(opts_str):
            k = om.group(1).strip().lower()
            v = (om.group(2) or '').strip().strip('"')
            if k == 'content':
                contents.append(v)
            else:
                opts[k] = v

        sid = opts.get('sid') or str(len(rules) + 1)
        msg = opts.get('msg') or f'Suricata Rule {sid}'
        proto_l = proto.lower()
        event = 'http_request' if proto_l == 'http' else ('dns_query' if proto_l == 'dns' else 'packet')

        conds = []
        if dport.isdigit():
            conds.append({'field': 'dport', 'eq': int(dport)})
        for c in contents[:3]:
            field = 'domain' if event == 'dns_query' else ('path' if event == 'http_request' else 'payload')
            conds.append({'field': field, 'contains': c})
        if not conds:
            conds.append({'field': 'src', 'exists': True})

        rules.append({
            'id': f'SURICATA-{sid}',
            'title': msg,
            'description': f'Imported from Suricata rule sid:{sid} ({proto.upper()})',
            'severity': 'high' if 'trojan' in msg.lower() or 'exploit' in msg.lower() else 'medium',
            'event': event,
            'when': {'all': conds},
            'dedupe': ['src', 'dst'],
            'message': f'{msg}: {{src}} -> {{dst}}',
            'tags': ['imported', 'suricata', proto_l],
        })
    return rules


def import_sigma_rules(text):
    """Parse one or more Sigma YAML documents and convert them into NetMon rule dicts."""
    rules = []
    for doc in yaml.safe_load_all(text or ''):
        if not isinstance(doc, dict) or not doc.get('title'):
            continue
        rid = str(doc.get('id') or f'SIGMA-{len(rules) + 1}')[:32].upper()
        if not rid.startswith('SIGMA-'):
            rid = f'SIGMA-{rid[:12]}'
        level = _SIGMA_LEVEL_MAP.get(str(doc.get('level') or 'medium').lower(), 'medium')
        ls = doc.get('logsource') or {}
        cat = str(ls.get('category') or ls.get('service') or '').lower()
        event = 'dns_query' if 'dns' in cat else ('http_request' if 'http' in cat or 'proxy' in cat else 'packet')

        det = doc.get('detection') or {}
        conds = []
        for key, val in det.items():
            if key == 'condition' or not isinstance(val, dict):
                continue
            for field_raw, match_val in val.items():
                parts = str(field_raw).split('|')
                fname = parts[0].lower()
                if fname in ('query', 'queryname', 'qname'):
                    fname = 'domain'
                elif fname in ('c-uri', 'cs-uri-stem', 'uri', 'url'):
                    fname = 'path'
                elif fname in ('cs-host', 'hostname'):
                    fname = 'host'
                elif fname in ('destinationport', 'dst_port'):
                    fname = 'dport'
                op = 'contains'
                if 'endswith' in parts:
                    op = 'endswith'
                elif 'startswith' in parts:
                    op = 'startswith'
                elif 're' in parts:
                    op = 'regex'
                elif isinstance(match_val, int):
                    op = 'eq'
                val_item = match_val[0] if isinstance(match_val, list) and match_val else match_val
                conds.append({'field': fname, op: val_item})
        if not conds:
            conds.append({'field': 'src', 'exists': True})

        mitre_tags = [
            t.replace('attack.', '').upper()
            for t in (doc.get('tags') or [])
            if isinstance(t, str) and t.lower().startswith('attack.t')
        ]
        rules.append({
            'id': rid,
            'title': str(doc['title']),
            'description': str(doc.get('description') or 'Imported Sigma rule'),
            'severity': level,
            'event': event,
            'when': {'all': conds},
            'dedupe': ['src', 'dst'],
            'message': f"{doc['title']}: {{src}} -> {{dst}}",
            'mitre': mitre_tags,
            'tags': ['imported', 'sigma'],
        })
    return rules
