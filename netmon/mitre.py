"""MITRE ATT&CK technique reference used by detection rules.

Subset of enterprise techniques relevant to network monitoring. Rule authors reference techniques by
ID (``mitre: [T1046, T1595.002]``) and the engine expands them to ``{id, technique, tactic}``.
"""

TECHNIQUES = {
    'T1018': {'technique': 'Remote System Discovery', 'tactic': 'Discovery'},
    'T1021': {'technique': 'Remote Services', 'tactic': 'Lateral Movement'},
    'T1040': {'technique': 'Network Sniffing', 'tactic': 'Credential Access'},
    'T1041': {'technique': 'Exfiltration Over C2 Channel', 'tactic': 'Exfiltration'},
    'T1046': {'technique': 'Network Service Discovery', 'tactic': 'Discovery'},
    'T1048': {'technique': 'Exfiltration Over Alternative Protocol', 'tactic': 'Exfiltration'},
    'T1071': {'technique': 'Application Layer Protocol', 'tactic': 'Command and Control'},
    'T1071.001': {'technique': 'Web Protocols', 'tactic': 'Command and Control'},
    'T1071.004': {'technique': 'DNS', 'tactic': 'Command and Control'},
    'T1095': {'technique': 'Non-Application Layer Protocol', 'tactic': 'Command and Control'},
    'T1105': {'technique': 'Ingress Tool Transfer', 'tactic': 'Command and Control'},
    'T1498': {'technique': 'Network Denial of Service', 'tactic': 'Impact'},
    'T1498.001': {'technique': 'Direct Network Flood', 'tactic': 'Impact'},
    'T1552': {'technique': 'Unsecured Credentials', 'tactic': 'Credential Access'},
    'T1557': {'technique': 'Adversary-in-the-Middle', 'tactic': 'Credential Access'},
    'T1557.002': {'technique': 'ARP Cache Poisoning', 'tactic': 'Credential Access'},
    'T1568': {'technique': 'Dynamic Resolution', 'tactic': 'Command and Control'},
    'T1568.002': {'technique': 'Domain Generation Algorithms', 'tactic': 'Command and Control'},
    'T1571': {'technique': 'Non-Standard Port', 'tactic': 'Command and Control'},
    'T1572': {'technique': 'Protocol Tunneling', 'tactic': 'Command and Control'},
    'T1573': {'technique': 'Encrypted Channel', 'tactic': 'Command and Control'},
    'T1595': {'technique': 'Active Scanning', 'tactic': 'Reconnaissance'},
    'T1595.001': {'technique': 'Scanning IP Blocks', 'tactic': 'Reconnaissance'},
    'T1595.002': {'technique': 'Vulnerability Scanning', 'tactic': 'Reconnaissance'},
}


def lookup(tech_id):
    """Expand a technique ID to a dict. Unknown IDs are preserved with empty labels."""
    info = TECHNIQUES.get(tech_id)
    if info:
        return {'id': tech_id, 'technique': info['technique'], 'tactic': info['tactic']}
    return {'id': tech_id, 'technique': '', 'tactic': ''}


def expand(ids):
    """Expand a list of IDs or dicts into normalized technique dicts."""
    out = []
    for item in ids or []:
        if isinstance(item, dict):
            tech = dict(item)
            known = TECHNIQUES.get(tech.get('id', ''))
            if known:
                tech.setdefault('technique', known['technique'])
                tech.setdefault('tactic', known['tactic'])
            out.append(tech)
        elif isinstance(item, str):
            out.append(lookup(item.strip()))
    return out


def label(techniques):
    """Compact human label, e.g. ``T1046 Network Service Discovery (Discovery)``."""
    parts = []
    for tech in techniques or []:
        tid = tech.get('id', '')
        name = tech.get('technique') or ''
        tactic = tech.get('tactic') or ''
        text = ' '.join(p for p in (tid, name) if p)
        if tactic:
            text += f' ({tactic})'
        parts.append(text)
    return '; '.join(parts)
