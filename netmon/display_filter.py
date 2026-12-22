"""Wireshark-style display filtering, field autocomplete, validation, and coloring rules.

Uses ``tshark -Y <filter>`` when tshark is installed (full Wireshark display-filter
syntax, plus optional TLS keylog decryption), with a dependency-free Python parser
fallback for common fields when tshark is unavailable.
"""
import atexit
import os
import re
import shutil
import subprocess
import tempfile
import threading

from scapy.all import wrpcap


class FilterError(ValueError):
    """Raised for an invalid display filter."""


# ---------------------------------------------------------------- Autocomplete field catalog
FILTER_FIELDS = [
    {'name': 'frame.number', 'type': 'uint', 'description': 'Packet number in buffer'},
    {'name': 'frame.len', 'type': 'uint', 'description': 'Frame length in bytes'},
    {'name': 'frame.protocols', 'type': 'string', 'description': 'Colon-separated protocol stack'},
    {'name': 'eth.src', 'type': 'mac', 'description': 'Source MAC address'},
    {'name': 'eth.dst', 'type': 'mac', 'description': 'Destination MAC address'},
    {'name': 'eth.addr', 'type': 'mac', 'description': 'Source or destination MAC address'},
    {'name': 'ip.src', 'type': 'ip', 'description': 'Source IPv4 address'},
    {'name': 'ip.dst', 'type': 'ip', 'description': 'Destination IPv4 address'},
    {'name': 'ip.addr', 'type': 'ip', 'description': 'Source or destination IPv4 address'},
    {'name': 'ip.proto', 'type': 'string', 'description': 'IP protocol name/number'},
    {'name': 'ip.ttl', 'type': 'uint', 'description': 'IP Time-To-Live'},
    {'name': 'ipv6.src', 'type': 'ip', 'description': 'Source IPv6 address'},
    {'name': 'ipv6.dst', 'type': 'ip', 'description': 'Destination IPv6 address'},
    {'name': 'ipv6.addr', 'type': 'ip', 'description': 'Source or destination IPv6 address'},
    {'name': 'tcp', 'type': 'proto', 'description': 'Transmission Control Protocol'},
    {'name': 'tcp.port', 'type': 'uint', 'description': 'TCP source or destination port'},
    {'name': 'tcp.srcport', 'type': 'uint', 'description': 'TCP source port'},
    {'name': 'tcp.dstport', 'type': 'uint', 'description': 'TCP destination port'},
    {'name': 'tcp.flags', 'type': 'string', 'description': 'TCP flags string (S, SA, PA, R, F)'},
    {'name': 'tcp.flags.syn', 'type': 'bool', 'description': 'TCP SYN flag (1 or 0)'},
    {'name': 'tcp.flags.ack', 'type': 'bool', 'description': 'TCP ACK flag (1 or 0)'},
    {'name': 'tcp.flags.fin', 'type': 'bool', 'description': 'TCP FIN flag (1 or 0)'},
    {'name': 'tcp.flags.reset', 'type': 'bool', 'description': 'TCP RST flag (1 or 0)'},
    {'name': 'tcp.flags.psh', 'type': 'bool', 'description': 'TCP PSH flag (1 or 0)'},
    {'name': 'tcp.flags.urg', 'type': 'bool', 'description': 'TCP URG flag (1 or 0)'},
    {'name': 'tcp.seq', 'type': 'uint', 'description': 'TCP sequence number'},
    {'name': 'tcp.ack', 'type': 'uint', 'description': 'TCP acknowledgment number'},
    {'name': 'tcp.window_size', 'type': 'uint', 'description': 'TCP window size'},
    {'name': 'tcp.payload', 'type': 'string', 'description': 'TCP payload text'},
    {'name': 'udp', 'type': 'proto', 'description': 'User Datagram Protocol'},
    {'name': 'udp.port', 'type': 'uint', 'description': 'UDP source or destination port'},
    {'name': 'udp.srcport', 'type': 'uint', 'description': 'UDP source port'},
    {'name': 'udp.dstport', 'type': 'uint', 'description': 'UDP destination port'},
    {'name': 'udp.payload', 'type': 'string', 'description': 'UDP payload text'},
    {'name': 'dns', 'type': 'proto', 'description': 'Domain Name System'},
    {'name': 'dns.qry.name', 'type': 'string', 'description': 'DNS queried domain name'},
    {'name': 'dns.qry.type', 'type': 'string', 'description': 'DNS query type (A, AAAA, TXT, ...)'},
    {'name': 'dns.flags.rcode', 'type': 'uint', 'description': 'DNS response code (0=NOERROR, 3=NXDOMAIN)'},
    {'name': 'http', 'type': 'proto', 'description': 'Hypertext Transfer Protocol'},
    {'name': 'http.host', 'type': 'string', 'description': 'HTTP Host header'},
    {'name': 'http.request.method', 'type': 'string', 'description': 'HTTP method (GET, POST, ...)'},
    {'name': 'http.request.uri', 'type': 'string', 'description': 'HTTP request path/URI'},
    {'name': 'http.user_agent', 'type': 'string', 'description': 'HTTP User-Agent header'},
    {'name': 'http.response.code', 'type': 'uint', 'description': 'HTTP status code (200, 404, 500, ...)'},
    {'name': 'http.content_type', 'type': 'string', 'description': 'HTTP Content-Type header'},
    {'name': 'tls', 'type': 'proto', 'description': 'Transport Layer Security / HTTPS'},
    {'name': 'tls.handshake.extensions_server_name', 'type': 'string', 'description': 'TLS Server Name Indication (SNI)'},
    {'name': 'tls.ja3', 'type': 'string', 'description': 'TLS ClientHello JA3 hash'},
    {'name': 'tls.ja4', 'type': 'string', 'description': 'TLS ClientHello JA4 fingerprint'},
    {'name': 'quic', 'type': 'proto', 'description': 'QUIC / HTTP3 traffic'},
    {'name': 'arp', 'type': 'proto', 'description': 'Address Resolution Protocol'},
    {'name': 'arp.opcode', 'type': 'uint', 'description': 'ARP opcode (1=request, 2=reply)'},
    {'name': 'arp.src.hw_mac', 'type': 'mac', 'description': 'ARP sender MAC address'},
    {'name': 'arp.src.proto_ipv4', 'type': 'ip', 'description': 'ARP sender IPv4 address'},
    {'name': 'arp.dst.hw_mac', 'type': 'mac', 'description': 'ARP target MAC address'},
    {'name': 'arp.dst.proto_ipv4', 'type': 'ip', 'description': 'ARP target IPv4 address'},
    {'name': 'icmp', 'type': 'proto', 'description': 'Internet Control Message Protocol'},
    {'name': 'icmp.type', 'type': 'uint', 'description': 'ICMP type (8=echo req, 0=reply)'},
    {'name': 'icmp.code', 'type': 'uint', 'description': 'ICMP code'},
    {'name': 'data.text', 'type': 'string', 'description': 'Decoded application payload text'},
    {'name': 'process.name', 'type': 'string', 'description': 'Owning host process executable name (Linux live capture)'},
    {'name': 'process.pid', 'type': 'uint', 'description': 'Owning host process PID'},
    {'name': 'process.user', 'type': 'string', 'description': 'Owning host process username'},
    {'name': 'process.container', 'type': 'string', 'description': 'Owning Docker/containerd/K8s container ID'},
]

# Known fields accepted by the Python fallback parser
_KNOWN_FIELDS = {f['name'] for f in FILTER_FIELDS} | {
    'frame', 'frame.num', 'frame.cap_len', 'eth', 'ip', 'ipv6', 'net.src.ip', 'net.dst.ip',
    'tcp.seq_raw', 'tcp.ack_raw', 'tcp.window_size_value', 'tcp.flags.reset',
    'dns.qry.name.len', 'dns.rcode', 'http.request', 'http.response', 'http.request.full_uri',
    'tls.handshake.extensions.sni', 'tls.handshake.version', 'https', 'data', 'data.data',
}


# ---------------------------------------------------------------- Coloring rules (Wireshark-style)
DEFAULT_COLOR_RULES = [
    {'id': 'secret-redacted', 'name': 'Credential / Alert', 'bg': 'rgba(255, 51, 85, 0.22)', 'fg': '#ff6b84', 'border': '#ff3355'},
    {'id': 'tcp-rst', 'name': 'TCP RST', 'bg': 'rgba(255, 51, 85, 0.14)', 'fg': '#ff8da1', 'border': '#ff3355'},
    {'id': 'http-error', 'name': 'HTTP 4xx/5xx', 'bg': 'rgba(255, 176, 0, 0.18)', 'fg': '#ffd37a', 'border': '#ffb000'},
    {'id': 'dns-error', 'name': 'DNS Error (NXDOMAIN/SERVFAIL)', 'bg': 'rgba(244, 63, 94, 0.16)', 'fg': '#fda4af', 'border': '#f43f5e'},
    {'id': 'tcp-syn', 'name': 'TCP SYN / Handshake', 'bg': 'rgba(148, 163, 184, 0.12)', 'fg': '#cbd5e1', 'border': '#64748b'},
    {'id': 'tcp-fin', 'name': 'TCP FIN', 'bg': 'rgba(100, 116, 139, 0.10)', 'fg': '#94a3b8', 'border': '#475569'},
    {'id': 'http', 'name': 'HTTP Cleartext', 'bg': 'rgba(0, 230, 138, 0.10)', 'fg': '#6ee7b7', 'border': '#00e68a'},
    {'id': 'dns', 'name': 'DNS', 'bg': 'rgba(0, 212, 255, 0.09)', 'fg': '#7dd3fc', 'border': '#00d4ff'},
    {'id': 'tls', 'name': 'TLS / HTTPS / QUIC', 'bg': 'rgba(167, 139, 250, 0.10)', 'fg': '#c4b5fd', 'border': '#a78bfa'},
    {'id': 'arp', 'name': 'ARP', 'bg': 'rgba(255, 176, 0, 0.08)', 'fg': '#fcd34d', 'border': '#d97706'},
    {'id': 'icmp', 'name': 'ICMP', 'bg': 'rgba(251, 146, 60, 0.10)', 'fg': '#fdba74', 'border': '#fb923c'},
]

_COLOR_RULE_MAP = {r['id']: r for r in DEFAULT_COLOR_RULES}


def classify_packet_color(pkt):
    """Return the matching Wireshark-style coloring rule ID for a packet_info dict."""
    if not isinstance(pkt, dict):
        return None
    if pkt.get('frame_redacted') or pkt.get('payload_redacted'):
        return 'secret-redacted'
    details = pkt.get('details') or {}
    http = pkt.get('http_info') or {}
    proto = str(pkt.get('protocol') or '').upper()
    flags = str(details.get('flags') or '')

    if 'R' in flags:
        return 'tcp-rst'
    status = http.get('status')
    if status is not None:
        try:
            code = int(str(status).split()[0])
            if code >= 400:
                return 'http-error'
        except (ValueError, IndexError):
            pass
    rcode = details.get('rcode')
    if proto == 'DNS' and rcode is not None and str(rcode) not in ('', '0', 'NOERROR'):
        return 'dns-error'
    if 'S' in flags and 'P' not in flags:
        return 'tcp-syn'
    if 'F' in flags:
        return 'tcp-fin'
    if proto == 'HTTP' or http:
        return 'http'
    if proto == 'DNS' or details.get('query'):
        return 'dns'
    if proto in ('HTTPS', 'TLS', 'QUIC') or details.get('sni'):
        return 'tls'
    if proto == 'ARP':
        return 'arp'
    if proto in ('ICMP', 'ICMPV6'):
        return 'icmp'
    return None


# ---------------------------------------------------------------- Python fallback parser
_TOKEN_RE = re.compile(r"""
    \s*(
        \( | \) | \{ | \} |
        && | \|\| | == | != | >= | <= | > | < | ! | ~ |
        "(?:\\.|[^"\\])*" | '(?:\\.|[^'\\])*' |
        [A-Za-z0-9_.:/\-*+]+
    )
""", re.X)


def _tokenize(expr):
    pos, tokens = 0, []
    while pos < len(expr):
        m = _TOKEN_RE.match(expr, pos)
        if not m:
            if expr[pos:].strip() == '':
                break
            raise FilterError(f'unexpected character near {expr[pos:pos + 12]!r}')
        tok = m.group(1)
        pos = m.end()
        low = tok.lower()
        if low == 'and':
            tok = '&&'
        elif low == 'or':
            tok = '||'
        elif low == 'not':
            tok = '!'
        elif low == 'eq':
            tok = '=='
        elif low == 'ne':
            tok = '!='
        tokens.append(tok)
    return tokens


def _unquote(token):
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ('"', "'"):
        return token[1:-1].replace('\\"', '"').replace("\\'", "'")
    return token


def _protocol_present(pkt, proto_name):
    proto = str(pkt.get('protocol') or '').lower()
    details = pkt.get('details') or {}
    http = pkt.get('http_info') or {}
    layers = [str(l.get('name', '')).lower() for l in (pkt.get('layers') or []) if isinstance(l, dict)]
    if proto_name == 'tcp':
        return proto in ('tcp', 'http', 'https', 'tls') or 'flags' in details or 'seq' in details or 'tcp' in layers
    if proto_name == 'udp':
        return proto in ('udp', 'dns', 'quic') or 'udp' in layers
    if proto_name == 'http':
        return proto == 'http' or bool(http)
    if proto_name in ('tls', 'https'):
        return proto in ('https', 'tls') or bool(details.get('sni') or details.get('ja3') or details.get('ja4'))
    if proto_name == 'dns':
        return proto == 'dns' or bool(details.get('query'))
    if proto_name == 'arp':
        return proto == 'arp' or 'operation' in details
    if proto_name == 'icmp':
        return proto in ('icmp', 'icmpv6') or ('type' in details and 'code' in details)
    if proto_name == 'quic':
        return proto == 'quic'
    if proto_name == 'ip':
        return bool(pkt.get('src_ip') and ':' not in str(pkt.get('src_ip')))
    if proto_name == 'ipv6':
        return bool(pkt.get('src_ip') and ':' in str(pkt.get('src_ip')))
    if proto_name == 'eth':
        return bool(pkt.get('src_mac') or pkt.get('dst_mac'))
    if proto_name in ('frame', 'data'):
        return True
    return proto == proto_name


def _packet_values(pkt, field):
    """Return all values for a Wireshark-style field from a normalized packet_info dict."""
    name = field.lower()
    if name not in _KNOWN_FIELDS:
        raise FilterError(f'unknown field {field!r}')
    details = pkt.get('details') or {}
    http = pkt.get('http_info') or {}
    protocols = [l.get('name', '').lower() for l in (pkt.get('layers') or []) if isinstance(l, dict)]
    http_host = http.get('host') or ''
    path = http.get('path') or ''
    sni = details.get('sni') or ''
    dns_q = details.get('query') or ''
    payload = pkt.get('payload') or ''

    if name in ('frame.number', 'frame.num'):
        return [pkt.get('id')]
    if name in ('frame.len', 'frame.cap_len'):
        return [pkt.get('size')]
    if name == 'frame.protocols':
        return [':'.join(protocols or [str(pkt.get('protocol', '')).lower()])]
    if name in ('eth.src', 'eth.addr'):
        return [pkt.get('src_mac', '')] + ([pkt.get('dst_mac', '')] if name == 'eth.addr' else [])
    if name == 'eth.dst':
        return [pkt.get('dst_mac', '')]
    if name in ('ip.src', 'ipv6.src', 'net.src.ip'):
        return [pkt.get('src_ip', '')]
    if name in ('ip.dst', 'ipv6.dst', 'net.dst.ip'):
        return [pkt.get('dst_ip', '')]
    if name in ('ip.addr', 'ipv6.addr'):
        return [pkt.get('src_ip', ''), pkt.get('dst_ip', '')]
    if name in ('ip.proto', 'ipv6.nxt'):
        return [pkt.get('protocol', '')]
    if name == 'ip.ttl':
        return [pkt.get('ttl')] if pkt.get('ttl') is not None else []
    if name in ('tcp.port', 'udp.port'):
        return [v for v in (details.get('sport'), details.get('dport')) if v is not None]
    if name in ('tcp.srcport', 'udp.srcport'):
        return [details.get('sport')] if details.get('sport') is not None else []
    if name in ('tcp.dstport', 'udp.dstport'):
        return [details.get('dport')] if details.get('dport') is not None else []
    if name == 'tcp.flags':
        return [details.get('flags', '')]
    if name.startswith('tcp.flags.'):
        flags = str(details.get('flags') or '')
        mapping = {'syn': 'S', 'ack': 'A', 'fin': 'F', 'rst': 'R', 'reset': 'R', 'psh': 'P', 'urg': 'U'}
        bit = mapping.get(name.split('.')[-1])
        return [1 if bit and bit in flags else 0]
    if name in ('tcp.seq', 'tcp.seq_raw'):
        return [details.get('seq')] if details.get('seq') is not None else []
    if name in ('tcp.ack', 'tcp.ack_raw'):
        return [details.get('ack')] if details.get('ack') is not None else []
    if name in ('tcp.window_size_value', 'tcp.window_size'):
        return [details.get('window')] if details.get('window') is not None else []
    if name == 'dns.qry.name':
        return [dns_q] if dns_q else []
    if name == 'dns.qry.name.len':
        return [len(dns_q)] if dns_q else []
    if name == 'dns.qry.type':
        return [details.get('qtype')] if details.get('qtype') is not None else []
    if name in ('dns.flags.rcode', 'dns.rcode'):
        return [details.get('rcode')] if details.get('rcode') is not None else []
    if name == 'http.host':
        return [http_host] if http_host else []
    if name == 'http.request':
        return [1] if http.get('type') == 'request' else []
    if name == 'http.response':
        return [1] if http.get('type') == 'response' else []
    if name == 'http.request.method':
        return [http.get('method', '')] if http.get('method') else []
    if name in ('http.request.uri', 'http.request.full_uri'):
        return [path] if path else []
    if name == 'http.user_agent':
        return [http.get('user_agent', '')] if http.get('user_agent') else []
    if name == 'http.response.code':
        return [http.get('status', '')] if http.get('status') is not None else []
    if name == 'http.content_type':
        return [http.get('content_type', '')] if http.get('content_type') else []
    if name in ('tls.handshake.extensions_server_name', 'tls.handshake.extensions.sni'):
        return [sni] if sni else []
    if name == 'tls.handshake.version':
        return [details.get('tls_version', '')] if details.get('tls_version') else []
    if name == 'tls.ja3':
        return [details.get('ja3', '')] if details.get('ja3') else []
    if name == 'tls.ja4':
        return [details.get('ja4', '')] if details.get('ja4') else []
    if name == 'arp.opcode':
        return [details.get('operation', '')] if details.get('operation') is not None else []
    if name in ('arp.src.hw_mac', 'arp.src.proto_ipv4'):
        return [details.get('hwsrc', '')] if name.endswith('hw_mac') else [pkt.get('src_ip', '')]
    if name in ('arp.dst.hw_mac', 'arp.dst.proto_ipv4'):
        return [details.get('hwdst', '')] if name.endswith('hw_mac') else [pkt.get('dst_ip', '')]
    if name == 'icmp.type':
        return [details.get('type')] if details.get('type') is not None else []
    if name == 'icmp.code':
        return [details.get('code')] if details.get('code') is not None else []
    if name in ('frame', 'eth', 'ip', 'ipv6', 'tcp', 'udp', 'http', 'dns', 'tls', 'https', 'quic', 'arp', 'icmp', 'data'):
        return [payload, http_host, path, dns_q, sni, pkt.get('protocol', '')]
    if name in ('tcp.payload', 'udp.payload', 'data.data', 'data.text'):
        return [payload] if payload else []
    if name.startswith('process.'):
        proc = pkt.get('process') or {}
        if name == 'process.name':
            return [proc.get('name', '')] if proc.get('name') else []
        if name == 'process.pid':
            return [proc.get('pid')] if proc.get('pid') is not None else []
        if name == 'process.user':
            return [proc.get('user', '')] if proc.get('user') else []
        if name == 'process.container':
            return [proc.get('container_id', '')] if proc.get('container_id') else []
    return []


def _as_number(value):
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value))
    except (TypeError, ValueError):
        return None


def _compare(left, op, right):
    if op in ('==', '!='):
        lnum, rnum = _as_number(left), _as_number(right)
        if lnum is not None and rnum is not None:
            result = lnum == rnum
        else:
            result = str(left).lower() == str(right).lower()
        return result if op == '==' else not result
    if op in ('>', '<', '>=', '<='):
        lnum, rnum = _as_number(left), _as_number(right)
        if lnum is None or rnum is None:
            return False
        return {'>': lnum > rnum, '<': lnum < rnum, '>=': lnum >= rnum, '<=': lnum <= rnum}[op]
    if op in ('contains', '~', 'matches'):
        if op in ('~', 'matches'):
            try:
                return re.search(str(right), str(left or '')) is not None
            except re.error as exc:
                raise FilterError(f'invalid regex: {exc}') from exc
        return str(right).lower() in str(left or '').lower()
    raise FilterError(f'unsupported operator {op}')


_BINARY_OPS = {'==', '!=', '>', '<', '>=', '<=', 'contains', '~', 'matches', 'in'}


class _Parser:
    def __init__(self, tokens, pkt):
        self.tokens = tokens
        self.pos = 0
        self.pkt = pkt

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self):
        tok = self.peek()
        if tok is None:
            raise FilterError('unexpected end of filter')
        self.pos += 1
        return tok

    def parse_or(self):
        value = self.parse_and()
        while self.peek() == '||':
            self.take()
            rhs = self.parse_and()
            value = bool(value) or bool(rhs)
        return value

    def parse_and(self):
        value = self.parse_not()
        while self.peek() == '&&':
            self.take()
            rhs = self.parse_not()
            value = bool(value) and bool(rhs)
        return value

    def parse_not(self):
        if self.peek() == '!':
            self.take()
            return not self.parse_not()
        return self.parse_atom()

    def parse_atom(self):
        tok = self.peek()
        if tok == '(':
            self.take()
            value = self.parse_or()
            if self.peek() != ')':
                raise FilterError('missing closing parenthesis')
            self.take()
            return value
        if tok is None:
            raise FilterError('unexpected end of filter')
        field = self.take()
        if field in ('&&', '||', ')', '{', '}'):
            raise FilterError(f'unexpected token {field!r}')
        fname = field.lower()
        if fname not in _KNOWN_FIELDS:
            raise FilterError(f'unknown field {field!r}')

        nxt = self.peek()
        # Bare presence check (e.g. `dns`, `http`, `tcp.flags.syn`, `!arp`)
        if nxt is None or nxt in ('&&', '||', ')'):
            if fname in ('frame', 'eth', 'ip', 'ipv6', 'tcp', 'udp', 'http', 'dns', 'tls', 'https', 'quic', 'arp', 'icmp', 'data'):
                return _protocol_present(self.pkt, fname)
            vals = _packet_values(self.pkt, field)
            return any(bool(v) and v != 0 and v != '' for v in vals)

        op = self.take().lower()
        if op == 'eq':
            op = '=='
        elif op == 'ne':
            op = '!='
        negate = False
        if op == '!':
            if self.take().lower() != 'contains':
                raise FilterError(f'unsupported operator combination near {field}')
            op, negate = 'contains', True
        elif op == '~' and (self.peek() or '').lower() == 'contains':
            self.take()
            op = 'contains'

        if op not in _BINARY_OPS:
            raise FilterError(f'unsupported operator {op!r}')

        # Set membership: `tcp.port in {80 443 8080}`
        if op == 'in':
            if self.take() != '{':
                raise FilterError('expected "{" after "in"')
            targets = []
            while self.peek() not in (None, '}'):
                targets.append(_unquote(self.take()))
            if self.peek() != '}':
                raise FilterError('missing closing "}"')
            self.take()
            values = _packet_values(self.pkt, field)
            return any(_compare(v, '==', t) for v in values for t in targets)

        value_tok = self.take()
        if value_tok in ('&&', '||', ')', '{', '}'):
            raise FilterError(f'missing value after {op!r}')
        target = _unquote(value_tok)
        values = _packet_values(self.pkt, field)
        if not values:
            result = False
        else:
            result = any(_compare(v, op, target) for v in values)
        return not result if negate else result


def match_packet_python(pkt, expr):
    tokens = _tokenize(expr)
    if not tokens:
        raise FilterError('empty filter')
    parser = _Parser(tokens, pkt)
    result = parser.parse_or()
    if parser.pos != len(tokens):
        raise FilterError(f'unexpected token {tokens[parser.pos]!r}')
    return bool(result)


def validate_filter(expr):
    """Validate a Wireshark display filter without needing a capture buffer.

    Returns ``{'valid': bool, 'error': str | None, 'engine': str}``.
    """
    expr = (expr or '').strip()
    if not expr:
        return {'valid': True, 'error': None, 'engine': 'none'}
    tshark = shutil.which('tshark')
    if tshark:
        # tshark -Y <expr> -r /dev/null or empty pcap validates syntax cleanly
        fd, tmp = tempfile.mkstemp(suffix='.pcap')
        os.close(fd)
        try:
            # Minimal valid 24-byte libpcap global header (0 packets)
            with open(tmp, 'wb') as fh:
                fh.write(b'\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00\x01\x00\x00\x00')
            res = subprocess.run([tshark, '-n', '-r', tmp, '-Y', expr],
                                 capture_output=True, text=True, timeout=5)
            if res.returncode == 0:
                return {'valid': True, 'error': None, 'engine': 'tshark'}
            err = (res.stderr or res.stdout or 'invalid display filter').strip().splitlines()
            return {'valid': False, 'error': err[0] if err else 'invalid display filter', 'engine': 'tshark'}
        except Exception:
            pass
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    try:
        match_packet_python({'details': {}, 'http_info': {}, 'layers': []}, expr)
        return {'valid': True, 'error': None, 'engine': 'python'}
    except FilterError as exc:
        return {'valid': False, 'error': str(exc), 'engine': 'python'}


# ---------------------------------------------------------------- Cached temp PCAP for tshark
_CACHE_LOCK = threading.Lock()
_PCAP_CACHE = {'key': None, 'path': None}
_FILTER_RESULT_CACHE = {}   # (ids_key, expr, keylog) -> (matched_ids_set, engine)
_FILTER_CACHE_MAX = 64


def filter_cache_stats():
    with _CACHE_LOCK:
        return {'entries': len(_FILTER_RESULT_CACHE), 'max_entries': _FILTER_CACHE_MAX,
                'pcap_cached': bool(_PCAP_CACHE.get('path'))}


def _cleanup_cache():
    path = _PCAP_CACHE.get('path')
    if path and os.path.exists(path):
        try:
            os.unlink(path)
        except OSError:
            pass


atexit.register(_cleanup_cache)


def _cached_pcap_for(packets, raw_by_id):
    """Write packets to a cached temp PCAP only when the packet sequence changes."""
    ordered_ids = tuple(p['id'] for p in packets)
    cache_id = tuple((pid, id(raw_by_id[pid])) for pid in ordered_ids)
    with _CACHE_LOCK:
        if _PCAP_CACHE['key'] == cache_id and _PCAP_CACHE['path'] and os.path.exists(_PCAP_CACHE['path']):
            return _PCAP_CACHE['path']
        old_path = _PCAP_CACHE.get('path')
        fd, tmp = tempfile.mkstemp(suffix='.pcap')
        os.close(fd)
        wrpcap(tmp, [raw_by_id[pid] for pid in ordered_ids])
        _PCAP_CACHE['key'] = cache_id
        _PCAP_CACHE['path'] = tmp
        if old_path and old_path != tmp:
            try:
                os.unlink(old_path)
            except OSError:
                pass
        return tmp


_TSHARK_SEM = threading.BoundedSemaphore(4)


def filter_packets(packets, raw_by_id, expr, keylog_path=None):
    """Filter packet_info dicts by a Wireshark display filter.

    Returns ``(matched_packets, engine)`` where engine is ``'tshark'`` or ``'python'``.
    Uses a result cache keyed by packet IDs + expression + keylog + engine for <1ms repeated queries.
    """
    expr = (expr or '').strip()
    if not expr:
        return list(packets), 'none'

    tshark = shutil.which('tshark')
    raw_pkts = [p for p in packets if p.get('id') in raw_by_id]
    can_use_tshark = bool(tshark) and bool(raw_pkts) and ('process.' not in expr.lower())
    if can_use_tshark and 'frame.number' in expr and len(raw_pkts) != len(packets):
        try:
            matched = [p for p in packets if match_packet_python(p, expr)]
            return matched, 'python'
        except FilterError:
            pass  # Expression uses tshark-only fields; fall through to tshark

    ids_key = (
        len(packets),
        packets[0].get('id') if packets else None,
        packets[-1].get('id') if packets else None,
        packets[0].get('size') if packets else None,
        packets[-1].get('size') if packets else None,
        len(raw_pkts),
        can_use_tshark,
    )
    cache_key = (ids_key, expr, keylog_path or '')
    with _CACHE_LOCK:
        cached = _FILTER_RESULT_CACHE.get(cache_key)
    if cached is not None:
        matched_ids, eng = cached
        return [p for p in packets if p.get('id') in matched_ids], eng

    if can_use_tshark:
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(suffix='.pcap')
            os.close(fd)
            wrpcap(tmp, [raw_by_id[p['id']] for p in raw_pkts])
            cmd = [tshark, '-n', '-r', tmp, '-Y', expr, '-T', 'fields', '-e', 'frame.number']
            if keylog_path and os.path.isfile(keylog_path):
                cmd.extend(['-o', f'tls.keylog_file:{keylog_path}'])
            with _TSHARK_SEM:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            if res.returncode != 0:
                err = (res.stderr or res.stdout or 'invalid display filter').strip().splitlines()
                raise FilterError(err[0] if err else 'invalid display filter')
            frames = set()
            for line in res.stdout.splitlines():
                for part in line.split(','):
                    part = part.strip()
                    if part.isdigit():
                        frames.add(int(part))
            matched_ids = {raw_pkts[n - 1].get('id') for n in frames if 1 <= n <= len(raw_pkts)}
            for p in packets:
                if p.get('id') not in raw_by_id:
                    try:
                        if match_packet_python(p, expr):
                            matched_ids.add(p.get('id'))
                    except FilterError:
                        pass
            matched = [p for p in packets if p.get('id') in matched_ids]
            with _CACHE_LOCK:
                if len(_FILTER_RESULT_CACHE) >= _FILTER_CACHE_MAX:
                    _FILTER_RESULT_CACHE.clear()
                _FILTER_RESULT_CACHE[cache_key] = (matched_ids, 'tshark')
            return matched, 'tshark'
        except subprocess.TimeoutExpired as exc:
            raise FilterError('tshark display filter timed out') from exc
        except OSError:
            pass
        finally:
            if tmp and os.path.exists(tmp):
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
    matched = [p for p in packets if match_packet_python(p, expr)]
    with _CACHE_LOCK:
        if len(_FILTER_RESULT_CACHE) >= _FILTER_CACHE_MAX:
            _FILTER_RESULT_CACHE.clear()
        _FILTER_RESULT_CACHE[cache_key] = ({p.get('id') for p in matched}, 'python')
    return matched, 'python'
