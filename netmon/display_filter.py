"""Wireshark-style display filtering for buffered packets.

Uses ``tshark -Y <filter>`` when tshark is installed (full Wireshark display-filter
syntax), with a dependency-free Python parser fallback for common fields when tshark
is unavailable.
"""
import os
import re
import shutil
import subprocess
import tempfile

from scapy.all import wrpcap


class FilterError(ValueError):
    """Raised for an invalid display filter."""


# ---------------------------------------------------------------- Python fallback
_TOKEN_RE = re.compile(r"""
    \s*(
        \( | \) |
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
        if low in ('and',):
            tok = '&&'
        elif low in ('or',):
            tok = '||'
        elif low in ('not',):
            tok = '!'
        elif low in ('eq',):
            tok = '=='
        elif low in ('ne',):
            tok = '!='
        tokens.append(tok)
    return tokens


def _unquote(token):
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ('"', "'"):
        return token[1:-1].replace('\\"', '"').replace("\\'", "'")
    return token


def _packet_values(pkt, field):
    """Return all values for a Wireshark-style field from a normalized packet_info dict."""
    name = field.lower()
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
    if name in ('eth.dst',):
        return [pkt.get('dst_mac', '')]
    if name in ('ip.src', 'ipv6.src', 'net.src.ip'):
        return [pkt.get('src_ip', '')]
    if name in ('ip.dst', 'ipv6.dst', 'net.dst.ip'):
        return [pkt.get('dst_ip', '')]
    if name in ('ip.addr', 'ipv6.addr', 'net.src.ip', 'ip'):
        return [pkt.get('src_ip', ''), pkt.get('dst_ip', '')]
    if name in ('ip.proto', 'ipv6.nxt'):
        return [pkt.get('protocol', '')]
    if name in ('tcp.port', 'udp.port'):
        return [details.get('sport'), details.get('dport')]
    if name in ('tcp.srcport', 'udp.srcport'):
        return [details.get('sport')]
    if name in ('tcp.dstport', 'udp.dstport'):
        return [details.get('dport')]
    if name == 'tcp.flags':
        return [details.get('flags', '')]
    if name.startswith('tcp.flags.'):
        flags = str(details.get('flags') or '')
        mapping = {'syn': 'S', 'ack': 'A', 'fin': 'F', 'rst': 'R', 'psh': 'P', 'urg': 'U'}
        bit = mapping.get(name.split('.')[-1])
        return [1 if bit and bit in flags else 0]
    if name in ('tcp.seq', 'tcp.seq_raw'):
        return [details.get('seq')]
    if name in ('tcp.ack', 'tcp.ack_raw'):
        return [details.get('ack')]
    if name in ('tcp.window_size_value', 'tcp.window_size'):
        return [details.get('window')]
    if name in ('dns.qry.name', 'dns.qry.name.len'):
        return [dns_q]
    if name == 'dns.qry.type':
        return [details.get('qtype')]
    if name in ('dns.flags.rcode', 'dns.rcode'):
        return [details.get('rcode')]
    if name == 'http.host':
        return [http_host]
    if name in ('http.request.method', 'http.request.method'):
        return [http.get('method', '')]
    if name in ('http.request.uri', 'http.request.full_uri'):
        return [path]
    if name == 'http.user_agent':
        return [http.get('user_agent', '')]
    if name == 'http.response.code':
        return [http.get('status', '')]
    if name == 'http.content_type':
        return [http.get('content_type', '')]
    if name in ('tls.handshake.extensions_server_name', 'tls.handshake.extensions.sni'):
        return [sni]
    if name == 'arp.opcode':
        return [details.get('operation', '')]
    if name in ('arp.src.hw_mac', 'arp.src.proto_ipv4'):
        return [details.get('hwsrc', '')] if name.endswith('hw_mac') else [pkt.get('src_ip', '')]
    if name in ('arp.dst.hw_mac', 'arp.dst.proto_ipv4'):
        return [details.get('hwdst', '')] if name.endswith('hw_mac') else [pkt.get('dst_ip', '')]
    if name == 'icmp.type':
        return [details.get('type')]
    if name == 'icmp.code':
        return [details.get('code')]
    if name in ('frame', 'tcp', 'udp', 'http', 'dns', 'tls', 'data', 'data.text'):
        return [payload, http_host, path, dns_q, sni, pkt.get('protocol', '')]
    if name in ('tcp.payload', 'udp.payload', 'data.data'):
        return [payload]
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
    if op in ('contains', '~'):
        if op == '~':
            try:
                return re.search(str(right), str(left or '')) is not None
            except re.error as exc:
                raise FilterError(f'invalid regex: {exc}') from exc
        return str(right).lower() in str(left or '').lower()
    if op in ('matches',):
        try:
            return re.search(str(right), str(left or '')) is not None
        except re.error as exc:
            raise FilterError(f'invalid regex: {exc}') from exc
    raise FilterError(f'unsupported operator {op}')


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
        if field in ('&&', '||', ')'):
            raise FilterError(f'unexpected token {field!r}')
        op = self.take().lower()
        if op in ('eq',):
            op = '=='
        elif op in ('ne',):
            op = '!='
        negate = False
        if op in ('!',):
            if self.take().lower() != 'contains':
                raise FilterError(f'unsupported operator combination near {field}')
            op, negate = 'contains', True
        elif op in ('~', 'matches'):
            if self.take().lower() == 'contains':
                op = 'contains'
        value_tok = self.take()
        target = _unquote(value_tok)
        values = _packet_values(self.pkt, field)
        if not values:
            result = False
        elif op in ('contains', '~', 'matches'):
            result = any(_compare(v, op, target) for v in values)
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


def filter_packets(packets, raw_by_id, expr):
    """Filter packet_info dicts by a Wireshark display filter.

    Returns ``(matched_packets, engine)`` where engine is ``'tshark'`` or ``'python'``.
    """
    expr = (expr or '').strip()
    if not expr:
        return list(packets), 'none'
    tshark = shutil.which('tshark')
    can_use_tshark = bool(tshark) and bool(packets) and all(p.get('id') in raw_by_id for p in packets)
    if can_use_tshark:
        fd, tmp = tempfile.mkstemp(suffix='.pcap')
        os.close(fd)
        try:
            ordered_ids = [p['id'] for p in packets]
            wrpcap(tmp, [raw_by_id[pid] for pid in ordered_ids])
            res = subprocess.run(
                [tshark, '-n', '-r', tmp, '-Y', expr, '-T', 'fields', '-e', 'frame.number'],
                capture_output=True, text=True, timeout=20)
            if res.returncode != 0:
                err = (res.stderr or res.stdout or 'invalid display filter').strip().splitlines()
                raise FilterError(err[0] if err else 'invalid display filter')
            frames = []
            for line in res.stdout.splitlines():
                for part in line.split(','):
                    part = part.strip()
                    if part.isdigit():
                        frames.append(int(part))
            matched = [packets[n - 1] for n in frames if 1 <= n <= len(packets)]
            return matched, 'tshark'
        except subprocess.TimeoutExpired as exc:
            raise FilterError('tshark display filter timed out') from exc
        except OSError:
            pass
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    return [p for p in packets if match_packet_python(p, expr)], 'python'
