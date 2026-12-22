"""Lightweight live TCP reassembly: rebuilds HTTP headers and TLS ClientHellos that span several packets"""
import hashlib
import re
import struct
from collections import OrderedDict

from netmon import config

TLS_VERSION_NAMES = {0x0300: 'SSL3.0', 0x0301: 'TLS1.0', 0x0302: 'TLS1.1', 0x0303: 'TLS1.2', 0x0304: 'TLS1.3'}


def _is_grease(value):
    return (value & 0x0F0F) == 0x0A0A

HTTP_START = re.compile(rb'^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE|PROPFIND) [^ ]+ HTTP/1\.[01]\r?\n|^HTTP/1\.[01] \d{3}')
CL_RE = re.compile(rb'\r\ncontent-length:\s*(\d+)', re.I)
CHUNKED_RE = re.compile(rb'\r\ntransfer-encoding:[^\r\n]*chunked', re.I)
MAX_OOO = 32


class _Dir:
    __slots__ = ('next_seq', 'buf', 'ooo', 'kind', 'pos', 'done', 'skip')

    def __init__(self):
        self.next_seq = None
        self.buf = bytearray()
        self.ooo = {}
        self.kind = None   # 'http' | 'tls' | 'other'
        self.pos = 0       # parse offset into buf
        self.done = False
        self.skip = 0      # body bytes still to discard (HTTP bodies are not buffered)


class StreamAssembler:
    def __init__(self, max_streams=None, max_buffer=None):
        self.max_streams = max_streams or config.MAX_STREAMS
        self.max_buffer = max_buffer or config.MAX_STREAM_BUFFER
        self.dirs = OrderedDict()
        self.last_tls = None   # parsed ClientHello dict from the most recent feed() call (if any)

    def __len__(self):
        return len(self.dirs)

    def feed(self, key, seq, payload, flags=''):
        """Add a TCP segment for direction `key` = (src, sport, dst, dport).
        Returns (http_header_blocks, sni) newly completed by this segment.
        When a TLS ClientHello completes, ``self.last_tls`` holds the parsed hello dict
        (sni, version, ja3, alpn, cipher_count)."""
        self.last_tls = None
        if 'R' in flags or 'F' in flags:
            d = self.dirs.pop(key, None)
            if d is None or not payload:
                return [], None
            self.dirs[key] = d  # handle the final data, dropped next time
        d = self.dirs.get(key)
        if d is None:
            if not payload:
                return [], None
            d = self.dirs[key] = _Dir()
            if len(self.dirs) > self.max_streams:
                self.dirs.popitem(last=False)
        else:
            self.dirs.move_to_end(key)
        if not payload:
            return [], None

        if d.next_seq is None or (d.kind in (None, 'other') and HTTP_START.match(payload)):
            d.__init__()
            d.next_seq = seq
        if d.done:
            return [], None
        self._insert(d, seq, payload)
        if d.kind is None:
            d.kind = self._detect(d.buf)
        out = ([], None)
        if d.kind == 'http':
            out = (self._http(d), None)
        elif d.kind == 'tls':
            out = ([], self._tls(d))
        if 'R' in flags or 'F' in flags:
            self.dirs.pop(key, None)
        return out

    def _insert(self, d, seq, payload):
        delta = (seq - d.next_seq) & 0xFFFFFFFF
        if delta == 0:
            self._append(d, payload)
        elif delta < 0x80000000:          # future segment
            if d.kind == 'http' and HTTP_START.match(payload):
                # data before a new HTTP message was lost: resync on the message start
                d.buf.clear()
                d.pos = d.skip = 0
                d.ooo = {s: p for s, p in d.ooo.items() if ((s - seq) & 0xFFFFFFFF) < 0x80000000}
                d.next_seq = seq
                self._append(d, payload)
            elif d.skip and delta <= d.skip:
                # the gap is body we would discard anyway
                d.skip -= delta
                d.next_seq = seq
                self._append(d, payload)
            else:
                if len(d.ooo) < MAX_OOO:
                    d.ooo[seq] = payload
                return
        else:                             # retransmission / overlap
            back = (d.next_seq - seq) & 0xFFFFFFFF
            if back < len(payload):
                self._append(d, payload[back:])
            return
        while d.next_seq in d.ooo:
            self._append(d, d.ooo.pop(d.next_seq))

    def _append(self, d, data):
        d.next_seq = (d.next_seq + len(data)) & 0xFFFFFFFF
        if d.skip:
            n = min(d.skip, len(data))
            d.skip -= n
            data = data[n:]
        room = self.max_buffer - len(d.buf)
        if room > 0:
            d.buf += data[:room]
        if len(d.buf) >= self.max_buffer and d.kind != 'http':
            d.done = True

    @staticmethod
    def _detect(buf):
        head = bytes(buf[:64])
        if HTTP_START.match(head):
            return 'http'
        if b'\n' not in buf[:8192] and re.match(rb'^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE|PROPFIND|HTTP/)', head):
            return None   # HTTP start line split across segments: wait for more
        if len(buf) >= 3 and buf[0] == 0x16 and buf[1] == 0x03:
            return 'tls'
        return 'other'

    def _http(self, d):
        msgs = []
        while not d.done:
            end = d.buf.find(b'\r\n\r\n', d.pos)
            if end < 0:
                if len(d.buf) >= self.max_buffer:
                    d.done = True
                break
            head = bytes(d.buf[d.pos:end + 4])
            if not HTTP_START.match(head):
                # lost sync (e.g. body we could not size): look for the next message start
                m = re.search(rb'(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) [^ \r\n]+ HTTP/1\.[01]\r\n|HTTP/1\.[01] \d{3} ',
                              bytes(d.buf[d.pos:]))
                if not m:
                    d.pos = len(d.buf)
                    break
                d.pos += m.start()
                continue
            msgs.append(head)
            cl = CL_RE.search(head)
            if CHUNKED_RE.search(head):
                d.pos = end + 4
                term = d.buf.find(b'\r\n0\r\n\r\n', d.pos)
                d.pos = term + 7 if term >= 0 else len(d.buf)
            else:
                d.pos = end + 4 + (int(cl.group(1)) if cl else 0)
            if d.pos >= len(d.buf):
                d.skip = d.pos - len(d.buf)
                d.buf.clear()
                d.pos = 0
                break
        return msgs

    def _tls(self, d):
        if len(d.buf) < 5:
            return None
        rec_len = struct.unpack('!H', bytes(d.buf[3:5]))[0]
        if len(d.buf) < 5 + rec_len and len(d.buf) < self.max_buffer:
            return None
        rec = bytes(d.buf[:5 + rec_len])
        d.done = True
        d.buf = bytearray()
        hello = parse_client_hello(rec)
        self.last_tls = hello
        return hello.get('sni') if hello else None


def parse_client_hello(rec):
    """Parse a TLS record containing a ClientHello into SNI, version, JA3, ALPN and cipher count."""
    try:
        if len(rec) < 9 or rec[0] != 0x16 or rec[5] != 0x01:
            return None
        body_len = struct.unpack('!I', b'\x00' + rec[6:9])[0]
        body = rec[9:9 + body_len]
        p = 0
        legacy_version = struct.unpack('!H', body[p:p + 2])[0]
        p += 2 + 32                                   # version + random
        sid_len = body[p]
        p += 1 + sid_len
        cs_len = struct.unpack('!H', body[p:p + 2])[0]
        p += 2
        ciphers = [struct.unpack('!H', body[i:i + 2])[0] for i in range(p, p + cs_len - 1, 2)]
        p += cs_len
        comp_len = body[p]
        p += 1 + comp_len
        extensions, groups, point_formats, alpn, supported, sig_algs, sni = [], [], [], [], [], [], ''
        if p + 2 <= len(body):
            ext_len = struct.unpack('!H', body[p:p + 2])[0]
            p += 2
            end = min(p + ext_len, len(body))
            while p + 4 <= end:
                et, ln = struct.unpack('!HH', body[p:p + 4])
                ed = body[p + 4:p + 4 + ln]
                extensions.append(et)
                if et == 0 and len(ed) > 5:
                    nl = struct.unpack('!H', ed[3:5])[0]
                    sni = ed[5:5 + nl].decode('utf-8', errors='replace')
                elif et == 10 and len(ed) >= 2:
                    gl = struct.unpack('!H', ed[:2])[0]
                    groups = [struct.unpack('!H', ed[i:i + 2])[0] for i in range(2, 2 + gl, 2)]
                elif et == 11 and ed:
                    point_formats = list(ed[1:1 + ed[0]])
                elif et == 13 and len(ed) >= 2:
                    sl = struct.unpack('!H', ed[:2])[0]
                    sig_algs = [struct.unpack('!H', ed[i:i + 2])[0] for i in range(2, 2 + sl, 2)]
                elif et == 16 and len(ed) >= 2:
                    q = 2
                    while q < len(ed):
                        alpn.append(ed[q + 1:q + 1 + ed[q]].decode('latin-1'))
                        q += 1 + ed[q]
                elif et == 43 and ed:
                    supported = [struct.unpack('!H', ed[i:i + 2])[0] for i in range(1, 1 + ed[0], 2)]
                p += 4 + ln
    except (IndexError, struct.error, UnicodeError):
        return None

    def dash(values):
        return '-'.join(str(x) for x in values if not _is_grease(x))

    ja3_string = f"{legacy_version},{dash(ciphers)},{dash(extensions)},{dash(groups)},{dash(point_formats)}"
    versions = [v for v in supported if not _is_grease(v)] or [legacy_version]
    effective = max(versions)

    # JA4 fingerprint: t{ver}{d|i}{ciphers:02d}{exts:02d}{alpn}_{cipher_hash}_{ext_hash}
    _ja4_ver_map = {0x0304: '13', 0x0303: '12', 0x0302: '11', 0x0301: '10', 0x0300: 's3'}
    ja4_ver = _ja4_ver_map.get(effective, '00')
    ja4_sni = 'd' if sni else 'i'
    clean_ciphers = [c for c in ciphers if not _is_grease(c)]
    clean_exts = [e for e in extensions if not _is_grease(e)]
    first_alpn = alpn[0] if alpn else ''
    ja4_alpn = (first_alpn[0] + first_alpn[-1]) if len(first_alpn) >= 2 else (first_alpn + '0' if first_alpn else '00')
    ja4_a = f"t{ja4_ver}{ja4_sni}{min(len(clean_ciphers), 99):02d}{min(len(clean_exts), 99):02d}{ja4_alpn}"
    c_str = ','.join(f'{c:04x}' for c in sorted(clean_ciphers))
    ja4_b = hashlib.sha256(c_str.encode()).hexdigest()[:12] if c_str else '000000000000'
    ext_only = sorted(e for e in clean_exts if e not in (0, 16))
    e_str = ','.join(f'{e:04x}' for e in ext_only)
    if sig_algs:
        e_str += '_' + ','.join(f'{s:04x}' for s in sig_algs if not _is_grease(s))
    ja4_c = hashlib.sha256(e_str.encode()).hexdigest()[:12] if e_str else '000000000000'
    ja4 = f"{ja4_a}_{ja4_b}_{ja4_c}"

    return {
        'type': 'ClientHello',
        'sni': sni,
        'version': TLS_VERSION_NAMES.get(effective, hex(effective)),
        'legacy_version': TLS_VERSION_NAMES.get(legacy_version, hex(legacy_version)),
        'ja3': hashlib.md5(ja3_string.encode()).hexdigest(),
        'ja3_string': ja3_string,
        'ja4': ja4,
        'alpn': ','.join(alpn),
        'cipher_count': len(ciphers),
        'supported_versions': [TLS_VERSION_NAMES.get(v, hex(v)) for v in versions],
    }


def sni_from_client_hello(rec):
    """SNI from a full TLS record containing a ClientHello (None if absent/not a ClientHello)"""
    try:
        if len(rec) < 9 or rec[0] != 0x16 or rec[5] != 0x01:
            return None
        p = 9 + 2 + 32
        p += 1 + rec[p]                                       # session id
        p += 2 + struct.unpack('!H', rec[p:p + 2])[0]         # cipher suites
        p += 1 + rec[p]                                       # compression
        end = p + 2 + struct.unpack('!H', rec[p:p + 2])[0]
        p += 2
        while p + 4 <= min(end, len(rec)):
            et, el = struct.unpack('!HH', rec[p:p + 4])
            p += 4
            if et == 0 and p + 5 <= len(rec):
                nl = struct.unpack('!H', rec[p + 3:p + 5])[0]
                if rec[p + 2] == 0:
                    return rec[p + 5:p + 5 + nl].decode('ascii', errors='replace')
            p += el
    except (IndexError, struct.error, UnicodeError):
        pass
    return None
