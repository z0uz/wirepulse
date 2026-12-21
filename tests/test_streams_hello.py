import hashlib
import struct

from netmon.streams import StreamAssembler, parse_client_hello


def build_client_hello(sni='hello.example.com', alpn=('h2', 'http/1.1'), version=0x0304):
    """Build a minimal TLS ClientHello record with SNI, ALPN, supported_versions, groups."""
    extensions = b''
    # SNI (type 0)
    name = sni.encode()
    sni_entry = b'\x00' + struct.pack('!H', len(name)) + name
    sni_body = struct.pack('!H', len(sni_entry)) + sni_entry
    extensions += struct.pack('!HH', 0, len(sni_body)) + sni_body
    # supported_groups (10)
    groups = struct.pack('!H', 2) + struct.pack('!H', 0x001d)
    extensions += struct.pack('!HH', 10, len(groups)) + groups
    # ec_point_formats (11)
    pf = b'\x01\x00'
    extensions += struct.pack('!HH', 11, len(pf)) + pf
    # ALPN (16)
    alpn_list = b''.join(bytes([len(p)]) + p.encode() for p in alpn)
    alpn_body = struct.pack('!H', len(alpn_list)) + alpn_list
    extensions += struct.pack('!HH', 16, len(alpn_body)) + alpn_body
    # supported_versions (43)
    sv = b'\x02' + struct.pack('!H', version)
    extensions += struct.pack('!HH', 43, len(sv)) + sv

    body = struct.pack('!H', 0x0303) + b'\x11' * 32
    body += b'\x00'                              # session id length
    body += struct.pack('!H', 4) + struct.pack('!HH', 0x1301, 0x1302)
    body += b'\x01\x00'                          # compression methods
    body += struct.pack('!H', len(extensions)) + extensions
    handshake = b'\x01' + struct.pack('!I', len(body))[1:] + body
    return b'\x16\x03\x01' + struct.pack('!H', len(handshake)) + handshake


def test_parse_client_hello_fields():
    rec = build_client_hello()
    hello = parse_client_hello(rec)
    assert hello is not None
    assert hello['sni'] == 'hello.example.com'
    assert hello['version'] == 'TLS1.3'
    assert hello['alpn'] == 'h2,http/1.1'
    assert hello['cipher_count'] == 2
    assert len(hello['ja3']) == 32 and all(c in '0123456789abcdef' for c in hello['ja3'])
    assert hello['ja3_string'].startswith('771,')
    # JA3 string excludes GREASE and joins extension ids in order
    assert '0-10-11-16-43' in hello['ja3_string']
    assert hello['ja3'] == hashlib.md5(hello['ja3_string'].encode()).hexdigest()


def test_parse_client_hello_rejects_other_records():
    assert parse_client_hello(b'') is None
    assert parse_client_hello(b'GET / HTTP/1.1\r\n\r\n') is None
    assert parse_client_hello(b'\x16\x03\x01\x00\x05\x02\x00\x00\x01\x00') is None  # ServerHello
    assert parse_client_hello(b'\x16\x03\x01\xff\xff\x01') is None  # truncated


def test_stream_assembler_exposes_last_tls():
    asm = StreamAssembler()
    rec = build_client_hello()
    key = ('10.0.0.5', 50000, '93.184.216.34', 443)
    # Split the record across two TCP segments to exercise reassembly
    first = rec[:40]
    second = rec[40:]
    heads, sni = asm.feed(key, 1000, first, 'PA')
    assert heads == [] and sni is None and asm.last_tls is None
    heads, sni = asm.feed(key, 1000 + len(first), second, 'PA')
    assert heads == [] and sni == 'hello.example.com'
    assert asm.last_tls is not None
    assert asm.last_tls['version'] == 'TLS1.3'
    assert asm.last_tls['ja3'] == parse_client_hello(rec)['ja3']
    # last_tls resets on subsequent feeds without a ClientHello
    asm.feed(('10.0.0.5', 50000, '93.184.216.34', 443), 1000 + len(rec), b'\x17\x03\x03\x00\x05hello', 'PA')
    assert asm.last_tls is None
