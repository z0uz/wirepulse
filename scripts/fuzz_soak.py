#!/usr/bin/env python3
"""Deterministic parser fuzz + replay soak runner.

Examples:
    python scripts/fuzz_soak.py --seconds 60
    python scripts/fuzz_soak.py --iterations 500 --seed 7
"""
import argparse
import os
import random
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from netmon import diagnostics, display_filter, pcap_analyzer, rust_backend, secrets_audit  # noqa: E402

DEMO = os.path.join(ROOT, 'samples', 'demo.pcap')


def fuzz_iteration(rng, pkt):
    alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789. =!<>&|()[]{}"\'\\:'
    expr = ''.join(rng.choice(alphabet) for _ in range(rng.randint(0, 80)))
    try:
        display_filter.match_packet_python(pkt, expr)
    except display_filter.FilterError:
        pass
    blob = bytes(rng.randrange(256) for _ in range(rng.randint(0, 512)))
    for enc in ('gzip', 'deflate', 'br', 'identity', 'unknown'):
        pcap_analyzer.decode_body(blob[:128], enc)
    pcap_analyzer.parse_http(blob, True)
    pcap_analyzer.parse_http(blob, False)
    secrets_audit.scan_packet_for_leaks({
        'protocol': 'HTTP', 'src_ip': '10.0.0.1', 'dst_ip': '10.0.0.2',
        'details': {'sport': 40000, 'dport': 80}, 'http_info': None,
        'payload': None, 'content_type': 'Text',
    }, blob)
    diagnostics._parse_http_exchanges(blob[:256], blob[128:384])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--seconds', type=float, default=0.0, help='Run for this many seconds (0 = use iterations)')
    ap.add_argument('--iterations', type=int, default=500, help='Iteration count when --seconds is 0')
    ap.add_argument('--seed', type=int, default=1337)
    ap.add_argument('--replays', type=int, default=0, help='Also run N demo PCAP parse soak cycles')
    args = ap.parse_args()

    rng = random.Random(args.seed)
    pkt = {'id': 1, 'protocol': 'TCP', 'src_ip': '10.0.0.1', 'dst_ip': '10.0.0.2',
           'details': {'sport': 1, 'dport': 2}, 'layers': []}
    started = time.monotonic()
    deadline = started + args.seconds if args.seconds > 0 else None
    iterations = 0
    while True:
        if deadline is not None:
            if time.monotonic() >= deadline:
                break
        elif iterations >= args.iterations:
            break
        fuzz_iteration(rng, pkt)
        iterations += 1
        if iterations % 250 == 0:
            events, engine = rust_backend.parse_pcap_with_engine(DEMO)
            if len(events) != 104:
                raise SystemExit(f'parse_pcap returned {len(events)} events ({engine})')
        if iterations % 2000 == 0:
            print(f'[fuzz] {iterations} iterations in {time.monotonic() - started:.1f}s', flush=True)

    for _ in range(max(0, args.replays)):
        events, engine = rust_backend.parse_pcap_with_engine(DEMO)
        if len(events) != 104:
            raise SystemExit(f'replay soak failed ({engine})')

    elapsed = time.monotonic() - started
    print(f'FUZZ/SOAK OK: {iterations} iterations, {max(0, args.replays)} replays, {elapsed:.2f}s, seed={args.seed}')


if __name__ == '__main__':
    main()
