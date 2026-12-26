#!/usr/bin/env python3
"""Bridge `wirepulse-sensor` JSONL live output to a WirePulse fleet hub heartbeat."""
import argparse
import json
import os
import platform
import socket
import subprocess
import time
import urllib.request


class StatsAggregator:
    def __init__(self):
        self.total_packets = 0
        self.total_bytes = 0
        self.devices = set()
        self.protocols = {}
        self.started = time.monotonic()
        self.last = self.started

    def add(self, event):
        if not isinstance(event, dict):
            return
        self.total_packets += 1
        self.total_bytes += int(event.get('size') or 0)
        for key in ('src_ip', 'dst_ip'):
            val = event.get(key)
            if val:
                self.devices.add(str(val))
        proto = str(event.get('protocol') or 'OTHER')
        self.protocols[proto] = self.protocols.get(proto, 0) + 1
        self.last = time.monotonic()

    def heartbeat(self, sensor_id='', hostname=None, os_name=None, interface=''):
        now = time.monotonic()
        elapsed = max(now - self.started, 0.001)
        return {
            'sensor_id': sensor_id,
            'hostname': hostname or socket.gethostname(),
            'os': os_name or f'{platform.system()} {platform.release()}',
            'interface': interface,
            'stats': {
                'total_packets': self.total_packets,
                'total_bytes': self.total_bytes,
                'packets_per_second': round(self.total_packets / elapsed, 2),
                'devices': len(self.devices),
                'alerts': 0,
            },
            'alerts': [],
        }


def post_heartbeat(hub_url, sensor_id, sensor_key, payload, timeout=8):
    url = hub_url.rstrip('/') + '/api/fleet/heartbeat'
    body = json.dumps(payload, default=str).encode('utf-8')
    req = urllib.request.Request(
        url, data=body,
        headers={
            'Content-Type': 'application/json',
            'X-NetMon-Sensor-Id': sensor_id,
            'X-NetMon-Sensor-Key': sensor_key,
        },
        method='POST',
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, json.loads(resp.read(65536).decode('utf-8') or '{}')


def run_bridge(sensor_cmd, interface, hub_url, sensor_id, sensor_key,
               interval=15, hostname=None, os_name=None):
    proc = subprocess.Popen(sensor_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, errors='replace')
    agg = StatsAggregator()
    last_sent = time.monotonic()
    try:
        for line in proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                agg.add(json.loads(line))
            except ValueError:
                continue
            now = time.monotonic()
            if now - last_sent >= interval:
                payload = agg.heartbeat(sensor_id, hostname=hostname, os_name=os_name, interface=interface)
                post_heartbeat(hub_url, sensor_id, sensor_key, payload)
                last_sent = now
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--sensor-bin', default=os.environ.get(
        'WIREPULSE_SENSOR_BIN', 'rust/wirepulse_core/target/release/wirepulse-sensor'))
    ap.add_argument('--interface', '-i', required=True)
    ap.add_argument('--hub-url', required=True)
    ap.add_argument('--sensor-id', required=True)
    ap.add_argument('--sensor-key', required=True)
    ap.add_argument('--interval', type=float, default=15.0)
    ap.add_argument('--timeout-ms', type=int, default=1000)
    args = ap.parse_args()
    cmd = [args.sensor_bin, '--interface', args.interface, '--timeout-ms', str(args.timeout_ms)]
    try:
        run_bridge(cmd, args.interface, args.hub_url, args.sensor_id, args.sensor_key,
                   interval=max(1.0, args.interval))
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    main()
