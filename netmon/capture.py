"""Live capture, packet decoding and alerting"""
from datetime import datetime
from collections import defaultdict
import time
import logging
import traceback
from scapy.all import sniff, PcapReader, IPv6, IP, TCP, UDP, DNS, DNSQR, DNSRR, Raw, Ether, ARP, ICMP, srp, RadioTap, Dot11, Dot11Beacon, Dot11ProbeReq, Dot11ProbeResp, Dot11AssoReq, Dot11AssoResp, Dot11Elt
import ipaddress
import socket
import threading
import uuid

from netmon.config import ALERT_COOLDOWN, MAX_CONNECTIONS, MAX_DNS_PER_IP, SCAN_PORT_THRESHOLD, SCAN_WINDOW
from netmon.state import monitor_data
from netmon import config, enrich, fingerprint, flight_recorder

log = logging.getLogger('netmon.capture')

# Global capture control shared by the CLI, dashboard API and replay mode
capture_state = {'paused': False, 'monitor': None}

# Bounds for per-flow/per-host dictionaries so long captures cannot grow without limit
MAX_ACTIVE_SESSIONS = 20000
MAX_VISITED_SITES = 20000
MAX_DNS_CLIENTS = 5000
MAX_DEVICES = 20000


def classify_ip_scope(ip):
    """Classify an IP address as 'local' (LAN/private), 'external' (public internet), or 'multicast'."""
    if not ip:
        return 'external'
    s = str(ip).strip()
    if s in ('255.255.255.255', '0.0.0.0', '::'):
        return 'multicast'
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return 'external'
    if addr.is_multicast or addr.is_unspecified:
        return 'multicast'
    if isinstance(addr, ipaddress.IPv4Address) and s.endswith('.255') and addr.is_private:
        return 'multicast'
    if addr.is_private or addr.is_loopback or addr.is_link_local:
        return 'local'
    return 'external'


def _decimate(mapping, limit, key_fn):
    """Evict the oldest ~10% of a mapping once it reaches `limit`."""
    if limit > 0 and len(mapping) >= limit:
        drop = sorted(mapping, key=key_fn)[:max(1, limit // 10)]
        for key in drop:
            mapping.pop(key, None)


def _remember_session(session_key, timestamp_iso):
    sessions = monitor_data['active_sessions']
    sessions[session_key] = timestamp_iso
    _decimate(sessions, MAX_ACTIVE_SESSIONS, lambda k: sessions[k])


def _touch_site(domain, src_ip, timestamp_iso, site_type, force_type=False):
    sites = monitor_data['visited_sites']
    if domain not in sites:
        _decimate(sites, MAX_VISITED_SITES, lambda k: sites[k].get('last_seen') or '')
    entry = sites[domain]
    entry['count'] += 1
    entry['last_seen'] = timestamp_iso
    entry['ips'].add(src_ip)
    if force_type or entry.get('type') == 'unknown':
        entry['type'] = site_type
    return entry


def is_paused():
    return bool(capture_state['paused'])


def set_paused(value):
    capture_state['paused'] = bool(value)
    return capture_state['paused']


def get_active_monitor():
    return capture_state.get('monitor')


DNS_QTYPES = {1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 10: 'NULL', 12: 'PTR', 15: 'MX', 16: 'TXT',
              28: 'AAAA', 33: 'SRV', 255: 'ANY'}


def record_error(packet, exc):
    tb = traceback.extract_tb(exc.__traceback__)
    where = f'{tb[-1].name}:{tb[-1].lineno}' if tb else '?'
    try:
        summary = packet.summary()
    except Exception:
        summary = '<unprintable packet>'
    entry = {'time': datetime.now().isoformat(timespec='seconds'), 'error': f'{type(exc).__name__}: {exc}',
             'where': where, 'packet': summary[:200]}
    with monitor_data['lock']:
        monitor_data['stats']['errors'] += 1
        n = monitor_data['stats']['errors']
        monitor_data['errors'].append(entry)
    # full traceback for the first few, then one line every 100 to keep the log readable
    if n <= 5:
        log.exception('packet processing failed (%s)', summary[:120], exc_info=exc)
    elif n % 100 == 0:
        log.warning('%d packet processing errors so far; latest: %s at %s', n, entry['error'], where)
from netmon.services import ActivityAnalyzer, ServiceMapper
from netmon.rdns import reverse_dns
from netmon import store, events
from netmon.detections import DetectionEngine, set_active_engine
from netmon.secrets_audit import (REDACTED_PAYLOAD_NOTICE, redact_http_headers, redact_path,
                                  scan_packet_for_leaks)
from netmon.streams import HTTP_START, StreamAssembler


class ARPScanner:
    def __init__(self, interface=None):
        self.interface = interface
        self.running = False
        
    def scan(self):
        """Perform active ARP scan to identify devices"""
        while self.running:
            try:
                # Get local IP and subnet
                my_ip = AdvancedPacketMonitor.get_my_ip_static()
                if my_ip == "127.0.0.1": 
                    time.sleep(10)
                    continue
                    
                # Assume /24 subnet for simplicity
                subnet = '.'.join(my_ip.split('.')[:3]) + '.0/24'
                
                # Create ARP request
                arp = ARP(pdst=subnet)
                ether = Ether(dst="ff:ff:ff:ff:ff:ff")
                packet = ether/arp
                
                # Send and receive
                result = srp(packet, timeout=2, verbose=0, iface=self.interface)[0]
                
                timestamp = datetime.now()
                for sent, received in result:
                    ip = received.psrc
                    mac = received.hwsrc
                    
                    with monitor_data['lock']:
                        if ip not in monitor_data['devices']:
                            monitor_data['devices'][ip] = {
                                'ip': ip,
                                'mac': mac,
                                'scope': classify_ip_scope(ip),
                                'name': AdvancedPacketMonitor.get_device_name_static(ip, mac),
                                'first_seen': timestamp.isoformat(),
                                'last_seen': timestamp.isoformat(),
                                'packets_sent': 0,
                                'packets_received': 0,
                                'bytes_sent': 0,
                                'bytes_received': 0,
                                'status': 'online',
                                'discovery_method': 'arp_scan'
                            }
                        else:
                            # Update existing device
                            monitor_data['devices'][ip]['status'] = 'online'
                            monitor_data['devices'][ip]['last_seen'] = timestamp.isoformat()
                            if monitor_data['devices'][ip]['mac'] == 'unknown':
                                monitor_data['devices'][ip]['mac'] = mac
            except Exception as e:
                print(f"ARP Scan Error: {e}")
            
            # Wait before next scan
            time.sleep(60)

    def start(self):
        self.running = True
        thread = threading.Thread(target=self.scan, daemon=True)
        thread.start()

    def stop(self):
        self.running = False

class AdvancedPacketMonitor:
    def __init__(self, interface=None, bpf=None, rule_paths=None):
        self.syn_tracker = defaultdict(dict)
        self.alert_last = {}
        self.arp_table = {}
        self.packet_writer = None
        self.replay = False
        self.streams = StreamAssembler()
        self.interface = interface
        self.bpf = bpf if bpf is not None else config.BPF
        self.packet_count = 0
        self.my_ip = self.get_my_ip()
        # Stateful behavioral detectors + YAML rules (see netmon/detections.py)
        self.engine = DetectionEngine(rule_paths=rule_paths) if config.DETECTIONS else None
        if self.engine is not None:
            set_active_engine(self.engine)
        capture_state['monitor'] = self
    
    @staticmethod
    def get_my_ip_static():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return "127.0.0.1"

    def get_my_ip(self):
        return self.get_my_ip_static()

    def _ensure_device(self, ip, mac, timestamp):
        """Get/update a device entry, keeping the devices map bounded (caller holds the lock)."""
        devices = monitor_data['devices']
        dev = devices.get(ip)
        if dev is None:
            if len(devices) >= MAX_DEVICES:
                drop = sorted(devices, key=lambda k: devices[k].get('last_seen') or devices[k].get('first_seen') or '')
                drop = drop[:max(1, MAX_DEVICES // 10)]
                for key in drop:
                    devices.pop(key, None)
                    monitor_data['bandwidth'].pop(key, None)
            dev = devices[ip] = {
                'ip': ip,
                'mac': mac or 'unknown',
                'scope': classify_ip_scope(ip),
                'name': self.get_device_name(ip, mac),
                'first_seen': timestamp.isoformat(),
                'last_seen': timestamp.isoformat(),
                'packets_sent': 0,
                'packets_received': 0,
                'bytes_sent': 0,
                'bytes_received': 0
            }
        else:
            if mac and dev.get('mac') in (None, '', 'unknown'):
                dev['mac'] = mac
            dev['last_seen'] = timestamp.isoformat()
        fingerprint.fingerprint_device(dev, hostname=dev.get('name'), vendor=enrich.vendor(dev.get('mac')))
        return dev
    
    def format_hex_dump(self, data, bytes_per_line=16):
        """Format data as hex dump"""
        lines = []
        for i in range(0, min(len(data), 512), bytes_per_line):
            chunk = data[i:i+bytes_per_line]
            hex_part = ' '.join(f'{b:02x}' for b in chunk)
            ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            lines.append({
                'offset': f'{i:04x}',
                'hex': hex_part,
                'ascii': ascii_part
            })
        return lines
    
    def extract_printable(self, data):
        """Extract printable text (fall back to a dot-preview for binary payloads)."""
        if isinstance(data, (bytes, bytearray)):
            raw = bytes(data)
            text = raw.decode('utf-8', errors='ignore')
            printable = sum(1 for c in text if c.isprintable() or c in '\r\n\t')
            if text and printable / max(len(text), 1) >= 0.7:
                return text
            return ''.join(chr(b) if 32 <= b < 127 else '.' for b in raw)
        return str(data)

    def _fill_payload(self, packet_info, payload, limit=1000):
        """Record payload bytes/preview/hex dump for any transport-layer payload."""
        payload = bytes(payload)
        if not payload:
            return
        packet_info['payload_size'] = len(payload)
        packet_info['payload'] = self.extract_printable(payload[:limit])
        packet_info['hex_dump'] = self.format_hex_dump(payload)

    @staticmethod
    def _fmt_field_value(value, limit=300):
        if isinstance(value, (bytes, bytearray)):
            return repr(bytes(value))[:limit]
        if isinstance(value, (list, tuple)):
            inner = ', '.join(AdvancedPacketMonitor._fmt_field_value(v, 80) for v in value[:8])
            return f'[{inner}{", …" if len(value) > 8 else ""}]'
        if hasattr(value, 'summary') and hasattr(value, 'layers'):
            try:
                return str(value.summary())[:limit]
            except Exception:
                pass
        text = str(value)
        return text if len(text) <= limit else text[:limit - 1] + '…'

    def _serialize_layers(self, packet):
        """Turn a Scapy packet into a JSON-safe Wireshark-style layer/field tree."""
        layers = []
        layer = packet
        seen = 0
        while layer is not None and layer.__class__.__name__ != 'NoPayload' and seen < 64:
            seen += 1
            name = getattr(layer, 'name', layer.__class__.__name__)
            fields = []
            try:
                descriptors = list(getattr(layer, 'fields_desc', []) or [])
            except Exception:
                descriptors = []
            names = []
            for desc in descriptors:
                fname = getattr(desc, 'name', '')
                if fname:
                    names.append(fname)
            for key in (getattr(layer, 'fields', {}) or {}).keys():
                if key not in names:
                    names.append(key)
            for fname in names:
                try:
                    value = getattr(layer, fname, None)
                except Exception:
                    value = (getattr(layer, 'fields', {}) or {}).get(fname)
                if value is None:
                    continue
                fields.append({'name': fname, 'value': self._fmt_field_value(value)})
            layers.append({'name': name, 'class': layer.__class__.__name__, 'fields': fields})
            layer = layer.payload
        return layers

    def _fill_frame(self, packet, packet_info):
        """Store raw frame hex and layer tree for deep packet inspection."""
        try:
            raw = bytes(packet)
            packet_info['raw_hex'] = raw[:65535].hex()
            packet_info['raw_frame_len'] = len(raw)
        except Exception:
            packet_info['raw_hex'] = None
            packet_info['raw_frame_len'] = 0
        packet_info['layers'] = self._serialize_layers(packet)
    
    def _alert_once(self, key, now):
        last = self.alert_last.get(key)
        if last is not None and now - last < ALERT_COOLDOWN:
            return False
        self.alert_last[key] = now
        if len(self.alert_last) > 50000:
            self.alert_last.clear()
        return True

    def detect_suspicious_activity(self, packet_info):
        """Detect suspicious patterns (rate-limited so one event does not flood the alert list)"""
        alerts = []
        details = packet_info.get('details', {})
        src, dst = packet_info.get('src_ip'), packet_info.get('dst_ip')
        now = time.time()

        # Port scan: many distinct destination ports from one source to one target in a short window
        if details.get('flags') == 'S' and 'dport' in details:
            ports = self.syn_tracker[(src, dst)]
            ports[details['dport']] = now
            for p, t in list(ports.items()):
                if now - t > SCAN_WINDOW:
                    del ports[p]
            if len(ports) >= SCAN_PORT_THRESHOLD and self._alert_once(('scan', src, dst), now):
                alerts.append({
                    'type': 'Port Scan',
                    'severity': 'high',
                    'message': f"Port scan: {src} sent SYN to {len(ports)} ports on {dst} within {SCAN_WINDOW}s"
                })
            if len(self.syn_tracker) > 10000:
                self.syn_tracker.clear()

        # Threat intelligence: destination IPs and names that are on a downloaded blocklist
        bl = enrich.blocklist()
        if len(bl):
            names = [details.get('sni'), details.get('query'), (packet_info.get('http_info') or {}).get('host')]
            for ip in (dst, src):
                hit = ip and bl.match_ip(ip)
                if hit and self._alert_once(('ti', ip), now):
                    alerts.append({'type': 'Threat Intel', 'severity': 'high',
                                   'message': f"Traffic between {src} and {dst}: {ip} is on blocklist {hit} {enrich.geo_label(ip)}".rstrip()})
            for name in filter(None, names):
                hit = bl.match_domain(name)
                if hit and self._alert_once(('ti', name), now):
                    alerts.append({'type': 'Threat Intel', 'severity': 'high',
                                   'message': f"{src} contacted {name}, which is on blocklist {hit}"})

        # Cleartext / risky services
        dport = details.get('dport', 0)
        if dport in [23, 21, 445, 139, 135] and self._alert_once(('port', src, dst, dport), now):
            alerts.append({
                'type': 'Unusual Port',
                'severity': 'low',
                'message': f"Connection from {src} to {dst} on uncommon/cleartext port {dport}"
            })

        # ARP spoofing: the same IP announced by a different MAC
        if packet_info.get('protocol') == 'ARP' and details.get('operation') == 'Reply':
            mac = details.get('hwsrc')
            known = self.arp_table.get(src)
            if known and mac and known != mac and self._alert_once(('arp', src, known, mac), now):
                alerts.append({
                    'type': 'ARP Spoofing',
                    'severity': 'high',
                    'message': f"{src} moved from MAC {known} to {mac} (possible ARP spoofing / MITM)"
                })
            if mac:
                self.arp_table[src] = mac

        return alerts

    def get_device_name(self, ip, mac=None):
        """Try to identify device"""
        try:
            hostname = reverse_dns(ip)
            return hostname
        except:
            if mac:
                # Check MAC vendor
                oui = mac[:8].upper().replace(':', '')
                if 'APPLE' in oui or any(x in mac.upper() for x in ['00:03:93', '00:1B:63', '04:0C:CE']):
                    return f"Apple Device ({ip})"
                elif any(x in mac.upper() for x in ['00:15:5D', '00:50:F2']):
                    return f"Microsoft Device ({ip})"
            return f"Unknown ({ip})"

    @staticmethod
    def get_device_name_static(ip, mac=None):
        try:
            return reverse_dns(ip)
        except:
             if mac and mac != 'unknown':
                # Simple vendor check
                oui = mac[:8].upper().replace(':', '')
                vendors = {
                    '00:03:93': 'Apple', '00:1B:63': 'Apple', '04:0C:CE': 'Apple',
                    '00:15:5D': 'Microsoft', '00:50:F2': 'Microsoft',
                    'B8:27:EB': 'Raspberry Pi', 'DC:A6:32': 'Raspberry Pi',
                    '00:1A:11': 'Google', 'F4:F5:D8': 'Google'
                }
                for v_oui, vendor in vendors.items():
                    if v_oui.replace(':','') in oui:
                        return f"{vendor} Device"
        return "Unknown Device"
    
    def analyze_http(self, payload):
        """Parse an HTTP request/response header block"""
        try:
            text = self.extract_printable(payload) if not isinstance(payload, (bytes, bytearray)) else \
                bytes(payload).split(b'\r\n\r\n', 1)[0].decode('latin-1')
            if not HTTP_START.match(text.encode('latin-1') + b'\r\n'):
                return None
            lines = text.split('\r\n')
            headers = {}
            for line in lines[1:]:
                if ':' in line:
                    key, value = line.split(':', 1)
                    headers[key.strip()] = value.strip()
            low = {k.lower(): v for k, v in headers.items()}
            first = lines[0].split(' ', 2)
            if not text.startswith('HTTP/'):
                return {
                    'type': 'request',
                    'method': first[0],
                    'path': redact_path(first[1] if len(first) > 1 else '/'),
                    'host': low.get('host', 'unknown'),
                    'user_agent': low.get('user-agent', 'unknown'),
                    'headers': redact_http_headers(headers)
                }
            return {
                'type': 'response',
                'status': first[1] if len(first) > 1 else 'unknown',
                'reason': first[2] if len(first) > 2 else '',
                'content_type': low.get('content-type', 'unknown'),
                'server': low.get('server', ''),
                'headers': redact_http_headers(headers)
            }
        except Exception:
            return None

    def process_packet(self, packet):
        """Process each packet with detailed analysis"""
        try:
            if capture_state['paused']:
                return
            self.packet_count += 1
            timestamp = datetime.fromtimestamp(float(packet.time)) if self.replay else datetime.now()
            with monitor_data['lock']:
                monitor_data['raw_packets'].append(packet)
                monitor_data['raw_packet_ids'].append(self.packet_count)
            if self.packet_writer is not None:
                self.packet_writer.write(packet)
            
            # Basic packet info
            packet_info = {
                'id': self.packet_count,
                'ts': round(timestamp.timestamp(), 6),
                'timestamp': timestamp.strftime('%H:%M:%S.%f')[:-3],
                'full_timestamp': timestamp.isoformat(),
                'size': len(packet),
                'protocol': 'OTHER',
                'details': {},
                'payload': None,
                'hex_dump': None,
                'http_info': None,
                'direction': 'unknown'
            }
            raw_payload = None
            
            # Handle 802.11 Monitor Mode packets (RadioTap header)
            if packet.haslayer(RadioTap):
                packet_info['is_wifi_monitor'] = True
                
                # Get signal strength if available
                try:
                    packet_info['signal_dbm'] = packet[RadioTap].dBm_AntSignal
                except:
                    packet_info['signal_dbm'] = None
                
                if packet.haslayer(Dot11):
                    dot11 = packet[Dot11]
                    packet_info['src_mac'] = dot11.addr2 if dot11.addr2 else 'unknown'
                    packet_info['dst_mac'] = dot11.addr1 if dot11.addr1 else 'unknown'
                    packet_info['bssid'] = dot11.addr3 if dot11.addr3 else 'unknown'
                    
                    # Frame type detection
                    frame_type = dot11.type
                    frame_subtype = dot11.subtype
                    
                    if frame_type == 0:  # Management frames
                        packet_info['protocol'] = 'WIFI_MGMT'
                        if packet.haslayer(Dot11Beacon):
                            packet_info['protocol'] = 'WIFI_BEACON'
                            # Extract SSID
                            try:
                                elt = packet[Dot11Elt]
                                while elt:
                                    if elt.ID == 0:  # SSID
                                        ssid = elt.info.decode('utf-8', errors='ignore')
                                        packet_info['ssid'] = ssid if ssid else '<hidden>'
                                        break
                                    elt = elt.payload.getlayer(Dot11Elt)
                            except:
                                packet_info['ssid'] = '<unknown>'
                        elif packet.haslayer(Dot11ProbeReq):
                            packet_info['protocol'] = 'WIFI_PROBE_REQ'
                            try:
                                elt = packet[Dot11Elt]
                                if elt and elt.ID == 0:
                                    packet_info['probe_ssid'] = elt.info.decode('utf-8', errors='ignore')
                            except:
                                pass
                        elif packet.haslayer(Dot11ProbeResp):
                            packet_info['protocol'] = 'WIFI_PROBE_RESP'
                        elif packet.haslayer(Dot11AssoReq):
                            packet_info['protocol'] = 'WIFI_ASSOC_REQ'
                        elif packet.haslayer(Dot11AssoResp):
                            packet_info['protocol'] = 'WIFI_ASSOC_RESP'
                        elif frame_subtype == 11:
                            packet_info['protocol'] = 'WIFI_AUTH'
                        elif frame_subtype == 12:
                            packet_info['protocol'] = 'WIFI_DEAUTH'
                    elif frame_type == 1:  # Control frames
                        packet_info['protocol'] = 'WIFI_CTRL'
                    elif frame_type == 2:  # Data frames
                        packet_info['protocol'] = 'WIFI_DATA'
                    
                    # Track WiFi devices by MAC
                    with monitor_data['lock']:
                        src_mac = packet_info['src_mac']
                        if src_mac and src_mac != 'unknown' and src_mac != 'ff:ff:ff:ff:ff:ff':
                            mac_key = f"wifi_{src_mac}"
                            if mac_key not in monitor_data['devices']:
                                if len(monitor_data['devices']) >= MAX_DEVICES:
                                    _decimate(monitor_data['devices'], MAX_DEVICES,
                                              lambda k: monitor_data['devices'][k].get('last_seen') or '')
                                monitor_data['devices'][mac_key] = {
                                    'ip': 'WiFi Device',
                                    'mac': src_mac,
                                    'name': f"WiFi Device ({src_mac[-8:]})",
                                    'first_seen': timestamp.isoformat(),
                                    'last_seen': timestamp.isoformat(),
                                    'packets_sent': 0,
                                    'packets_received': 0,
                                    'bytes_sent': 0,
                                    'bytes_received': 0,
                                    'ssid': packet_info.get('ssid', ''),
                                    'signal': packet_info.get('signal_dbm'),
                                    'wifi_device': True
                                }
                            else:
                                monitor_data['devices'][mac_key]['last_seen'] = timestamp.isoformat()
                                monitor_data['devices'][mac_key]['packets_sent'] += 1
                                monitor_data['devices'][mac_key]['bytes_sent'] += packet_info['size']
                                if packet_info.get('signal_dbm'):
                                    monitor_data['devices'][mac_key]['signal'] = packet_info['signal_dbm']
                                if packet_info.get('ssid'):
                                    monitor_data['devices'][mac_key]['ssid'] = packet_info['ssid']
                        
                        # Log interesting WiFi events
                        if packet_info['protocol'] in ['WIFI_PROBE_REQ', 'WIFI_AUTH', 'WIFI_DEAUTH', 'WIFI_ASSOC_REQ']:
                            activity_msg = {
                                'WIFI_PROBE_REQ': f"📡 Device {src_mac[-8:]} searching for network: {packet_info.get('probe_ssid', 'any')}",
                                'WIFI_AUTH': f"🔐 Device {src_mac[-8:]} authenticating to network",
                                'WIFI_DEAUTH': f"⚠️ Device {src_mac[-8:]} disconnected/deauth",
                                'WIFI_ASSOC_REQ': f"🔗 Device {src_mac[-8:]} associating to network"
                            }.get(packet_info['protocol'], '')
                            
                            if activity_msg:
                                monitor_data['activity_stream'].append({
                                    'timestamp': timestamp.isoformat(),
                                    'device': f"WiFi {src_mac[-8:]}",
                                    'ip': src_mac,
                                    'action': packet_info['protocol'],
                                    'service': 'WiFi',
                                    'category': 'Network',
                                    'icon': '📡',
                                    'source': 'WIFI_MONITOR',
                                    'description': activity_msg
                                })
            
            # Ethernet layer (normal mode)
            elif packet.haslayer(Ether):
                packet_info['src_mac'] = packet[Ether].src
                packet_info['dst_mac'] = packet[Ether].dst
            
            # IP layer (works for both monitor mode data frames and normal mode)
            if packet.haslayer(IP):
                packet_info['src_ip'] = packet[IP].src
                packet_info['dst_ip'] = packet[IP].dst
                packet_info['ttl'] = packet[IP].ttl
                packet_info['ip_len'] = packet[IP].len
            elif packet.haslayer(IPv6):
                packet_info['src_ip'] = packet[IPv6].src
                packet_info['dst_ip'] = packet[IPv6].dst
                packet_info['ttl'] = packet[IPv6].hlim
                packet_info['ip_len'] = packet[IPv6].plen
                packet_info['ip_version'] = 6
            else:
                # No IP layer - use MAC addresses as identifiers (monitor mode)
                packet_info['src_ip'] = packet_info.get('src_mac', 'unknown')
                packet_info['dst_ip'] = packet_info.get('dst_mac', 'unknown')
            
            # Determine direction
            if packet_info.get('src_ip') == self.my_ip:
                packet_info['direction'] = 'outgoing'
            elif packet_info.get('dst_ip') == self.my_ip:
                packet_info['direction'] = 'incoming'
            elif packet_info.get('is_wifi_monitor'):
                packet_info['direction'] = 'captured'  # Monitor mode captures all
            else:
                packet_info['direction'] = 'forwarded'
            
            # Update device info (skip for WiFi monitor mode - handled separately above)
            if not packet_info.get('is_wifi_monitor'):
                src_ip = packet_info.get('src_ip')
                dst_ip = packet_info.get('dst_ip')
                with monitor_data['lock']:
                    if src_ip:
                        dev = self._ensure_device(src_ip, packet_info.get('src_mac'), timestamp)
                        dev['packets_sent'] += 1
                        dev['bytes_sent'] += packet_info['size']
                        monitor_data['bandwidth'][src_ip]['sent'] += packet_info['size']
                    if dst_ip:
                        dev = self._ensure_device(dst_ip, packet_info.get('dst_mac'), timestamp)
                        dev['packets_received'] += 1
                        dev['bytes_received'] += packet_info['size']
                        monitor_data['bandwidth'][dst_ip]['received'] += packet_info['size']
            
            # TCP
            if packet.haslayer(TCP):
                packet_info['protocol'] = 'TCP'
                packet_info['details'] = {
                    'sport': packet[TCP].sport,
                    'dport': packet[TCP].dport,
                    'flags': str(packet[TCP].flags),
                    'seq': packet[TCP].seq,
                    'ack': packet[TCP].ack,
                    'window': packet[TCP].window
                }
                
                with monitor_data['lock']:
                    monitor_data['stats']['tcp'] += 1
                    monitor_data['ports'][packet[TCP].dport] += 1
                    
                    # Detect HTTPS
                    if packet[TCP].dport == 443 or packet[TCP].sport == 443:
                        monitor_data['stats']['https'] += 1
                        packet_info['protocol'] = 'HTTPS'
                    # Detect HTTP
                    elif packet[TCP].dport == 80 or packet[TCP].sport == 80:
                        monitor_data['stats']['http'] += 1
                        packet_info['protocol'] = 'HTTP'
                    
                    # Port-based Activity Detection for important protocols
                    dport = packet[TCP].dport
                    important_ports = [21, 22, 23, 25, 110, 143, 445, 465, 587, 993, 995, 3389, 5060, 5061, 5900]
                    if dport in important_ports:
                        activity = ActivityAnalyzer.analyze_port_activity(
                            dport, packet_info['src_ip'], packet_info['dst_ip'], packet_info['size']
                        )
                        if activity:
                            session_key = f"{packet_info['src_ip']}:{activity['service']}:{dport}"
                            last_seen = monitor_data['active_sessions'].get(session_key)
                            
                            should_log = True
                            if last_seen:
                                last_time = datetime.fromisoformat(last_seen)
                                if (timestamp - last_time).total_seconds() < 60:
                                    should_log = False
                            
                            if should_log:
                                _remember_session(session_key, timestamp.isoformat())
                                device_name = monitor_data['devices'].get(packet_info['src_ip'], {}).get('name', packet_info['src_ip'])
                                
                                monitor_data['activity_stream'].append({
                                    'timestamp': timestamp.isoformat(),
                                    'device': device_name,
                                    'ip': packet_info['src_ip'],
                                    'action': activity['action'],
                                    'service': activity['service'],
                                    'category': activity['category'],
                                    'icon': activity['icon'],
                                    'port': dport,
                                    'source': 'PORT',
                                    'description': activity['description']
                                })
                
                # Analyze payload (Raw layer or any parsed application layer above TCP)
                tcp = packet[TCP]
                payload = bytes(packet[Raw].load) if packet.haslayer(Raw) else bytes(tcp.payload)
                if payload:
                    raw_payload = payload
                    self._fill_payload(packet_info, payload)
                    
                    # Reassemble the TCP stream so headers / ClientHellos split over packets are still seen
                    http_heads, sni = self.streams.feed(
                        (packet_info['src_ip'], tcp.sport, packet_info['dst_ip'], tcp.dport),
                        tcp.seq, bytes(payload), str(tcp.flags))
                    tls_info = self.streams.last_tls
                    if tls_info:
                        packet_info['details']['tls'] = tls_info
                        if tls_info.get('ja3'):
                            packet_info['details']['ja3'] = tls_info['ja3']
                        if tls_info.get('ja4'):
                            packet_info['details']['ja4'] = tls_info['ja4']
                        if tls_info.get('version'):
                            packet_info['details']['tls_version'] = tls_info['version']
                        if not sni:
                            sni = tls_info.get('sni') or ''

                    # HTTP/2 cleartext preface & WebSocket upgrade tagging
                    if bytes(payload).startswith(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'):
                        packet_info['protocol'] = 'HTTP2'
                        packet_info['content_type'] = 'HTTP/2 Cleartext (h2c)'
                        packet_info['details']['service'] = 'HTTP/2'
                    elif b'upgrade: websocket' in bytes(payload[:512]).lower():
                        packet_info['details']['service'] = 'WebSocket'
                        packet_info['content_type'] = 'WebSocket Upgrade'

                    # HTTP analysis - capture FULL details (any port)
                    for head in http_heads:
                        http_info = self.analyze_http(head)
                        if http_info:
                            packet_info['http_info'] = http_info
                            store.enqueue('http', (timestamp.isoformat(), packet_info['src_ip'], packet_info['dst_ip'],
                                                   http_info.get('type'), http_info.get('method'), http_info.get('host'),
                                                   http_info.get('path'), http_info.get('status'), http_info.get('user_agent')))
                            with monitor_data['lock']:
                                monitor_data['http_requests'].append({
                                    'timestamp': timestamp.isoformat(),
                                    'src_ip': packet_info['src_ip'],
                                    'dst_ip': packet_info['dst_ip'],
                                    'info': http_info
                                })
                                
                                # Log HTTP activity with FULL URL details
                                if http_info.get('type') == 'request':
                                    host = http_info.get('host', packet_info['dst_ip'])
                                    path = http_info.get('path', '/')
                                    method = http_info.get('method', 'GET')
                                    user_agent = http_info.get('user_agent', 'Unknown')
                                    full_url = f"http://{host}{path}"
                                    
                                    # Identify service
                                    service = ServiceMapper.identify(host)
                                    device_name = monitor_data['devices'].get(packet_info['src_ip'], {}).get('name', packet_info['src_ip'])
                                    
                                    # Determine action based on path/method
                                    action = 'browsing'
                                    if method == 'POST':
                                        action = 'submitting form on'
                                    elif '/search' in path or 'q=' in path:
                                        action = 'searching on'
                                    elif '/login' in path or '/auth' in path:
                                        action = 'logging into'
                                    elif '/api/' in path:
                                        action = 'using API on'
                                    elif any(ext in path.lower() for ext in ['.mp4', '.webm', '.m3u8', '.ts']):
                                        action = 'streaming video from'
                                    elif any(ext in path.lower() for ext in ['.mp3', '.wav', '.flac', '.m4a']):
                                        action = 'streaming audio from'
                                    elif any(ext in path.lower() for ext in ['.jpg', '.png', '.gif', '.webp']):
                                        action = 'loading images from'
                                    elif any(ext in path.lower() for ext in ['.pdf', '.doc', '.xls', '.zip']):
                                        action = 'downloading file from'
                                    
                                    monitor_data['activity_stream'].append({
                                        'timestamp': timestamp.isoformat(),
                                        'device': device_name,
                                        'ip': packet_info['src_ip'],
                                        'action': action,
                                        'service': service['name'] if service else host,
                                        'category': service['cat'] if service else 'Web',
                                        'icon': ActivityAnalyzer.get_icon(service['cat']) if service else '🌐',
                                        'domain': host,
                                        'full_url': full_url,
                                        'path': path,
                                        'method': method,
                                        'user_agent': user_agent,
                                        'protocol': 'HTTP',
                                        'dst_ip': packet_info['dst_ip'],
                                        'bytes': packet_info['size'],
                                        'source': 'HTTP'
                                    })
                    
                    # Detect content type
                    if sni or payload.startswith(b'\x17\x03\x03') or payload.startswith(b'\x16\x03'):
                        packet_info['content_type'] = 'TLS/SSL Encrypted'
                        if sni:
                            packet_info['details']['sni'] = sni
                            
                            # Service Identification
                            service = ServiceMapper.identify(sni)
                            service_name = service['name'] if service else None
                            
                            with monitor_data['lock']:
                                _touch_site(sni, packet_info['src_ip'], timestamp.isoformat(), 'HTTPS', force_type=True)
                                
                                # Activity Stream - Log EVERYTHING with full details
                                session_key = f"{packet_info['src_ip']}:{sni}"
                                last_seen = monitor_data['active_sessions'].get(session_key)
                                
                                should_log = True
                                if last_seen:
                                    last_time = datetime.fromisoformat(last_seen)
                                    if (timestamp - last_time).total_seconds() < 10:  # 10s debounce for more detail
                                        should_log = False
                                
                                if should_log:
                                    _remember_session(session_key, timestamp.isoformat())
                                    device_name = monitor_data['devices'].get(packet_info['src_ip'], {}).get('name', packet_info['src_ip'])
                                    
                                    # Get service info or create generic entry
                                    if service:
                                        activity = ActivityAnalyzer.generate_activity_description(service, packet_info)
                                        icon = activity['icon'] if activity else '🌐'
                                        action = activity['action'] if activity else 'accessing'
                                        service_name = service['name']
                                        category = service['cat']
                                    else:
                                        # Unknown service - still log it with full domain
                                        icon = '🌐'
                                        action = 'visiting'
                                        service_name = sni  # Show full domain as service
                                        category = 'Web'
                                    
                                    monitor_data['activity_stream'].append({
                                        'timestamp': timestamp.isoformat(),
                                        'device': device_name,
                                        'ip': packet_info['src_ip'],
                                        'action': action,
                                        'service': service_name,
                                        'category': category,
                                        'icon': icon,
                                        'domain': sni,
                                        'full_url': f"https://{sni}/",
                                        'protocol': 'HTTPS',
                                        'dst_ip': packet_info.get('dst_ip', ''),
                                        'bytes': packet_info['size'],
                                        'source': 'SNI'
                                    })
                                
                    elif payload.startswith(b'GET ') or payload.startswith(b'POST '):
                        packet_info['content_type'] = 'HTTP Request'
                    elif payload.startswith(b'HTTP/'):
                        packet_info['content_type'] = 'HTTP Response'
                    elif b'{' in payload[:10] or b'[' in payload[:10]:
                        packet_info['content_type'] = 'JSON'
                    elif sum(32 <= b < 127 for b in payload) / len(payload) > 0.7:
                        packet_info['content_type'] = 'Text'
                    else:
                        packet_info['content_type'] = 'Binary'
            
            # UDP
            elif packet.haslayer(UDP):
                packet_info['protocol'] = 'UDP'
                dport = packet[UDP].dport
                sport = packet[UDP].sport
                packet_info['details'] = {
                    'sport': sport,
                    'dport': dport,
                    'length': packet[UDP].len
                }
                udp_payload = bytes(packet[UDP].payload)
                if udp_payload:
                    raw_payload = udp_payload
                    self._fill_payload(packet_info, udp_payload)
                
                # Detect specific UDP protocols
                if dport == 51820 or sport == 51820:
                    packet_info['protocol'] = 'WireGuard'
                    packet_info['content_type'] = 'WireGuard VPN (Encrypted)'
                    packet_info['details']['service'] = 'WireGuard VPN'
                    packet_info['details']['note'] = 'Traffic is encrypted - cannot decrypt without VPN keys'
                elif dport == 443 or sport == 443:
                    packet_info['protocol'] = 'QUIC'
                    packet_info['content_type'] = 'QUIC/HTTP3 (Encrypted)'
                    packet_info['details']['service'] = 'QUIC (HTTP/3)'
                elif dport == 1194 or sport == 1194:
                    packet_info['protocol'] = 'OpenVPN'
                    packet_info['content_type'] = 'OpenVPN (Encrypted)'
                    packet_info['details']['service'] = 'OpenVPN'
                elif dport in [500, 4500] or sport in [500, 4500]:
                    packet_info['protocol'] = 'IPSec'
                    packet_info['content_type'] = 'IPSec VPN'
                    packet_info['details']['service'] = 'IPSec VPN'
                elif dport in [5060, 5061] or sport in [5060, 5061]:
                    packet_info['protocol'] = 'SIP'
                    packet_info['content_type'] = 'VoIP Signaling'
                    packet_info['details']['service'] = 'SIP VoIP'
                elif dport in range(16384, 32768) or sport in range(16384, 32768):
                    packet_info['protocol'] = 'RTP'
                    packet_info['content_type'] = 'RTP Media Stream'
                    packet_info['details']['service'] = 'Voice/Video Call'
                elif dport == 123 or sport == 123:
                    packet_info['protocol'] = 'NTP'
                    packet_info['content_type'] = 'Time Sync'
                    packet_info['details']['service'] = 'NTP Time'
                elif dport == 1900 or sport == 1900:
                    packet_info['protocol'] = 'SSDP'
                    packet_info['content_type'] = 'UPnP Discovery'
                    packet_info['details']['service'] = 'SSDP/UPnP'
                elif dport == 5353 or sport == 5353:
                    packet_info['protocol'] = 'mDNS'
                    packet_info['content_type'] = 'Multicast DNS'
                    packet_info['details']['service'] = 'mDNS/Bonjour'
                
                with monitor_data['lock']:
                    monitor_data['stats']['udp'] += 1
                    monitor_data['ports'][dport] += 1
                
                # DNS
                if packet.haslayer(DNS):
                    packet_info['protocol'] = 'DNS'
                    dns = packet[DNS]
                    
                    with monitor_data['lock']:
                        monitor_data['stats']['dns'] += 1
                    
                    if dns.qr == 0 and packet.haslayer(DNSQR):  # Query
                        query = packet[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
                        packet_info['details']['query'] = query
                        packet_info['details']['type'] = 'Query'
                        packet_info['details']['qtype'] = DNS_QTYPES.get(int(packet[DNSQR].qtype), str(packet[DNSQR].qtype))
                        packet_info['content_type'] = 'DNS Query'
                        
                        with monitor_data['lock']:
                            dns_map = monitor_data['dns_queries']
                            if packet_info['src_ip'] not in dns_map and len(dns_map) >= MAX_DNS_CLIENTS:
                                dns_map.clear()
                            dns_map[packet_info['src_ip']].append({
                                'domain': query,
                                'timestamp': timestamp.isoformat()
                            })
                            store.enqueue('dns', (timestamp.isoformat(), packet_info['src_ip'], query))
                            del dns_map[packet_info['src_ip']][:-MAX_DNS_PER_IP]
                            
                            # Track visited site via DNS
                            _touch_site(query, packet_info['src_ip'], timestamp.isoformat(), 'DNS')
                            
                            # DNS-based Activity Detection - Log ALL DNS queries
                            session_key = f"{packet_info['src_ip']}:DNS:{query}"
                            last_seen = monitor_data['active_sessions'].get(session_key)
                            
                            should_log = True
                            if last_seen:
                                last_time = datetime.fromisoformat(last_seen)
                                if (timestamp - last_time).total_seconds() < 5:  # 5s debounce for DNS
                                    should_log = False
                            
                            if should_log:
                                _remember_session(session_key, timestamp.isoformat())
                                device_name = monitor_data['devices'].get(packet_info['src_ip'], {}).get('name', packet_info['src_ip'])
                                
                                # Try to identify service
                                service = ServiceMapper.identify(query)
                                if service:
                                    icon = ActivityAnalyzer.get_icon(service['cat'])
                                    action = service.get('action', 'looking up')
                                    service_name = service['name']
                                    category = service['cat']
                                else:
                                    icon = '🔍'
                                    action = 'looking up'
                                    service_name = query
                                    category = 'DNS'
                                
                                monitor_data['activity_stream'].append({
                                    'timestamp': timestamp.isoformat(),
                                    'device': device_name,
                                    'ip': packet_info['src_ip'],
                                    'action': action,
                                    'service': service_name,
                                    'category': category,
                                    'icon': icon,
                                    'domain': query,
                                    'full_url': f"dns://{query}",
                                    'protocol': 'DNS',
                                    'source': 'DNS'
                                })
                    else:  # Response
                        packet_info['details']['type'] = 'Response'
                        packet_info['details']['rcode'] = int(dns.rcode)
                        packet_info['details']['rcode_name'] = 'NXDOMAIN' if int(dns.rcode) == 3 else ''
                        if packet.haslayer(DNSQR) and getattr(packet[DNSQR], 'qname', None):
                            packet_info['details']['query'] = packet[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
                        packet_info['content_type'] = 'DNS Response'
                        
                        # Extract answers
                        if dns.ancount > 0:
                            answers = []
                            for i in range(min(dns.ancount, 5)):
                                try:
                                    answer = packet[DNSRR][i] if dns.ancount > 1 else packet[DNSRR]
                                    if hasattr(answer, 'rdata'):
                                        answers.append(str(answer.rdata))
                                except:
                                    pass
                            packet_info['details']['answers'] = answers
                
                # Other non-DNS UDP payloads are captured above from packet[UDP].payload.
            
            # ICMP
            elif packet.haslayer(ICMP):
                packet_info['protocol'] = 'ICMP'
                packet_info['details'] = {
                    'type': packet[ICMP].type,
                    'code': packet[ICMP].code
                }
                icmp_payload = bytes(packet[ICMP].payload)
                if icmp_payload:
                    raw_payload = icmp_payload
                    self._fill_payload(packet_info, icmp_payload)
                
                with monitor_data['lock']:
                    monitor_data['stats']['icmp'] += 1
                
                # ICMP type names
                icmp_types = {
                    0: 'Echo Reply',
                    3: 'Destination Unreachable',
                    8: 'Echo Request',
                    11: 'Time Exceeded'
                }
                packet_info['details']['type_name'] = icmp_types.get(packet[ICMP].type, 'Unknown')
            
            # ARP
            elif packet.haslayer(ARP):
                packet_info['protocol'] = 'ARP'
                packet_info['src_ip'] = packet[ARP].psrc
                packet_info['dst_ip'] = packet[ARP].pdst
                packet_info['details'] = {
                    'operation': 'Request' if packet[ARP].op == 1 else 'Reply',
                    'hwsrc': packet[ARP].hwsrc,
                    'hwdst': packet[ARP].hwdst
                }
            
            # Full frame bytes + Wireshark-style layer tree for packet inspection
            if not packet_info.get('frame_redacted'):
                self._fill_frame(packet, packet_info)

            # Update global stats
            # Live host process & container attribution (Linux /proc socket map)
            if not getattr(self, 'replay', False) and packet_info.get('src_ip') and packet_info.get('dst_ip'):
                _det = packet_info.get('details') or {}
                _sp, _dp = _det.get('sport'), _det.get('dport')
                if _sp is not None and _dp is not None:
                    _tr = 'TCP' if packet.haslayer(TCP) else ('UDP' if packet.haslayer(UDP) else '')
                    if _tr:
                        from netmon.proc_attrib import default_attributor
                        _proc = default_attributor.lookup(_tr, packet_info['src_ip'], _sp, packet_info['dst_ip'], _dp)
                        if _proc:
                            packet_info['process'] = _proc

            with monitor_data['lock']:
                monitor_data['packets'].append(packet_info)
                monitor_data['stats']['total_packets'] += 1
                monitor_data['stats']['total_bytes'] += packet_info['size']
                monitor_data['protocols'][packet_info['protocol']] += 1
                
                # Connection tracking
                if 'src_ip' in packet_info and 'dst_ip' in packet_info:
                    conn_key = f"{packet_info['src_ip']}:{packet_info['dst_ip']}"
                    if conn_key not in monitor_data['connections'] and len(monitor_data['connections']) >= MAX_CONNECTIONS:
                        oldest = min(monitor_data['connections'], key=lambda k: monitor_data['connections'][k]['last_seen'] or '')
                        del monitor_data['connections'][oldest]
                    conn = monitor_data['connections'][conn_key]
                    conn.setdefault('src', packet_info['src_ip'])
                    conn.setdefault('dst', packet_info['dst_ip'])
                    conn['packets'] += 1
                    conn['bytes'] += packet_info['size']
                    if conn['first_seen'] is None:
                        conn['first_seen'] = timestamp.isoformat()
                    conn['last_seen'] = timestamp.isoformat()
                    conn['protocols'].add(packet_info['protocol'])
                    if 'dport' in packet_info.get('details', {}):
                        conn['ports'].add(packet_info['details']['dport'])
                    if 'flags' in packet_info.get('details', {}):
                        conn['flags'].append(packet_info['details']['flags'])
                        del conn['flags'][:-100]
                
                # Security alerts (legacy fallback when the detection engine is disabled)
                alerts = [] if self.engine is not None else self.detect_suspicious_activity(packet_info)

                # Defensive cleartext secret / credential leak audit (strictly redacted)
                if raw_payload is None and packet.haslayer(Raw):
                    raw_payload = bytes(packet[Raw].load)
                now = time.time()
                new_leaks = []
                packet_leaks = scan_packet_for_leaks(packet_info, raw_payload)
                if packet_leaks and (packet_info.get('payload') or packet_info.get('hex_dump')):
                    # Never keep raw cleartext credentials in the in-memory packet buffer / API.
                    packet_info['payload'] = REDACTED_PAYLOAD_NOTICE
                    packet_info['hex_dump'] = None
                    packet_info['payload_redacted'] = True
                    packet_info['frame_redacted'] = True
                    packet_info['raw_hex'] = None
                    packet_info['layers'] = None
                for leak in packet_leaks:
                    dedupe = ('secret', leak['kind'], leak['src_ip'], leak['dst_ip'], leak['location'])
                    if self._alert_once(dedupe, now):
                        leak['timestamp'] = timestamp.isoformat()
                        leak['packet_id'] = packet_info['id']
                        monitor_data['secret_leaks'].append(leak)
                        monitor_data['stats']['secret_leaks'] += 1
                        new_leaks.append(leak)
                        if self.engine is None:
                            target = leak['host'] or f"{leak['dst_ip']}:{leak['dst_port']}"
                            alerts.append({
                                'type': 'Cleartext Secret Exposure',
                                'severity': leak['severity'],
                                'message': (
                                    f"{leak['kind']} from {leak['src_ip']} to {target} "
                                    f"({leak['location']}: {leak['redacted_detail']})"
                                ),
                            })

            # Behavioral detection engine + YAML rules (outside the state lock: notifications never block capture)
            if self.engine is not None:
                extra_events = []
                for leak in new_leaks:
                    target = leak['host'] or f"{leak['dst_ip']}:{leak['dst_port']}"
                    extra_events.append({
                        'type': 'credential_exposure', 'src': leak['src_ip'], 'dst': leak['dst_ip'],
                        'dport': leak.get('dst_port', ''), 'kind': leak['kind'], 'severity': leak['severity'],
                        'location': leak['location'], 'redacted_detail': leak['redacted_detail'],
                        'remediation': leak.get('remediation', ''), 'target': target,
                    })
                try:
                    rule_alerts = self.engine.evaluate(packet_info, raw_payload, now=now, extra_events=extra_events)
                except Exception:
                    log.exception('detection engine failed')
                    rule_alerts = []
                alerts.extend(rule_alerts)

            if alerts:
                with monitor_data['lock']:
                    for alert in alerts:
                        alert.setdefault('uid', uuid.uuid4().hex[:16])
                        alert.setdefault('status', 'new')
                        alert.setdefault('timestamp', timestamp.isoformat())
                        monitor_data['alerts'].append(alert)
                        store.enqueue('alert', alert)
                for alert in alerts:
                    events.bus.publish('alert', alert)
                    flight_recorder.maybe_trigger(alert)
            for leak in new_leaks:
                events.bus.publish('secret_leak', leak)
        
        except Exception as e:
            # Keep capturing, but record the failure so decoding bugs are visible
            record_error(packet, e)
    
    def start(self):
        """Start monitoring"""
        print(f"[+] Starting advanced packet capture on {self.interface or 'default interface'}...")
        print(f"[+] Local IP: {self.my_ip}")
        try:
            kwargs = {'iface': self.interface, 'prn': self.process_packet, 'store': False}
            if self.bpf:
                kwargs['filter'] = self.bpf
            sniff(**kwargs)
        except Exception as e:
            print(f"[!] Error: {e}")

    def replay_file(self, path):
        """Feed a pcap/pcapng file through the live analysis pipeline (dashboard replay mode)"""
        self.replay = True
        print(f"[+] Replaying {path} into the dashboard...")
        try:
            with PcapReader(path) as reader:
                for pkt in reader:
                    self.process_packet(pkt)
            print(f"[+] Replay finished: {self.packet_count} packets")
        except Exception as e:
            print(f"[!] Replay error: {e}")
