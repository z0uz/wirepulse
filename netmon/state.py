"""Shared in-memory state and limits"""
from datetime import datetime
from collections import deque, defaultdict, OrderedDict
from threading import Lock

from netmon.config import KEEP_PACKETS, REPORT_DIR, UI_PACKETS

# Global data storage
monitor_data = {
    'packets': deque(maxlen=UI_PACKETS),  # Buffered decoded packets for live inspection & search (no raw hex/layers)
    'packet_details': OrderedDict(),  # bounded packet_id -> {layers, raw_hex, raw_frame_len}
    'connections': defaultdict(lambda: {
        'packets': 0,
        'bytes': 0,
        'first_seen': None,
        'last_seen': None,
        'protocols': set(),
        'ports': set(),
        'flags': []
    }),
    'devices': {},  # IP -> device info
    'dns_queries': defaultdict(list),  # IP -> [domains]
    'visited_sites': defaultdict(lambda: {'count': 0, 'last_seen': None, 'ips': set(), 'type': 'unknown'}), # Domain -> stats
    'http_requests': deque(maxlen=500),  # HTTP requests captured
    'protocols': defaultdict(int),
    'ports': defaultdict(int),
    'top_talkers': [],  # Devices by traffic volume
    'bandwidth': defaultdict(lambda: {'sent': 0, 'received': 0}),
    'alerts': deque(maxlen=200),  # Security alerts
    'secret_leaks': deque(maxlen=200),  # Redacted cleartext secret/credential exposure findings
    'activity_stream': deque(maxlen=500), # Human readable activity log - SOC-like feed
    'active_sessions': {}, # IP -> current service
    'ai_analysis': {
        'summary': 'Initializing AI analysis...',
        'threats': [],
        'insights': [],
        'last_update': None
    },
    'stats': {
        'total_packets': 0,
        'total_bytes': 0,
        'tcp': 0,
        'udp': 0,
        'icmp': 0,
        'dns': 0,
        'http': 0,
        'https': 0,
        'other': 0,
        'errors': 0,
        'secret_leaks': 0,
        'start_time': datetime.now()
    },
    'errors': deque(maxlen=50),  # recent packet-processing errors (shown in the dashboard)
    'raw_packets': deque(maxlen=KEEP_PACKETS),  # for PCAP export and deep decoding
    'raw_packet_ids': deque(maxlen=KEEP_PACKETS),  # parallel packet IDs for raw_packets
    'lock': Lock()
}

# PCAP reports generated from the dashboard: id -> {'name', 'path', 'created'}
pcap_reports = {}
pcap_reports_lock = Lock()
PCAP_REPORT_DIR = REPORT_DIR

# AI Analysis with Ollama
