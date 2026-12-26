"""Runtime settings.

Every value can be overridden with an environment variable or a YAML/JSON config file.
Set ``NETMON_CONFIG=/path/netmon.yaml`` (or pass ``--config FILE`` on the command line).
Environment variables take precedence over values from the config file.

Example ``netmon.yaml``::

    host: 0.0.0.0
    port: 9000
    password: change-me
    llm:
      provider: openai
      model: gpt-4o-mini
      api_key: sk-...
    notify:
      slack_webhook: https://hooks.slack.com/services/...
      min_severity: high
"""
import json
import os


def _load_config_file(path):
    """Read a YAML/JSON config file into a flat {ENV_NAME: str} mapping."""
    if not path:
        return {}
    if not os.path.isfile(path):
        raise SystemExit(f'config file not found: {path}')
    try:
        with open(path, encoding='utf-8') as fh:
            text = fh.read()
        if path.lower().endswith(('.yaml', '.yml')):
            try:
                import yaml
            except ImportError as exc:  # pragma: no cover - PyYAML is a dependency
                raise SystemExit('PyYAML is required to read YAML config files (pip install pyyaml)') from exc
            data = yaml.safe_load(text) or {}
        else:
            data = json.loads(text or '{}')
    except SystemExit:
        raise
    except Exception as exc:
        raise SystemExit(f'could not read config file {path}: {exc}')
    if not isinstance(data, dict):
        raise SystemExit(f'config file {path} must contain a mapping at the top level')
    return data


_SIMPLE_KEYS = {
    'host': 'NETMON_HOST', 'port': 'NETMON_PORT', 'username': 'NETMON_USER', 'password': 'NETMON_PASSWORD',
    'password_hash': 'NETMON_PASSWORD_HASH',
    'no_auth': 'NETMON_NO_AUTH', 'data_dir': 'NETMON_DATA_DIR', 'persist': 'NETMON_PERSIST',
    'keep_packets': 'MONITOR_KEEP_PACKETS', 'ui_packets': 'NETMON_UI_PACKETS',
    'detail_packets': 'NETMON_DETAIL_PACKETS',
    'pcap_max_upload_mb': 'PCAP_MAX_UPLOAD_MB', 'tls_keylog_file': 'NETMON_TLS_KEYLOG_FILE',
    'report_ttl_hours': 'NETMON_REPORT_TTL_HOURS', 'rules_dir': 'NETMON_RULES_DIR',
    'custom_rules_dir': 'NETMON_CUSTOM_RULES_DIR', 'detections': 'NETMON_DETECTIONS',
    'bpf': 'NETMON_BPF', 'interface': 'NETMON_INTERFACE', 'tls_cert': 'NETMON_TLS_CERT',
    'tls_key': 'NETMON_TLS_KEY', 'threads': 'NETMON_THREADS', 'server': 'NETMON_SERVER',
    'metrics_public': 'NETMON_METRICS_PUBLIC', 'secret_key': 'NETMON_SECRET_KEY',
    'ai_interval': 'NETMON_AI_INTERVAL', 'alert_cooldown': 'NETMON_ALERT_COOLDOWN',
    'geoip_db': 'NETMON_GEOIP_DB', 'asn_db': 'NETMON_ASN_DB', 'blocklist_dir': 'NETMON_BLOCKLIST_DIR',
    'ja3_blocklist': 'NETMON_JA3_BLOCKLIST', 'log_level': 'NETMON_LOG_LEVEL',
    'beacon_min_connections': 'NETMON_BEACON_MIN_CONNECTIONS', 'beacon_max_jitter': 'NETMON_BEACON_MAX_JITTER',
    'dns_tunnel_min_queries': 'NETMON_DNS_TUNNEL_MIN_QUERIES', 'nxdomain_threshold': 'NETMON_NXDOMAIN_THRESHOLD',
    'exfil_bytes': 'NETMON_EXFIL_BYTES', 'host_sweep_threshold': 'NETMON_HOST_SWEEP_THRESHOLD',
    'rst_flood_threshold': 'NETMON_RST_FLOOD_THRESHOLD', 'icmp_tunnel_min': 'NETMON_ICMP_TUNNEL_MIN',
    'retention_days': 'NETMON_RETENTION_DAYS',
    'environment': 'NETMON_ENV', 'allowed_hosts': 'NETMON_ALLOWED_HOSTS',
    'trusted_proxies': 'NETMON_TRUSTED_PROXIES', 'require_https': 'NETMON_REQUIRE_HTTPS',
}
_SECTION_KEYS = {
    'llm': {
        'provider': 'NETMON_LLM_PROVIDER', 'model': 'NETMON_LLM_MODEL', 'base_url': 'NETMON_LLM_BASE_URL',
        'api_key': 'NETMON_LLM_API_KEY', 'timeout': 'NETMON_LLM_TIMEOUT', 'max_tokens': 'NETMON_LLM_MAX_TOKENS',
    },
    'notify': {
        'webhook': 'NETMON_NOTIFY_WEBHOOK', 'webhooks': 'NETMON_NOTIFY_WEBHOOKS',
        'slack_webhook': 'NETMON_SLACK_WEBHOOK', 'discord_webhook': 'NETMON_DISCORD_WEBHOOK',
        'telegram_bot_token': 'NETMON_TELEGRAM_BOT_TOKEN', 'telegram_chat_id': 'NETMON_TELEGRAM_CHAT_ID',
        'ntfy_url': 'NETMON_NTFY_URL', 'min_severity': 'NETMON_NOTIFY_MIN_SEVERITY',
        'cooldown': 'NETMON_NOTIFY_COOLDOWN', 'smtp_host': 'NETMON_SMTP_HOST', 'smtp_port': 'NETMON_SMTP_PORT',
        'smtp_user': 'NETMON_SMTP_USER', 'smtp_password': 'NETMON_SMTP_PASSWORD', 'smtp_tls': 'NETMON_SMTP_TLS',
        'smtp_starttls': 'NETMON_SMTP_STARTTLS',
        'email_from': 'NETMON_EMAIL_FROM', 'email_to': 'NETMON_EMAIL_TO',
    },
    'auth': {
        'session_hours': 'NETMON_SESSION_HOURS', 'login_max_failures': 'NETMON_LOGIN_MAX_FAILURES',
    },
    'allowlist': {
        'cidrs': 'NETMON_ALLOWLIST_CIDRS', 'domains': 'NETMON_ALLOWLIST_DOMAINS',
        'macs': 'NETMON_ALLOWLIST_MACS', 'rules': 'NETMON_ALLOWLIST_RULES',
    },
}
_DIRECT_PREFIXES = ('NETMON_', 'OLLAMA_', 'SMTP_', 'MONITOR_', 'PCAP_')


def _flatten_config(data):
    flat = {}
    for key, value in data.items():
        if key in _SECTION_KEYS and isinstance(value, dict):
            for sub, subval in value.items():
                env_name = _SECTION_KEYS[key].get(sub)
                if env_name and subval is not None:
                    flat[env_name] = subval
        elif key in _SIMPLE_KEYS and value is not None:
            flat[_SIMPLE_KEYS[key]] = value
        elif isinstance(key, str) and key.upper().startswith(_DIRECT_PREFIXES) and value is not None:
            flat[key.upper()] = value
    return flat


def apply_config_file(path):
    """Apply a config file to the process environment (without overriding existing env vars)."""
    flat = _flatten_config(_load_config_file(path))
    for env_name, value in flat.items():
        if isinstance(value, bool):
            value = '1' if value else '0'
        elif isinstance(value, (list, tuple)):
            value = ','.join(str(v) for v in value)
        os.environ.setdefault(env_name, str(value))
    return flat


if os.environ.get('NETMON_CONFIG'):
    apply_config_file(os.environ['NETMON_CONFIG'])


def _env(name, default, cast=str):
    v = os.environ.get(name)
    if v is None or v == '':
        return default
    try:
        return cast(v)
    except ValueError:
        return default


def _bool(v):
    return str(v).lower() in ('1', 'true', 'yes', 'on')


def _list(name, default=''):
    raw = os.environ.get(name, default)
    return [item.strip() for item in raw.split(',') if item.strip()]


# Environment / internet-facing deployment
ENVIRONMENT = _env('NETMON_ENV', 'development').strip().lower()
PRODUCTION = ENVIRONMENT in ('prod', 'production')
ALLOWED_HOSTS = [h.strip().lower().rstrip('.') for h in _list('NETMON_ALLOWED_HOSTS')]
TRUSTED_PROXIES = _list('NETMON_TRUSTED_PROXIES')
REQUIRE_HTTPS = _env('NETMON_REQUIRE_HTTPS', PRODUCTION, _bool)

# Dashboard
HOST = _env('NETMON_HOST', '127.0.0.1')
PORT = _env('NETMON_PORT', 9000, int)
USERNAME = _env('NETMON_USER', 'admin')
PASSWORD = _env('NETMON_PASSWORD', '')          # empty = auto-generated when bound to a non-loopback address
PASSWORD_HASH = _env('NETMON_PASSWORD_HASH', '')  # optional salted hash (see docs/DEPLOYMENT.md); alternative to PASSWORD
NO_AUTH = _env('NETMON_NO_AUTH', False, _bool)  # explicit opt-out
THREADS = _env('NETMON_THREADS', 8, int)
SERVER = _env('NETMON_SERVER', 'auto')          # auto | waitress | werkzeug
TLS_CERT = _env('NETMON_TLS_CERT', '')
TLS_KEY = _env('NETMON_TLS_KEY', '')
METRICS_PUBLIC = _env('NETMON_METRICS_PUBLIC', False, _bool)
SESSION_HOURS = _env('NETMON_SESSION_HOURS', 12, int)
LOGIN_MAX_FAILURES = _env('NETMON_LOGIN_MAX_FAILURES', 8, int)
LOGIN_WINDOW = 300
SECRET_KEY = _env('NETMON_SECRET_KEY', '')      # empty = generated and stored in DATA_DIR/session.key
LOG_LEVEL = _env('NETMON_LOG_LEVEL', 'INFO')

# Storage
DATA_DIR = os.path.expanduser(_env('NETMON_DATA_DIR', '~/.local/share/netmon'))
DB_PATH = _env('NETMON_DB', os.path.join(DATA_DIR, 'netmon.db'))
REPORT_DIR = _env('NETMON_REPORT_DIR', os.path.join(DATA_DIR, 'reports'))
REPORT_TTL_HOURS = _env('NETMON_REPORT_TTL_HOURS', 24, float)
PERSIST = _env('NETMON_PERSIST', True, _bool)
RETENTION_DAYS = _env('NETMON_RETENTION_DAYS', 30, float)  # 0 = keep history forever

# Capture limits
KEEP_PACKETS = _env('MONITOR_KEEP_PACKETS', 10000, int)
UI_PACKETS = _env('NETMON_UI_PACKETS', 2000, int)
DETAIL_PACKETS = max(0, min(_env('NETMON_DETAIL_PACKETS', 200, int), UI_PACKETS))
TLS_KEYLOG_FILE = os.path.expanduser(_env('NETMON_TLS_KEYLOG_FILE', ''))
PCAP_MAX_UPLOAD_MB = _env('PCAP_MAX_UPLOAD_MB', 500, int)
MAX_CONNECTIONS = _env('NETMON_MAX_CONNECTIONS', 10000, int)
MAX_DNS_PER_IP = 200
SCAN_WINDOW = 60          # seconds
SCAN_PORT_THRESHOLD = 15  # distinct ports from one source to one target within SCAN_WINDOW
HOST_SWEEP_THRESHOLD = _env('NETMON_HOST_SWEEP_THRESHOLD', 20, int)
ALERT_COOLDOWN = _env('NETMON_ALERT_COOLDOWN', 300, int)  # seconds before the same alert may fire again
MAX_STREAMS = 2000        # live TCP streams tracked for reassembly
MAX_STREAM_BUFFER = 256 * 1024
BPF = _env('NETMON_BPF', '')                    # optional capture filter (tcpdump syntax)
INTERFACE = _env('NETMON_INTERFACE', '')

# Detection engine
DETECTIONS = _env('NETMON_DETECTIONS', True, _bool)
PACKAGE_DIR = os.path.dirname(os.path.abspath(__file__))
RULES_DIR = _env('NETMON_RULES_DIR', os.path.join(PACKAGE_DIR, 'rulepacks'))
CUSTOM_RULES_DIR = _env('NETMON_CUSTOM_RULES_DIR', os.path.join(DATA_DIR, 'rules'))
JA3_BLOCKLIST = _env('NETMON_JA3_BLOCKLIST', os.path.join(PACKAGE_DIR, 'data', 'ja3_blocklist.txt'))
# Behavioral thresholds (tuned to be quiet on small/home networks; override in netmon.yaml)
BEACON_MIN_CONNECTIONS = _env('NETMON_BEACON_MIN_CONNECTIONS', 6, int)
BEACON_MAX_JITTER = _env('NETMON_BEACON_MAX_JITTER', 0.25, float)
BEACON_MIN_INTERVAL = _env('NETMON_BEACON_MIN_INTERVAL', 3.0, float)
BEACON_MAX_INTERVAL = _env('NETMON_BEACON_MAX_INTERVAL', 600.0, float)
DNS_TUNNEL_MIN_QUERIES = _env('NETMON_DNS_TUNNEL_MIN_QUERIES', 8, int)
DNS_TUNNEL_LABEL_LEN = _env('NETMON_DNS_TUNNEL_LABEL_LEN', 40, int)
NXDOMAIN_THRESHOLD = _env('NETMON_NXDOMAIN_THRESHOLD', 10, int)
EXFIL_BYTES = _env('NETMON_EXFIL_BYTES', 5 * 1024 * 1024, int)
EXFIL_RATIO = _env('NETMON_EXFIL_RATIO', 5.0, float)
ICMP_TUNNEL_MIN = _env('NETMON_ICMP_TUNNEL_MIN', 10, int)
ICMP_TUNNEL_MIN_BYTES = _env('NETMON_ICMP_TUNNEL_MIN_BYTES', 100, int)
RST_FLOOD_THRESHOLD = _env('NETMON_RST_FLOOD_THRESHOLD', 30, int)

# Trusted-asset allowlists (suppress expected noise; see netmon/allowlist.py)
ALLOWLIST_CIDRS = _list('NETMON_ALLOWLIST_CIDRS')
ALLOWLIST_DOMAINS = _list('NETMON_ALLOWLIST_DOMAINS')
ALLOWLIST_MACS = _list('NETMON_ALLOWLIST_MACS')
ALLOWLIST_RULES = _list('NETMON_ALLOWLIST_RULES')

# AI
OLLAMA_URL = _env('OLLAMA_URL', 'http://localhost:11434')
OLLAMA_MODEL = _env('OLLAMA_MODEL', 'qwen2.5-coder:3b')
LLM_PROVIDER = _env('NETMON_LLM_PROVIDER', 'auto')   # auto | ollama | openai | anthropic | gemini
LLM_MODEL = _env('NETMON_LLM_MODEL', '')
LLM_BASE_URL = _env('NETMON_LLM_BASE_URL', '')
LLM_API_KEY = _env('NETMON_LLM_API_KEY', '')
LLM_TIMEOUT = _env('NETMON_LLM_TIMEOUT', 120, int)
LLM_MAX_TOKENS = _env('NETMON_LLM_MAX_TOKENS', 4096, int)
AI_INTERVAL = _env('NETMON_AI_INTERVAL', 30, int)

# Notifications
NOTIFY_WEBHOOK = _env('NETMON_NOTIFY_WEBHOOK', '')
NOTIFY_WEBHOOKS = _list('NETMON_NOTIFY_WEBHOOKS')
NOTIFY_SLACK = _env('NETMON_SLACK_WEBHOOK', '')
NOTIFY_DISCORD = _env('NETMON_DISCORD_WEBHOOK', '')
NOTIFY_TELEGRAM_TOKEN = _env('NETMON_TELEGRAM_BOT_TOKEN', '')
NOTIFY_TELEGRAM_CHAT = _env('NETMON_TELEGRAM_CHAT_ID', '')
NOTIFY_NTFY_URL = _env('NETMON_NTFY_URL', '')
NOTIFY_MIN_SEVERITY = _env('NETMON_NOTIFY_MIN_SEVERITY', 'high').lower()
NOTIFY_COOLDOWN = _env('NETMON_NOTIFY_COOLDOWN', 300, int)
SMTP_HOST = _env('NETMON_SMTP_HOST', '')
SMTP_PORT = _env('NETMON_SMTP_PORT', 587, int)
SMTP_USER = _env('NETMON_SMTP_USER', '')
SMTP_PASSWORD = _env('NETMON_SMTP_PASSWORD', '')
SMTP_TLS = _env('NETMON_SMTP_TLS', True, _bool)
SMTP_STARTTLS = _env('NETMON_SMTP_STARTTLS', True, _bool)
EMAIL_FROM = _env('NETMON_EMAIL_FROM', '')
EMAIL_TO = _list('NETMON_EMAIL_TO')

# Enrichment
GEOIP_DB = _env('NETMON_GEOIP_DB', '')   # path to a MaxMind/DB-IP City or Country .mmdb
ASN_DB = _env('NETMON_ASN_DB', '')       # path to an ASN .mmdb
BLOCKLIST_DIR = _env('NETMON_BLOCKLIST_DIR', os.path.join(DATA_DIR, 'blocklists'))

# Friendly names for your own devices: {"aa:bb:cc:dd:ee:ff": "Laptop"}; also read from DATA_DIR/known_devices.json
KNOWN_DEVICES = {}
_kd = os.path.join(DATA_DIR, 'known_devices.json')
if os.path.exists(_kd):
    try:
        with open(_kd) as f:
            KNOWN_DEVICES.update({k.lower(): v for k, v in json.load(f).items()})
    except (OSError, ValueError):
        pass
