"""Passive OS & device fingerprinting from observed packet metadata.

Combines TCP/IP TTL & window heuristics, HTTP User-Agent strings, DNS/mDNS hostnames,
and MAC OUI vendor hints to turn ``Unknown (192.168.x.x)`` into readable device profiles.
"""
import re

_UA_OS_PATTERNS = [
    (re.compile(r'Windows NT 10\.0', re.I), 'Windows 10/11', 'workstation'),
    (re.compile(r'Windows NT 6\.[1-3]', re.I), 'Windows', 'workstation'),
    (re.compile(r'iPhone|iPad|CPU OS \d', re.I), 'iOS / iPadOS', 'mobile'),
    (re.compile(r'Android\s*([0-9.]+)?', re.I), 'Android', 'mobile'),
    (re.compile(r'Mac OS X|Macintosh', re.I), 'macOS', 'workstation'),
    (re.compile(r'CrOS', re.I), 'ChromeOS', 'workstation'),
    (re.compile(r'Ubuntu|Debian|Fedora|Arch|Linux', re.I), 'Linux', 'server'),
]

_UA_APP_PATTERNS = [
    (re.compile(r'Edg/[\d.]+'), 'Edge'),
    (re.compile(r'Chrome/[\d.]+'), 'Chrome'),
    (re.compile(r'Firefox/[\d.]+'), 'Firefox'),
    (re.compile(r'Safari/[\d.]+'), 'Safari'),
    (re.compile(r'curl/[\d.]+', re.I), 'curl'),
    (re.compile(r'python-requests|urllib|httpx', re.I), 'Python'),
    (re.compile(r'Go-http-client', re.I), 'Go'),
    (re.compile(r'Wget/', re.I), 'wget'),
]

_HOST_HINTS = [
    (re.compile(r'iphone', re.I), 'iOS', 'mobile'),
    (re.compile(r'ipad', re.I), 'iPadOS', 'mobile'),
    (re.compile(r'macbook|imac|mac-mini|macstudio', re.I), 'macOS', 'workstation'),
    (re.compile(r'galaxy|pixel|android|oneplus|xiaomi', re.I), 'Android', 'mobile'),
    (re.compile(r'desktop-|win-|windows', re.I), 'Windows', 'workstation'),
    (re.compile(r'printer|epson|canon|brother|hp-?laser|_ipp\._tcp', re.I), 'Embedded', 'printer'),
    (re.compile(r'chromecast|_googlecast|appletv|_airplay|roku|firetv', re.I), 'Smart TV', 'iot'),
    (re.compile(r'esp_|tasmota|shelly|hue|sonos|nest|ring', re.I), 'IoT Firmware', 'iot'),
    (re.compile(r'raspberrypi|ubuntu|debian|proxmox|docker|k8s|node', re.I), 'Linux', 'server'),
    (re.compile(r'router|gateway|unifi|mikrotik|pfsense|opnsense|openwrt', re.I), 'Network OS', 'network'),
]

_VENDOR_HINTS = [
    ('apple', 'Apple OS', 'workstation'),
    ('raspberry pi', 'Linux (Raspberry Pi)', 'iot'),
    ('espressif', 'ESP32 / IoT', 'iot'),
    ('ubiquiti', 'UniFi OS', 'network'),
    ('cisco', 'Cisco IOS', 'network'),
    ('mikrotik', 'RouterOS', 'network'),
    ('samsung', 'Android / Smart', 'mobile'),
    ('google', 'Android / Nest', 'mobile'),
    ('intel', 'PC / Server', 'workstation'),
    ('vmware', 'VMware Guest', 'server'),
    ('qemu', 'Linux VM', 'server'),
]


def guess_os_from_ttl(ttl, window=None):
    """Passive OS family guess from initial IPv4 TTL / IPv6 Hop Limit and TCP window."""
    if ttl is None:
        return None
    try:
        t = int(ttl)
    except (TypeError, ValueError):
        return None
    if t <= 0:
        return None
    if t <= 64:
        if window in (65535, 131072):
            return 'macOS / iOS / BSD'
        return 'Linux / Unix'
    if t <= 128:
        return 'Windows'
    if t <= 255:
        return 'Network Device / Solaris'
    return None


def parse_user_agent(ua):
    """Return (os_name, device_type, app_name) extracted from an HTTP User-Agent."""
    if not ua:
        return None, None, None
    text = str(ua)
    os_name, dev_type, app = None, None, None
    for pat, label, dtype in _UA_OS_PATTERNS:
        if pat.search(text):
            os_name, dev_type = label, dtype
            break
    for pat, label in _UA_APP_PATTERNS:
        if pat.search(text):
            app = label
            break
    return os_name, dev_type, app


def fingerprint_device(device, ttl=None, window=None, user_agent=None, hostname=None, vendor=None):
    """Enrich a device dict in-place with ``os_guess``, ``device_type``, and ``client_app``.

    Stronger signals (HTTP User-Agent, explicit hostname) take precedence over weaker TTL/vendor hints.
    """
    if not isinstance(device, dict):
        return device

    os_guess = device.get('os_guess')
    dev_type = device.get('device_type')
    client_app = device.get('client_app')
    confidence = int(device.get('_fp_conf', 0))

    # 1. Strongest signal: HTTP User-Agent (confidence 3)
    if user_agent:
        ua_os, ua_type, ua_app = parse_user_agent(user_agent)
        if ua_os and confidence < 3:
            os_guess = ua_os
            confidence = 3
        if ua_type and not dev_type:
            dev_type = ua_type
        if ua_app:
            client_app = ua_app

    # 2. Hostname / mDNS / DHCP name hints (confidence 2)
    name_src = hostname or device.get('name') or ''
    if name_src:
        for pat, label, dtype in _HOST_HINTS:
            if pat.search(str(name_src)):
                if confidence < 2:
                    os_guess = label
                    confidence = 2
                if not dev_type:
                    dev_type = dtype
                break

    # 3. MAC vendor hints (confidence 2 for type, 1 for OS)
    v_lower = str(vendor or device.get('vendor') or '').lower()
    if v_lower:
        for needle, label, dtype in _VENDOR_HINTS:
            if needle in v_lower:
                if confidence < 1:
                    os_guess = label
                    confidence = 1
                if not dev_type:
                    dev_type = dtype
                break

    # 4. Passive TCP/IP TTL + Window heuristic (confidence 1)
    if confidence < 1 and ttl is not None:
        ttl_os = guess_os_from_ttl(ttl, window)
        if ttl_os:
            os_guess = ttl_os
            confidence = 1

    if os_guess:
        device['os_guess'] = os_guess
    if dev_type:
        device['device_type'] = dev_type
    if client_app:
        device['client_app'] = client_app
    if confidence:
        device['_fp_conf'] = confidence
    return device
