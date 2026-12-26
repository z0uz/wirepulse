"""Non-blocking cached reverse DNS"""
import socket
import threading

from netmon.state import monitor_data


_rdns_cache = {}
_rdns_pending = set()
_rdns_pool = None
_rdns_lock = threading.Lock()


def _rdns_worker(ip):
    try:
        name = socket.gethostbyaddr(ip)[0]
    except Exception:
        name = None
    with _rdns_lock:
        _rdns_cache[ip] = name
        _rdns_pending.discard(ip)
    if name:
        with monitor_data['lock']:
            dev = monitor_data['devices'].get(ip)
            if dev and str(dev.get('name', '')).startswith('Unknown'):
                dev['name'] = name


def reverse_dns(ip):
    """Non-blocking cached reverse lookup: resolves in the background so capture never waits on DNS"""
    global _rdns_pool
    with _rdns_lock:
        if ip in _rdns_cache:
            name = _rdns_cache[ip]
            if name is None:
                raise socket.herror(ip)
            return name
        if ip not in _rdns_pending and len(_rdns_pending) < 256:
            if _rdns_pool is None:
                from concurrent.futures import ThreadPoolExecutor
                _rdns_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix='rdns')
            if len(_rdns_cache) > 20000:
                _rdns_cache.clear()
            _rdns_pending.add(ip)
            pool = _rdns_pool
        else:
            pool = None
    if pool is not None:
        pool.submit(_rdns_worker, ip)
    raise socket.herror(ip)


# Initialize AI analyzer
