"""Tests for round-4 hardening: async attribution, LLM limits, shared OIDC state, eBPF runner, feeds, anchors."""
import json
import threading
import time

import pytest

from conftest import oidc_jwks, sign_oidc_token
from netmon import audit_log, ebpf_probe, llm, oidc, proc_attrib, threat_feeds, workbench


def test_proc_attribution_worker_is_async():
    class FakeAttributor:
        def lookup(self, proto, src_ip, sport, dst_ip, dport):
            assert proto == 'TCP'
            return {'pid': 4242, 'name': 'curl'}

    worker = proc_attrib.AttributionWorker(attributor=FakeAttributor(), max_queue=4)
    pkt = {}
    try:
        assert worker.submit(pkt, 'TCP', '10.0.0.1', 12345, '10.0.0.2', 80)
        for _ in range(100):
            if pkt.get('process'):
                break
            time.sleep(0.01)
        assert pkt['process']['pid'] == 4242
    finally:
        worker.stop()


def test_llm_semaphore_limits_concurrent_calls(monkeypatch):
    monkeypatch.setattr(llm, 'LLM_SEM', threading.BoundedSemaphore(1))
    client = llm.LLMClient(provider='openai', model='test-model', base_url='http://localhost', api_key='x')
    active = 0
    max_active = 0
    lock = threading.Lock()

    def fake_openai(_messages, _temperature, _max_tokens):
        nonlocal active, max_active
        with lock:
            active += 1
            max_active = max(max_active, active)
        time.sleep(0.08)
        with lock:
            active -= 1
        return 'ok'

    monkeypatch.setattr(client, '_openai', fake_openai)
    results = []
    threads = [threading.Thread(target=lambda: results.append(client.chat([{'role': 'user', 'content': 'hi'}])))
               for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=3)
    assert results == ['ok', 'ok']
    assert max_active == 1


def test_oidc_pending_state_is_shared_across_clients(tmp_path, monkeypatch):
    monkeypatch.setenv('NETMON_OIDC_ISSUER', 'https://idp.example')
    monkeypatch.setenv('NETMON_OIDC_CLIENT_ID', 'shared-client')
    monkeypatch.delenv('NETMON_OIDC_ADMIN_GROUP', raising=False)
    state_path = str(tmp_path / 'oidc_pending.json')
    doc = {
        'authorization_endpoint': 'https://idp.example/auth',
        'token_endpoint': 'https://idp.example/token',
        'jwks_uri': 'https://idp.example/jwks',
    }
    jwks = oidc_jwks()
    def fetch(url):
        return jwks if url == doc['jwks_uri'] else doc

    client1 = oidc.OIDCClient(state_path=state_path)
    client2 = oidc.OIDCClient(state_path=state_path)
    _url, state = client1.start_login('https://app.example/callback', fetcher=fetch)
    nonce = client1._pending[state]['nonce']
    assert (tmp_path / 'oidc_pending.json').exists()

    token = sign_oidc_token({
        'iss': 'https://idp.example', 'aud': 'shared-client', 'sub': 'subject-9',
        'nonce': nonce, 'exp': int(time.time()) + 300,
    })
    info = client2.complete_login('code', state, fetcher=fetch,
                                  token_exchanger=lambda ep, form: {'id_token': token})
    assert info['subject'] == 'subject-9' and info['role'] == 'viewer'

    # State is single-use even across separate client instances.
    with pytest.raises(ValueError, match='invalid or expired'):
        client2.complete_login('code', state, fetcher=fetch,
                               token_exchanger=lambda ep, form: {'id_token': token})


def test_ebpf_tls_uprobe_runner_with_fake_bpftrace(tmp_path, monkeypatch):
    libssl = tmp_path / 'libssl.so.3'
    libssl.write_bytes(b'fake')
    monkeypatch.setattr(ebpf_probe, 'detect_ebpf_capabilities', lambda: {
        'bpftrace': '/usr/bin/bpftrace', 'libssl_candidates': [str(libssl)],
    })

    class FakeProc:
        def __init__(self):
            self.pid = 1234
            self.stdout = iter(['TLS_WRITE pid=42 comm=curl len=10 preview=GET / HTTP/1.1\n'])
            self._poll = None
            self.terminated = False

        def poll(self):
            return self._poll

        def terminate(self):
            self.terminated = True
            self._poll = 0

        def wait(self, timeout=None):
            return 0

        def kill(self):
            self._poll = -9

    proc = FakeProc()
    monkeypatch.setattr(ebpf_probe.subprocess, 'Popen', lambda *a, **k: proc)
    events = []
    runner = ebpf_probe.TlsUprobeRunner(libssl_path=str(libssl), bpftrace='/usr/bin/bpftrace')
    assert runner.build_command()[0] == '/usr/bin/bpftrace'
    pid = runner.start(on_event=events.append)
    for _ in range(100):
        if events:
            break
        time.sleep(0.01)
    runner.stop()
    assert pid == 1234
    assert events and events[0]['process'] == 'curl' and events[0]['direction'] == 'outbound'
    assert proc.terminated


def test_optional_threatfox_and_cisa_kev_feeds(tmp_path):
    tf_json = json.dumps({'data': [
        {'ioc': '198.51.100.77:443', 'ioc_type': 'ip:port', 'malware': 'TestMal'},
        {'ioc': 'bad.example', 'ioc_type': 'domain', 'malware': 'TestMal'},
        {'ioc': 'https://evil.example/path', 'ioc_type': 'url', 'malware': 'TestMal'},
    ]})
    kev_json = json.dumps({'vulnerabilities': [{
        'cveID': 'CVE-2024-1234', 'vendorProject': 'Acme', 'product': 'Widget',
        'vulnerabilityName': 'Bad Widget', 'dateAdded': '2024-01-01',
        'knownRansomwareCampaignUse': 'Known',
    }]})
    feeds = {
        'threatfox': threat_feeds.OPTIONAL_FEEDS['threatfox'],
        'cisa_kev': threat_feeds.OPTIONAL_FEEDS['cisa_kev'],
    }
    fake = {
        feeds['threatfox']['url']: tf_json,
        feeds['cisa_kev']['url']: kev_json,
    }
    cache = str(tmp_path / 'feeds.json')
    mgr = threat_feeds.ThreatIntelManager(cache_path=cache, feeds=feeds)
    st = mgr.refresh(fetcher=lambda url: fake[url])
    assert mgr.match_ip('198.51.100.77')['feed'] == 'threatfox'
    assert mgr.match_domain('evil.example')['feed'] == 'threatfox'
    assert mgr.match_cve('cve-2024-1234')['vendor'] == 'Acme'
    assert st['counts']['cves'] == 1
    reloaded = threat_feeds.ThreatIntelManager(cache_path=cache, feeds=feeds)
    assert reloaded.match_cve('CVE-2024-1234') is not None


def test_audit_external_anchor_detects_recomputed_chain(tmp_path):
    db_path = str(tmp_path / 'audit.db')
    anchor_path = str(tmp_path / 'audit.anchor.json')
    alog = audit_log.AuditLog(path=db_path, anchor_path=anchor_path)
    try:
        e1 = alog.record('login', 'admin', {'ok': True})
        e2 = alog.record('respond.block', '198.51.100.1', {'mode': 'record'})
        assert alog.verify_chain()['valid'] is True
        # Simulate a DB writer tampering with an old row and recomputing the full chain.
        alog.db.execute('UPDATE audit_log SET detail = ? WHERE id = ?', ('tampered', e1['id']))
        rows = alog.db.execute(
            'SELECT id, ts, actor, role, action, target, detail, remote_ip FROM audit_log ORDER BY id'
        ).fetchall()
        prev = audit_log.GENESIS_HASH
        for rid, ts, actor, role, action, target, detail, remote_ip in rows:
            entry_hash = audit_log._compute_hash(ts, actor, role, action, target, detail, remote_ip, prev)
            alog.db.execute('UPDATE audit_log SET prev_hash = ?, entry_hash = ? WHERE id = ?',
                            (prev, entry_hash, rid))
            prev = entry_hash
        alog.db.commit()
        check = alog.verify_chain()
        assert check['valid'] is False and check['broken_id'] == e2['id']
    finally:
        alog.close()


def test_workbench_open_semaphore_present():
    assert isinstance(workbench.WORKBENCH_OPEN_SEM, threading.BoundedSemaphore)
    assert workbench.MAX_WORKBENCH_CONCURRENT_OPENS >= 1


def test_audit_default_anchor_is_sibling_file(tmp_path):
    db_path = str(tmp_path / 'audit.db')
    alog = audit_log.AuditLog(path=db_path)
    try:
        alog.record('login', 'admin', {'ok': True})
        assert (tmp_path / 'audit.db.anchor.json').exists()
        assert alog.verify_chain()['valid'] is True
    finally:
        alog.close()
