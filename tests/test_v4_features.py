"""Tests for v4 features: Process & Container Attribution (#1) and PCAP Diff & Time-Travel Scrubber (#3)."""

import os
from pathlib import Path

from scapy.all import IP, TCP, UDP, DNS, DNSQR, Ether, wrpcap

from netmon import display_filter, pcap_diff, proc_attrib, web, workbench
from netmon.state import monitor_data


# ------------------------------------------------------------------ #1 Process & Container Attribution
def test_parse_proc_hex_addr_ipv4_and_ipv6():
    # 127.0.0.1:8080 -> 0100007F:1F90
    ip, port = proc_attrib.parse_proc_hex_addr('0100007F:1F90')
    assert ip == '127.0.0.1'
    assert port == 8080

    # ::1:443
    ip6, port6 = proc_attrib.parse_proc_hex_addr('00000000000000000000000001000000:01BB')
    assert ip6 == '::1'
    assert port6 == 443


def test_parse_cgroup_container_runtimes():
    assert proc_attrib.parse_cgroup_container(
        '0::/system.slice/docker-abcdef1234567890abcdef1234567890.scope'
    ) == ('docker', 'abcdef123456')
    assert proc_attrib.parse_cgroup_container(
        '0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-0123456789abcdef0123456789abcdef.scope'
    ) == ('containerd', '0123456789ab')
    assert proc_attrib.parse_cgroup_container(
        '0::/user.slice/user-1000.slice/libpod-deadbeef1234567890.scope'
    ) == ('podman', 'deadbeef1234')
    assert proc_attrib.parse_cgroup_container('0::/user.slice/session-1.scope') == (None, None)


def test_process_attributor_synthetic_proc(tmp_path: Path):
    proc_root = tmp_path / 'proc'
    (proc_root / 'net').mkdir(parents=True)
    # Local 10.0.0.5:50000 (0500000A:C350) -> Remote 93.184.216.34:443 (22D8B85D:01BB), inode 998877
    (proc_root / 'net' / 'tcp').write_text(
        '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n'
        '   0: 0500000A:C350 22D8B85D:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 998877 1 0\n'
    )
    pid_dir = proc_root / '4321'
    (pid_dir / 'fd').mkdir(parents=True)
    (pid_dir / 'comm').write_text('curl\n')
    (pid_dir / 'cmdline').write_bytes(b'curl\x00https://example.com\x00')
    (pid_dir / 'status').write_text('Name:\tcurl\nUid:\t0\t0\t0\t0\n')
    (pid_dir / 'cgroup').write_text('0::/system.slice/docker-aabbccddeeff001122334455.scope\n')
    os.symlink('socket:[998877]', pid_dir / 'fd' / '3')

    attr = proc_attrib.ProcessAttributor(refresh_interval=0.1, proc_root=str(proc_root))
    assert attr.available is True
    # Forward and reverse directions both resolve to curl in docker container
    hit = attr.lookup('TCP', '10.0.0.5', 50000, '93.184.216.34', 443)
    assert hit is not None
    assert hit['pid'] == 4321
    assert hit['name'] == 'curl'
    assert hit['container_runtime'] == 'docker'
    assert hit['container_id'] == 'aabbccddeeff'

    rev = attr.lookup('TCP', '93.184.216.34', 443, '10.0.0.5', 50000)
    assert rev is not None and rev['pid'] == 4321


def test_process_display_filter_and_summary():
    pkts = [
        {'id': 1, 'size': 120, 'protocol': 'HTTPS', 'src_ip': '10.0.0.5', 'dst_ip': '1.1.1.1',
         'details': {'sport': 50000, 'dport': 443},
         'process': {'pid': 101, 'name': 'curl', 'user': 'root', 'cmdline': 'curl https://1.1.1.1',
                     'container_id': 'aabbccddeeff', 'container_runtime': 'docker'}},
        {'id': 2, 'size': 80, 'protocol': 'DNS', 'src_ip': '10.0.0.5', 'dst_ip': '8.8.8.8',
         'details': {'sport': 53000, 'dport': 53},
         'process': {'pid': 202, 'name': 'python3', 'user': 'ubuntu', 'cmdline': 'python3 app.py',
                     'container_id': None, 'container_runtime': None}},
    ]
    matched, engine = display_filter.filter_packets(pkts, {}, 'process.name == "curl"')
    assert engine == 'python'
    assert [p['id'] for p in matched] == [1]

    matched_ctr, _ = display_filter.filter_packets(pkts, {}, 'process.container == "aabbccddeeff"')
    assert [p['id'] for p in matched_ctr] == [1]

    summary = proc_attrib.summarize_processes(pkts)
    assert summary['attributed_packets'] == 2
    assert summary['containers'] == 1
    assert summary['processes'][0]['name'] == 'curl'


# ------------------------------------------------------------------ #3 PCAP Diff & Time-Travel Scrubber
def test_compare_captures_detects_deltas():
    left = [
        {'id': 1, 'ts': 1000.0, 'size': 100, 'protocol': 'DNS', 'src_ip': '10.0.0.1', 'dst_ip': '8.8.8.8',
         'details': {'dport': 53}, 'dns_info': {'query': 'old.example.com'}},
        {'id': 2, 'ts': 1001.0, 'size': 200, 'protocol': 'HTTP', 'src_ip': '10.0.0.1', 'dst_ip': '93.184.216.34',
         'details': {'dport': 80}, 'http_info': {'host': 'example.com'}},
    ]
    right = [
        {'id': 1, 'ts': 2000.0, 'size': 200, 'protocol': 'HTTP', 'src_ip': '10.0.0.1', 'dst_ip': '93.184.216.34',
         'details': {'dport': 80}, 'http_info': {'host': 'example.com'}},
        {'id': 2, 'ts': 2005.0, 'size': 450, 'protocol': 'HTTPS', 'src_ip': '10.0.0.1', 'dst_ip': '198.51.100.77',
         'details': {'dport': 443}, 'frame_redacted': True},
        {'id': 3, 'ts': 2006.0, 'size': 90, 'protocol': 'DNS', 'src_ip': '10.0.0.1', 'dst_ip': '8.8.8.8',
         'details': {'dport': 53}, 'dns_info': {'query': 'new-c2.example.net'}},
    ]
    diff = pcap_diff.compare_captures(left, right, 'before.pcap', 'after.pcap')
    assert diff['delta']['packets'] == 1
    assert diff['delta']['redacted_packets'] == 1
    assert [h['ip'] for h in diff['added_hosts']] == ['198.51.100.77']
    assert diff['added_domains'] == ['new-c2.example.net']
    assert diff['removed_domains'] == ['old.example.com']
    assert any(f['dst'] == '198.51.100.77' and f['dport'] == 443 for f in diff['added_flows'])


def test_timeline_buckets_and_time_filter():
    pkts = [
        {'id': i + 1, 'ts': 1700000000.0 + i * 2.0, 'size': 64, 'protocol': 'TCP',
         'details': {'flags': 'R' if i == 5 else 'PA'}}
        for i in range(10)
    ]
    tl = pcap_diff.build_timeline_buckets(pkts, buckets=5)
    assert tl['total_packets'] == 10
    assert len(tl['buckets']) == 5
    assert sum(b['packets'] for b in tl['buckets']) == 10
    assert sum(b['errors'] for b in tl['buckets']) == 1

    b0 = tl['buckets'][0]
    sliced = pcap_diff.filter_packets_by_time(pkts, ts_from=b0['start'], ts_to=b0['end'])
    assert len(sliced) == b0['packets']


def test_v4_api_endpoints(tmp_path: Path):
    # Create two tiny PCAPs for diffing
    p1 = tmp_path / 'a.pcap'
    p2 = tmp_path / 'b.pcap'
    wrpcap(str(p1), [Ether() / IP(src='10.0.0.1', dst='8.8.8.8') / UDP(sport=53000, dport=53) / DNS(rd=1, qd=DNSQR(qname='alpha.test'))])
    wrpcap(str(p2), [
        Ether() / IP(src='10.0.0.1', dst='8.8.8.8') / UDP(sport=53000, dport=53) / DNS(rd=1, qd=DNSQR(qname='beta.test')),
        Ether() / IP(src='10.0.0.1', dst='198.51.100.9') / TCP(sport=44444, dport=443, flags='S'),
    ])
    s1 = workbench.workbench_manager.open_file('a.pcap', str(p1))
    s2 = workbench.workbench_manager.open_file('b.pcap', str(p2))

    web.AUTH['password'] = None
    web.AUTH['password_hash'] = None
    client = web.app.test_client()

    try:
        # /api/processes
        r_proc = client.get('/api/processes')
        assert r_proc.status_code == 200
        assert 'processes' in r_proc.get_json()

        # /api/timeline (workbench session)
        r_tl = client.get(f'/api/timeline?session_id={s2.id}&buckets=4')
        assert r_tl.status_code == 200
        assert r_tl.get_json()['total_packets'] == 2

        # /api/workbench/diff
        r_diff = client.post('/api/workbench/diff', json={'left': s1.id, 'right': s2.id})
        assert r_diff.status_code == 200
        body = r_diff.get_json()
        assert body['delta']['packets'] == 1
        assert [h['ip'] for h in body['added_hosts']] == ['198.51.100.9']

        # Missing right returns 400
        assert client.post('/api/workbench/diff', json={'left': 'live'}).status_code == 400

        # ts_from / ts_to on /api/packets/search
        with monitor_data['lock']:
            orig = list(monitor_data['packets'])
            monitor_data['packets'].clear()
            monitor_data['packets'].extend([
                {'id': 901, 'ts': 1700000100.0, 'size': 60, 'protocol': 'TCP', 'src_ip': '10.0.0.1', 'dst_ip': '10.0.0.2', 'details': {}},
                {'id': 902, 'ts': 1700000200.0, 'size': 60, 'protocol': 'TCP', 'src_ip': '10.0.0.1', 'dst_ip': '10.0.0.2', 'details': {}},
            ])
        try:
            r_ts = client.get('/api/packets/search?ts_from=1700000150&ts_to=1700000250')
            assert r_ts.status_code == 200
            assert [p['id'] for p in r_ts.get_json()['packets']] == [902]
        finally:
            with monitor_data['lock']:
                monitor_data['packets'].clear()
                monitor_data['packets'].extend(orig)
    finally:
        workbench.workbench_manager.delete(s1.id)
        workbench.workbench_manager.delete(s2.id)
