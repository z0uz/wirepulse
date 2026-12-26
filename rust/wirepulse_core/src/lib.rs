//! WirePulse fast packet parsing core (MVP).
//!
//! Exposes `parse_pcap(path, limit=0)` to Python. Parses classic PCAP and PCAPNG files with
//! `pcap-file` and L2-L4 headers with `etherparse`; returns compact event dicts.
//! Python keeps its Scapy fallback for pcapng, exotic link types, and full
//! application-layer/stream reassembly parity.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::{Block, PcapNgReader};
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use serde::Serialize;

#[derive(Debug, Default, Serialize, Clone)]
pub struct BasicEvent {
    pub id: u64,
    pub ts: f64,
    pub size: usize,
    pub protocol: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_mac: String,
    pub dst_mac: String,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    pub tcp_flags: Option<String>,
    pub tcp_seq: Option<u32>,
    pub tcp_ack: Option<u32>,
    pub tcp_window: Option<u16>,
    pub ttl: Option<u8>,
    pub payload_hex: String,
    pub raw_hex: String,
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16).unwrap_or(0) as u8;
        let lo = (bytes[i + 1] as char).to_digit(16).unwrap_or(0) as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

fn mac_string(bytes: &[u8; 6]) -> String {
    format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5])
}

fn tcp_flags_from_slice(tcp: &etherparse::TcpSlice<'_>) -> String {
    let mut s = String::new();
    // Match Scapy's FlagValue ordering: F S R P A U
    if tcp.fin() { s.push('F'); }
    if tcp.syn() { s.push('S'); }
    if tcp.rst() { s.push('R'); }
    if tcp.psh() { s.push('P'); }
    if tcp.ack() { s.push('A'); }
    if tcp.urg() { s.push('U'); }
    s
}

pub fn parse_frame(id: u64, ts: f64, data: &[u8]) -> BasicEvent {
    let mut ev = BasicEvent {
        id,
        ts,
        size: data.len(),
        protocol: "OTHER".into(),
        raw_hex: hex_encode(data),
        ..Default::default()
    };
    let sliced = match SlicedPacket::from_ethernet(data) {
        Ok(s) => s,
        Err(_) => return ev,
    };

    if let Some(link) = sliced.link {
        if let etherparse::LinkSlice::Ethernet2(eth) = link {
            ev.dst_mac = mac_string(&eth.destination());
            ev.src_mac = mac_string(&eth.source());
        }
    }

    if let Some(net) = sliced.net {
        match net {
            NetSlice::Ipv4(ipv4) => {
                let h = ipv4.header();
                ev.src_ip = h.source_addr().to_string();
                ev.dst_ip = h.destination_addr().to_string();
                ev.ttl = Some(h.ttl());
                if h.protocol() == etherparse::IpNumber::UDP {
                    ev.protocol = "UDP".into();
                } else if h.protocol() == etherparse::IpNumber::TCP {
                    ev.protocol = "TCP".into();
                } else if h.protocol() == etherparse::IpNumber::ICMP {
                    ev.protocol = "ICMP".into();
                }
            }
            NetSlice::Ipv6(ipv6) => {
                let h = ipv6.header();
                ev.src_ip = h.source_addr().to_string();
                ev.dst_ip = h.destination_addr().to_string();
                ev.ttl = Some(h.hop_limit());
                if h.next_header() == etherparse::IpNumber::UDP {
                    ev.protocol = "UDP".into();
                } else if h.next_header() == etherparse::IpNumber::TCP {
                    ev.protocol = "TCP".into();
                } else if h.next_header() == etherparse::IpNumber::IPV6_ICMP {
                    ev.protocol = "ICMP".into();
                }
            }
        }
    }

    if let Some(transport) = sliced.transport {
        match transport {
            TransportSlice::Tcp(tcp) => {
                ev.sport = Some(tcp.source_port());
                ev.dport = Some(tcp.destination_port());
                ev.tcp_seq = Some(tcp.sequence_number());
                ev.tcp_ack = Some(tcp.acknowledgment_number());
                ev.tcp_window = Some(tcp.window_size());
                ev.tcp_flags = Some(tcp_flags_from_slice(&tcp));
                ev.protocol = if tcp.destination_port() == 443 || tcp.source_port() == 443 {
                    "HTTPS".into()
                } else if tcp.destination_port() == 80 || tcp.source_port() == 80 {
                    "HTTP".into()
                } else {
                    "TCP".into()
                };
                let payload = tcp.payload();
                ev.payload_hex = hex_encode(payload);
            }
            TransportSlice::Udp(udp) => {
                ev.sport = Some(udp.source_port());
                ev.dport = Some(udp.destination_port());
                ev.protocol = if udp.destination_port() == 443 || udp.source_port() == 443 {
                    "QUIC".into()
                } else if udp.destination_port() == 53 || udp.source_port() == 53 {
                    "DNS".into()
                } else {
                    "UDP".into()
                };
                let payload = udp.payload();
                ev.payload_hex = hex_encode(payload);
            }
            _ => {}
        }
    }
    ev
}

pub fn read_events(path: &str, limit: usize) -> Result<Vec<BasicEvent>, String> {
    let mut probe = File::open(path).map_err(|e| format!("open {path}: {e}"))?;
    let mut magic = [0u8; 4];
    probe.read_exact(&mut magic).map_err(|e| format!("read {path}: {e}"))?;
    drop(probe);
    if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
        return read_events_pcapng(path, limit);
    }
    let file = File::open(path).map_err(|e| format!("open {path}: {e}"))?;
    let mut reader = PcapReader::new(file).map_err(|e| format!("pcap header: {e}"))?;
    let mut out = Vec::new();
    let mut id = 0u64;
    while let Some(packet) = reader.next_packet() {
        let packet = packet.map_err(|e| format!("pcap packet: {e}"))?;
        id += 1;
        if limit > 0 && id > limit as u64 {
            break;
        }
        let ts = packet.timestamp().as_secs_f64();
        out.push(parse_frame(id, ts, packet.data()));
    }
    Ok(out)
}

fn read_events_pcapng(path: &str, limit: usize) -> Result<Vec<BasicEvent>, String> {
    let file = File::open(path).map_err(|e| format!("open {path}: {e}"))?;
    let mut reader = PcapNgReader::new(file).map_err(|e| format!("pcapng header: {e}"))?;
    let mut out = Vec::new();
    let mut id = 0u64;
    while let Some(block) = reader.next_block() {
        let (block, _state) = block.map_err(|e| format!("pcapng block: {e}"))?;
        let (ts, data) = match block {
            Block::EnhancedPacket(packet) => (packet.timestamp.as_secs_f64(), packet.data),
            Block::Packet(packet) => (packet.timestamp.as_secs_f64(), packet.data),
            Block::SimplePacket(packet) => (0.0, packet.data),
            _ => continue,
        };
        id += 1;
        if limit > 0 && id > limit as u64 {
            break;
        }
        out.push(parse_frame(id, ts, &data));
    }
    Ok(out)
}


#[derive(Debug, Default, Serialize)]
pub struct StreamFlow {
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub protocol: String,
    pub c2s_bytes: usize,
    pub s2c_bytes: usize,
    pub http_method: Option<String>,
    pub http_host: Option<String>,
    pub http_path: Option<String>,
    pub http_status: Option<String>,
    pub sni: Option<String>,
    pub c2s_preview: String,
    pub s2c_preview: String,
}

#[derive(Debug, Default)]
struct FlowState {
    a_ip: String,
    a_port: u16,
    b_ip: String,
    b_port: u16,
    c2s: Vec<(u32, Vec<u8>)>,
    s2c: Vec<(u32, Vec<u8>)>,
    isn_c2s: Option<u32>,
    isn_s2c: Option<u32>,
}

pub struct TcpReassembler {
    flows: HashMap<(String, u16, String, u16), FlowState>,
    max_flows: usize,
}

impl TcpReassembler {
    pub fn new(max_flows: usize) -> Self {
        Self { flows: HashMap::new(), max_flows: max_flows.max(1) }
    }

    pub fn feed(&mut self, ev: &BasicEvent) {
        let (Some(sport), Some(dport)) = (ev.sport, ev.dport) else { return; };
        let flags = ev.tcp_flags.as_deref().unwrap_or("");
        if flags.is_empty() { return; }
        let src = (ev.src_ip.clone(), sport);
        let dst = (ev.dst_ip.clone(), dport);
        let forward = src <= dst;
        let key = if forward {
            (src.0.clone(), src.1, dst.0.clone(), dst.1)
        } else {
            (dst.0.clone(), dst.1, src.0.clone(), src.1)
        };
        if !self.flows.contains_key(&key) && self.flows.len() >= self.max_flows {
            return;
        }
        let entry = self.flows.entry(key).or_insert_with(|| FlowState {
            a_ip: if forward { src.0.clone() } else { dst.0.clone() },
            a_port: if forward { src.1 } else { dst.1 },
            b_ip: if forward { dst.0.clone() } else { src.0.clone() },
            b_port: if forward { dst.1 } else { src.1 },
            ..Default::default()
        });
        let seq = ev.tcp_seq.unwrap_or(0);
        if flags.contains('S') && !flags.contains('A') {
            if forward { entry.isn_c2s = Some(seq.wrapping_add(1)); }
            else { entry.isn_s2c = Some(seq.wrapping_add(1)); }
        }
        let payload = hex_decode(&ev.payload_hex);
        if !payload.is_empty() {
            if forward { entry.c2s.push((seq, payload)); }
            else { entry.s2c.push((seq, payload)); }
        }
    }

    pub fn flows(&self) -> Vec<StreamFlow> {
        let mut out = Vec::new();
        for st in self.flows.values() {
            let c2s = reassemble_segments(&st.c2s, st.isn_c2s, 256 * 1024);
            let s2c = reassemble_segments(&st.s2c, st.isn_s2c, 256 * 1024);
            let (http_method, http_host, http_path) = parse_http_request(&c2s)
                .map(|(m, h, p)| (Some(m), Some(h), Some(p)))
                .unwrap_or((None, None, None));
            let http_status = parse_http_status(&s2c);
            let sni = parse_tls_sni(&c2s);
            let protocol = if sni.is_some() || c2s.starts_with(&[0x16, 0x03]) || s2c.starts_with(&[0x16, 0x03]) {
                "HTTPS".to_string()
            } else if http_method.is_some() || http_status.is_some() {
                "HTTP".to_string()
            } else {
                "TCP".to_string()
            };
            out.push(StreamFlow {
                src_ip: st.a_ip.clone(), src_port: st.a_port,
                dst_ip: st.b_ip.clone(), dst_port: st.b_port,
                protocol,
                c2s_bytes: c2s.len(), s2c_bytes: s2c.len(),
                http_method, http_host, http_path, http_status, sni,
                c2s_preview: preview(&c2s), s2c_preview: preview(&s2c),
            });
        }
        out.sort_by(|a, b| (a.src_ip.as_str(), a.src_port, a.dst_ip.as_str(), a.dst_port)
            .cmp(&(b.src_ip.as_str(), b.src_port, b.dst_ip.as_str(), b.dst_port)));
        out
    }
}

const REDACTED_PREVIEW: &str = "[REDACTED: cleartext credential material withheld]";

fn contains_sensitive_preview(data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data).to_ascii_lowercase();
    [
        "pass ", "password", "passwd", "authorization:", "proxy-authorization:",
        "cookie:", "set-cookie:", "auth login", "auth plain", "token=", "secret=",
        "api_key=", "api-key=", "bearer ", "basic ", "x-api-key:", "private_key",
        "begin private key", "client_secret", "access_token", "refresh_token",
    ].iter().any(|needle| text.contains(needle))
}

pub fn redact_event_if_sensitive(ev: &mut BasicEvent) {
    let payload = if ev.payload_hex.is_empty() {
        hex_decode(&ev.raw_hex)
    } else {
        hex_decode(&ev.payload_hex)
    };
    if contains_sensitive_preview(&payload) {
        ev.payload_hex.clear();
        ev.raw_hex.clear();
    }
}

fn preview(data: &[u8]) -> String {
    if contains_sensitive_preview(data) {
        return REDACTED_PREVIEW.to_string();
    }
    let end = data.len().min(512);
    data[..end].iter().map(|&b| {
        if b == b'\n' || b == b'\r' || b == b'\t' { b as char }
        else if (32..127).contains(&b) { b as char }
        else { '.' }
    }).collect()
}

fn reassemble_segments(segments: &[(u32, Vec<u8>)], isn: Option<u32>, cap: usize) -> Vec<u8> {
    if segments.is_empty() { return Vec::new(); }
    let base = isn.unwrap_or_else(|| segments.iter().map(|(s, _)| *s).min().unwrap_or(0));
    let mut segs: Vec<(u32, &[u8])> = segments.iter()
        .map(|(seq, data)| (seq.wrapping_sub(base), data.as_slice()))
        .collect();
    segs.sort_by_key(|(offset, _)| *offset);
    let mut out = Vec::new();
    for (offset, data) in segs {
        let offset = offset as usize;
        if offset > cap { continue; }
        if offset > out.len() {
            out.resize(offset, 0);
        }
        if out.len() >= cap { break; }
        let overlap = out.len().saturating_sub(offset);
        if overlap < data.len() {
            let take = (cap - out.len()).min(data.len() - overlap);
            out.extend_from_slice(&data[overlap..overlap + take]);
        }
    }
    out
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() { return None; }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn sanitize_http_path(path: &str) -> String {
    let Some((base, query)) = path.split_once('?') else {
        return path.to_string();
    };
    let sensitive = ["password", "passwd", "pwd", "secret", "token", "api_key", "api-key",
        "access_token", "refresh_token", "auth_token", "private_key", "client_secret",
        "session", "session_id", "authorization", "auth", "key"];
    let safe_query = query.split('&').map(|part| {
        if let Some((key, _value)) = part.split_once('=') {
            if sensitive.iter().any(|k| key.eq_ignore_ascii_case(k)) {
                return format!("{key}=[REDACTED]");
            }
        }
        part.to_string()
    }).collect::<Vec<_>>().join("&");
    format!("{base}?{safe_query}")
}

fn parse_http_request(data: &[u8]) -> Option<(String, String, String)> {
    let end = find_bytes(data, b"\r\n\r\n").unwrap_or(data.len().min(4096));
    let head = String::from_utf8_lossy(&data[..end]);
    let mut lines = head.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    if !matches!(method, "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS") {
        return None;
    }
    let mut host = String::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("host") {
                host = value.trim().to_string();
                break;
            }
        }
    }
    Some((method.to_string(), host, sanitize_http_path(path)))
}

fn parse_http_status(data: &[u8]) -> Option<String> {
    if !data.starts_with(b"HTTP/") { return None; }
    let end = data.iter().position(|&b| b == b'\n').unwrap_or(data.len().min(256));
    let line = String::from_utf8_lossy(&data[..end]);
    line.split_whitespace().nth(1).map(|s| s.to_string())
}

fn parse_tls_sni(data: &[u8]) -> Option<String> {
    if data.len() < 5 || data[0] != 22 { return None; }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let rec = &data[5..data.len().min(5 + rec_len)];
    if rec.len() < 4 || rec[0] != 1 { return None; }
    let hs_len = ((rec[1] as usize) << 16) | ((rec[2] as usize) << 8) | (rec[3] as usize);
    let hs = &rec[4..rec.len().min(4 + hs_len)];
    if hs.len() < 38 { return None; }
    let mut pos = 2 + 32; // version + random
    let sid_len = *hs.get(pos)? as usize;
    pos = pos.checked_add(1 + sid_len)?;
    if pos + 2 > hs.len() { return None; }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos = pos.checked_add(2 + cs_len)?;
    let comp_len = *hs.get(pos)? as usize;
    pos = pos.checked_add(1 + comp_len)?;
    if pos + 2 > hs.len() { return None; }
    let ext_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let end = hs.len().min(pos + ext_len);
    while pos + 4 <= end {
        let etype = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let elen = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        let eend = end.min(pos + elen);
        if etype == 0 && pos + 2 <= eend {
            let list_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
            let mut q = pos + 2;
            let qend = eend.min(q + list_len);
            while q + 3 <= qend {
                let ntype = hs[q];
                let nlen = u16::from_be_bytes([hs[q + 1], hs[q + 2]]) as usize;
                q += 3;
                if ntype == 0 && q + nlen <= qend {
                    return Some(String::from_utf8_lossy(&hs[q..q + nlen]).to_string());
                }
                q += nlen;
            }
        }
        pos = eend;
    }
    None
}

pub fn analyze_pcap_flows(path: &str, limit: usize) -> Result<Vec<StreamFlow>, String> {
    let events = read_events(path, limit)?;
    let mut reassembler = TcpReassembler::new(10000);
    for event in &events {
        reassembler.feed(event);
    }
    Ok(reassembler.flows())
}

#[cfg(target_os = "linux")]
fn compile_bpf_filter(expr: &str) -> Result<Vec<libc::sock_filter>, String> {
    use std::process::Command;
    let output = Command::new("tcpdump")
        .args(["-ddd", expr])
        .output()
        .map_err(|e| format!("compile BPF filter via tcpdump: {e}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(format!("invalid BPF filter: {}", err.trim()));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let expected: usize = lines.next().and_then(|l| l.trim().parse().ok())
        .ok_or_else(|| "tcpdump returned malformed BPF output".to_string())?;
    let mut insns = Vec::with_capacity(expected);
    for line in lines {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 4 { continue; }
        let code: u16 = parts[0].parse().map_err(|_| "bad BPF code".to_string())?;
        let jt: u8 = parts[1].parse().map_err(|_| "bad BPF jt".to_string())?;
        let jf: u8 = parts[2].parse().map_err(|_| "bad BPF jf".to_string())?;
        let k: u32 = parts[3].parse().map_err(|_| "bad BPF k".to_string())?;
        insns.push(libc::sock_filter { code, jt, jf, k });
    }
    if insns.is_empty() {
        return Err("tcpdump returned an empty BPF program".to_string());
    }
    Ok(insns)
}

#[cfg(target_os = "linux")]
pub fn capture_live_events(interface: &str, count: usize, timeout_ms: u64) -> Result<Vec<BasicEvent>, String> {
    capture_live_events_with_filter(interface, count, timeout_ms, None)
}

#[cfg(target_os = "linux")]
pub fn capture_live_events_with_filter(interface: &str, count: usize, timeout_ms: u64,
                                       bpf_filter: Option<&str>) -> Result<Vec<BasicEvent>, String> {
    use std::ffi::CString;
    use std::mem;
    use std::ptr;

    let c_iface = CString::new(interface).map_err(|_| "interface contains NUL".to_string())?;
    let ifindex = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
    if ifindex == 0 {
        return Err(format!("unknown interface: {interface}"));
    }
    let protocol = (libc::ETH_P_ALL as u16).to_be() as i32;
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, protocol) };
    if fd < 0 {
        return Err(format!("open raw capture socket: {}", std::io::Error::last_os_error()));
    }
    let mut addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    addr.sll_ifindex = ifindex as i32;
    let bind_rc = unsafe {
        libc::bind(fd, &addr as *const _ as *const libc::sockaddr,
                   mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t)
    };
    if bind_rc < 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd); }
        return Err(format!("bind capture socket: {err}"));
    }
    if let Some(expr) = bpf_filter {
        let expr = expr.trim();
        if !expr.is_empty() {
            let insns = compile_bpf_filter(expr)?;
            let prog = libc::sock_fprog {
                len: insns.len() as libc::c_ushort,
                filter: insns.as_ptr() as *mut libc::sock_filter,
            };
            let rc = unsafe {
                libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER,
                                 &prog as *const _ as *const libc::c_void,
                                 mem::size_of::<libc::sock_fprog>() as libc::socklen_t)
            };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(fd); }
                return Err(format!("attach BPF filter: {err}"));
            }
        }
    }
    if timeout_ms > 0 {
        let tv = libc::timeval {
            tv_sec: (timeout_ms / 1000) as libc::time_t,
            tv_usec: ((timeout_ms % 1000) * 1000) as libc::suseconds_t,
        };
        unsafe {
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO,
                             &tv as *const _ as *const libc::c_void,
                             mem::size_of::<libc::timeval>() as libc::socklen_t);
        }
    }
    let mut out = Vec::new();
    let mut buf = vec![0u8; 65536];
    let mut id = 0u64;
    loop {
        let n = unsafe {
            libc::recvfrom(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0,
                           ptr::null_mut(), ptr::null_mut())
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) => break, // EAGAIN == EWOULDBLOCK on Linux
                _ => {
                    unsafe { libc::close(fd); }
                    return Err(format!("capture recv failed: {err}"));
                }
            }
        }
        id += 1;
        let ts = SystemTime::now().duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64()).unwrap_or(0.0);
        out.push(parse_frame(id, ts, &buf[..n as usize]));
        if count > 0 && out.len() >= count {
            break;
        }
    }
    unsafe { libc::close(fd); }
    Ok(out)
}

#[cfg(not(target_os = "linux"))]
pub fn capture_live_events(_interface: &str, _count: usize, _timeout_ms: u64) -> Result<Vec<BasicEvent>, String> {
    Err("Rust live capture is currently supported on Linux only".to_string())
}

#[cfg(not(target_os = "linux"))]
pub fn capture_live_events_with_filter(_interface: &str, _count: usize, _timeout_ms: u64,
                                       _bpf_filter: Option<&str>) -> Result<Vec<BasicEvent>, String> {
    Err("Rust live capture is currently supported on Linux only".to_string())
}

fn event_to_py(py: Python<'_>, ev: &BasicEvent) -> PyResult<PyObject> {
    let d = PyDict::new(py);
    d.set_item("id", ev.id)?;
    d.set_item("ts", ev.ts)?;
    d.set_item("size", ev.size)?;
    d.set_item("protocol", &ev.protocol)?;
    d.set_item("src_ip", &ev.src_ip)?;
    d.set_item("dst_ip", &ev.dst_ip)?;
    d.set_item("src_mac", &ev.src_mac)?;
    d.set_item("dst_mac", &ev.dst_mac)?;
    d.set_item("sport", ev.sport)?;
    d.set_item("dport", ev.dport)?;
    d.set_item("tcp_flags", &ev.tcp_flags)?;
    d.set_item("tcp_seq", ev.tcp_seq)?;
    d.set_item("tcp_ack", ev.tcp_ack)?;
    d.set_item("tcp_window", ev.tcp_window)?;
    d.set_item("ttl", ev.ttl)?;
    d.set_item("payload_hex", &ev.payload_hex)?;
    d.set_item("raw_hex", &ev.raw_hex)?;
    Ok(d.into())
}

fn flow_to_py(py: Python<'_>, flow: &StreamFlow) -> PyResult<PyObject> {
    let d = PyDict::new(py);
    d.set_item("src_ip", &flow.src_ip)?;
    d.set_item("src_port", flow.src_port)?;
    d.set_item("dst_ip", &flow.dst_ip)?;
    d.set_item("dst_port", flow.dst_port)?;
    d.set_item("protocol", &flow.protocol)?;
    d.set_item("c2s_bytes", flow.c2s_bytes)?;
    d.set_item("s2c_bytes", flow.s2c_bytes)?;
    d.set_item("http_method", &flow.http_method)?;
    d.set_item("http_host", &flow.http_host)?;
    d.set_item("http_path", &flow.http_path)?;
    d.set_item("http_status", &flow.http_status)?;
    d.set_item("sni", &flow.sni)?;
    d.set_item("c2s_preview", &flow.c2s_preview)?;
    d.set_item("s2c_preview", &flow.s2c_preview)?;
    Ok(d.into())
}

#[pyfunction]
#[pyo3(signature = (path, limit=0))]
fn parse_pcap(py: Python<'_>, path: &str, limit: usize) -> PyResult<PyObject> {
    let events = read_events(path, limit).map_err(PyRuntimeError::new_err)?;
    let list = PyList::empty(py);
    for ev in &events {
        list.append(event_to_py(py, ev)?)?;
    }
    Ok(list.into())
}

#[pyfunction]
#[pyo3(signature = (path, limit=0))]
fn parse_pcap_flows(py: Python<'_>, path: &str, limit: usize) -> PyResult<PyObject> {
    let flows = analyze_pcap_flows(path, limit).map_err(PyRuntimeError::new_err)?;
    let list = PyList::empty(py);
    for flow in &flows {
        list.append(flow_to_py(py, flow)?)?;
    }
    Ok(list.into())
}

#[pyfunction]
#[pyo3(signature = (interface, count=0, timeout_ms=1000, bpf=None))]
fn capture_live(py: Python<'_>, interface: &str, count: usize, timeout_ms: u64, bpf: Option<String>) -> PyResult<PyObject> {
    let events = capture_live_events_with_filter(interface, count, timeout_ms, bpf.as_deref())
        .map_err(PyRuntimeError::new_err)?;
    let list = PyList::empty(py);
    for ev in &events {
        list.append(event_to_py(py, ev)?)?;
    }
    Ok(list.into())
}

#[pyfunction]
fn live_capture_available() -> bool {
    cfg!(target_os = "linux")
}

#[pyfunction]
fn backend_info() -> PyResult<PyObject> {
    Python::with_gil(|py| {
        let d = PyDict::new(py);
        d.set_item("name", "wirepulse_core")?;
        d.set_item("version", env!("CARGO_PKG_VERSION"))?;
        d.set_item("engine", "etherparse+pcap-file")?;
        Ok(d.into())
    })
}

#[pymodule]
fn wirepulse_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(parse_pcap, m)?)?;
    m.add_function(wrap_pyfunction!(parse_pcap_flows, m)?)?;
    m.add_function(wrap_pyfunction!(capture_live, m)?)?;
    m.add_function(wrap_pyfunction!(live_capture_available, m)?)?;
    m.add_function(wrap_pyfunction!(backend_info, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn demo_pcap() -> String {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../samples/demo.pcap")
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn parses_demo_pcap() {
        let events = read_events(&demo_pcap(), 0).expect("demo pcap parses");
        assert_eq!(events.len(), 104);
        assert_eq!(events[0].id, 1);
        assert_eq!(events[0].protocol, "HTTP");
        assert_eq!(events[0].src_ip, "192.168.1.10");
        assert_eq!(events[0].dst_ip, "93.184.216.34");
        assert_eq!(events[0].dport, Some(80));
        assert_eq!(events[0].tcp_flags.as_deref(), Some("S"));
        assert_eq!(events[2].tcp_flags.as_deref(), Some("PA"));
        assert!(!events[2].payload_hex.is_empty());
        assert!(!events[2].raw_hex.is_empty());
        let dns = events.iter().find(|e| e.protocol == "DNS").expect("DNS event");
        assert!(dns.sport == Some(53) || dns.dport == Some(53));
    }

    #[test]
    fn respects_packet_limit() {
        let events = read_events(&demo_pcap(), 3).expect("demo pcap parses");
        assert_eq!(events.len(), 3);
        assert_eq!(events.last().unwrap().id, 3);
    }

    #[test]
    fn malformed_frame_does_not_panic() {
        let ev = parse_frame(9, 1.25, &[0u8; 12]);
        assert_eq!(ev.id, 9);
        assert_eq!(ev.protocol, "OTHER");
        assert_eq!(ev.size, 12);
    }

    #[test]
    fn parses_pcapng_file() {
        use std::borrow::Cow;
        use pcap_file::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;
        use pcap_file::pcapng::blocks::interface_description::InterfaceDescriptionBlock;
        use pcap_file::pcapng::PcapNgWriter;
        use pcap_file::DataLink;

        let events = read_events(&demo_pcap(), 1).expect("demo pcap parses");
        let raw = hex_decode(&events[0].raw_hex);
        let path = std::env::temp_dir().join(format!("wirepulse-test-{}.pcapng", std::process::id()));
        {
            let file = File::create(&path).expect("temp pcapng");
            let mut writer = PcapNgWriter::new(file).expect("pcapng writer");
            let interface = InterfaceDescriptionBlock {
                linktype: DataLink::ETHERNET,
                snaplen: 0xFFFF,
                options: vec![],
            };
            writer.write_pcapng_block(interface).expect("interface block");
            let mut packet = EnhancedPacketBlock::default();
            packet.original_len = raw.len() as u32;
            packet.data = Cow::Borrowed(&raw);
            writer.write_pcapng_block(packet).expect("packet block");
        }
        let parsed = read_events(path.to_str().unwrap(), 0).expect("pcapng parses");
        let _ = std::fs::remove_file(&path);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].protocol, "HTTP");
        assert_eq!(parsed[0].dport, Some(80));
    }

    fn hex_decode(text: &str) -> Vec<u8> {
        super::hex_decode(text)
    }

    #[test]
    fn reassembles_out_of_order_segments() {
        let segs = vec![(7u32, b"world".to_vec()), (1u32, b"hello ".to_vec())];
        assert_eq!(reassemble_segments(&segs, Some(1), 100), b"hello world");
    }

    #[test]
    fn parses_http_and_flows_from_demo() {
        let req = b"GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let (method, host, path) = parse_http_request(req).expect("http request");
        assert_eq!(method, "GET");
        assert_eq!(host, "example.com");
        assert_eq!(path, "/x");
        assert_eq!(parse_http_status(b"HTTP/1.1 200 OK\r\n").as_deref(), Some("200"));
        let flows = analyze_pcap_flows(&demo_pcap(), 0).expect("demo flows");
        assert!(!flows.is_empty());
        assert!(flows.iter().any(|f| f.http_host.as_deref() == Some("example.com")
            || f.http_path.is_some() || f.sni.is_some()));
    }

    #[test]
    fn live_capture_rejects_unknown_interface() {
        assert!(capture_live_events("__wirepulse_no_such_iface__", 1, 10).is_err());
    }

    #[test]
    fn compiles_bpf_filter_when_tcpdump_is_available() {
        if std::process::Command::new("tcpdump").arg("--version").output().is_err() {
            return;
        }
        let insns = compile_bpf_filter("tcp port 80").expect("compile BPF");
        assert!(!insns.is_empty());
        assert!(compile_bpf_filter("not a valid filter syntax ((").is_err());
    }

    #[test]
    fn redacts_cleartext_secrets_from_previews_and_events() {
        assert_eq!(preview(b"USER ftpuser\r\nPASS supersecret\r\n"), REDACTED_PREVIEW);
        assert_eq!(preview(b"GET / HTTP/1.1\r\nHost: ok\r\n\r\n"), "GET / HTTP/1.1\r\nHost: ok\r\n\r\n");
        let (_m, _h, path) = parse_http_request(b"GET /x?user=bob&password=hunter2&x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap();
        assert_eq!(path, "/x?user=bob&password=[REDACTED]&x=1");
        assert!(!path.contains("hunter2"));
        let mut ev = parse_frame(1, 0.0, b"GET / HTTP/1.1\r\nAuthorization: Bearer secret\r\n\r\n");
        redact_event_if_sensitive(&mut ev);
        assert!(ev.payload_hex.is_empty() && ev.raw_hex.is_empty());
        let mut benign = BasicEvent { payload_hex: hex_encode(b"GET /"), raw_hex: hex_encode(b"frame"), ..Default::default() };
        redact_event_if_sensitive(&mut benign);
        assert!(!benign.payload_hex.is_empty() && !benign.raw_hex.is_empty());
    }

    #[test]
    fn extracts_tls_sni_from_client_hello() {
        let host = b"example.com";
        let mut hs = vec![0x03, 0x03];
        hs.extend_from_slice(&[0u8; 32]); // random
        hs.push(0); // session id len
        hs.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]); // cipher suites
        hs.extend_from_slice(&[0x01, 0x00]); // compression methods
        let list_len = (1 + 2 + host.len()) as u16;
        let ext_data_len = (2 + list_len) as u16;
        hs.extend_from_slice(&(4 + ext_data_len).to_be_bytes()); // extensions total length
        hs.extend_from_slice(&[0x00, 0x00]); // server_name extension
        hs.extend_from_slice(&ext_data_len.to_be_bytes());
        hs.extend_from_slice(&list_len.to_be_bytes());
        hs.push(0); // host_name type
        hs.extend_from_slice(&(host.len() as u16).to_be_bytes());
        hs.extend_from_slice(host);
        let mut hs_hdr = vec![0x01];
        hs_hdr.extend_from_slice(&(hs.len() as u32).to_be_bytes()[1..]);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&((hs_hdr.len() + hs.len()) as u16).to_be_bytes());
        record.extend_from_slice(&hs_hdr);
        record.extend_from_slice(&hs);
        assert_eq!(parse_tls_sni(&record).as_deref(), Some("example.com"));
    }
}
