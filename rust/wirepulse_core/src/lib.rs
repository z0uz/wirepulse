//! WirePulse fast packet parsing core (MVP).
//!
//! Exposes `parse_pcap(path, limit=0)` to Python. Parses classic PCAP and PCAPNG files with
//! `pcap-file` and L2-L4 headers with `etherparse`; returns compact event dicts.
//! Python keeps its Scapy fallback for pcapng, exotic link types, and full
//! application-layer/stream reassembly parity.

use std::fs::File;
use std::io::Read;

use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::{Block, PcapNgReader};
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};

#[derive(Debug, Default)]
struct BasicEvent {
    id: u64,
    ts: f64,
    size: usize,
    protocol: String,
    src_ip: String,
    dst_ip: String,
    src_mac: String,
    dst_mac: String,
    sport: Option<u16>,
    dport: Option<u16>,
    tcp_flags: Option<String>,
    tcp_seq: Option<u32>,
    tcp_ack: Option<u32>,
    tcp_window: Option<u16>,
    ttl: Option<u8>,
    payload_hex: String,
    raw_hex: String,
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

fn parse_frame(id: u64, ts: f64, data: &[u8]) -> BasicEvent {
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

fn read_events(path: &str, limit: usize) -> Result<Vec<BasicEvent>, String> {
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

#[pyfunction]
#[pyo3(signature = (path, limit=0))]
fn parse_pcap(py: Python<'_>, path: &str, limit: usize) -> PyResult<PyObject> {
    let events = read_events(path, limit).map_err(PyRuntimeError::new_err)?;
    let list = PyList::empty(py);
    for ev in events {
        let d = PyDict::new(py);
        d.set_item("id", ev.id)?;
        d.set_item("ts", ev.ts)?;
        d.set_item("size", ev.size)?;
        d.set_item("protocol", ev.protocol)?;
        d.set_item("src_ip", ev.src_ip)?;
        d.set_item("dst_ip", ev.dst_ip)?;
        d.set_item("src_mac", ev.src_mac)?;
        d.set_item("dst_mac", ev.dst_mac)?;
        d.set_item("sport", ev.sport)?;
        d.set_item("dport", ev.dport)?;
        d.set_item("tcp_flags", ev.tcp_flags)?;
        d.set_item("tcp_seq", ev.tcp_seq)?;
        d.set_item("tcp_ack", ev.tcp_ack)?;
        d.set_item("tcp_window", ev.tcp_window)?;
        d.set_item("ttl", ev.ttl)?;
        d.set_item("payload_hex", ev.payload_hex)?;
        d.set_item("raw_hex", ev.raw_hex)?;
        list.append(d)?;
    }
    Ok(list.into())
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
        let bytes = text.as_bytes();
        (0..bytes.len()).step_by(2).map(|i| {
            let hi = (bytes[i] as char).to_digit(16).unwrap() as u8;
            let lo = (bytes[i + 1] as char).to_digit(16).unwrap() as u8;
            (hi << 4) | lo
        }).collect()
    }
}
