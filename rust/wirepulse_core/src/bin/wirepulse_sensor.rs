//! Lightweight WirePulse sensor / Rust parser CLI.
//!
//! Examples:
//!   wirepulse-sensor --version
//!   wirepulse-sensor --analyze-pcap samples/demo.pcap
//!   sudo wirepulse-sensor --interface eth0 --count 100

use std::env;
use std::process;

use wirepulse_core::{analyze_pcap_flows, capture_live_events_with_filter, redact_event_if_sensitive};

fn sanitized_event(ev: &wirepulse_core::BasicEvent) -> wirepulse_core::BasicEvent {
    let mut out = ev.clone();
    redact_event_if_sensitive(&mut out);
    out
}

fn usage() -> ! {
    eprintln!(
        "wirepulse-sensor {}\n\
         Usage:\n\
           wirepulse-sensor --version\n\
           wirepulse-sensor --analyze-pcap FILE [--limit N]\n\
           wirepulse-sensor --interface IFACE [--count N] [--timeout-ms MS] [--bpf FILTER]\n\n\
         Live capture requires Linux CAP_NET_RAW/root and emits JSON Lines packet events.\n\
         --analyze-pcap emits JSON Lines reassembled TCP flow metadata (HTTP/TLS SNI).",
        env!("CARGO_PKG_VERSION")
    );
    process::exit(2);
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        usage();
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("wirepulse-sensor {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let mut interface: Option<String> = None;
    let mut analyze: Option<String> = None;
    let mut count: usize = 0;
    let mut limit: usize = 0;
    let mut timeout_ms: u64 = 1000;
    let mut bpf: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--interface" | "-i" => {
                i += 1;
                interface = args.get(i).cloned();
            }
            "--analyze-pcap" => {
                i += 1;
                analyze = args.get(i).cloned();
            }
            "--count" | "-c" => {
                i += 1;
                count = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(0);
            }
            "--limit" => {
                i += 1;
                limit = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(0);
            }
            "--timeout-ms" => {
                i += 1;
                timeout_ms = args.get(i).and_then(|v| v.parse().ok()).unwrap_or(1000);
            }
            "--bpf" => {
                i += 1;
                bpf = args.get(i).cloned();
            }
            other => {
                eprintln!("unknown argument: {other}");
                usage();
            }
        }
        i += 1;
    }

    if let Some(path) = analyze {
        match analyze_pcap_flows(&path, limit) {
            Ok(flows) => {
                for flow in flows {
                    println!("{}", serde_json::to_string(&flow).unwrap_or_else(|_| "{}".into()));
                }
            }
            Err(err) => {
                eprintln!("wirepulse-sensor: {err}");
                process::exit(1);
            }
        }
        return;
    }

    let interface = interface.unwrap_or_else(|| {
        eprintln!("wirepulse-sensor: --interface is required for live capture");
        usage();
    });
    if !cfg!(target_os = "linux") {
        eprintln!("wirepulse-sensor: live capture is supported on Linux only");
        process::exit(1);
    }
    if count > 0 {
        match capture_live_events_with_filter(&interface, count, timeout_ms, bpf.as_deref()) {
            Ok(events) => {
                for ev in events {
                    println!("{}", serde_json::to_string(&sanitized_event(&ev)).unwrap_or_else(|_| "{}".into()));
                }
            }
            Err(err) => {
                eprintln!("wirepulse-sensor: {err}");
                process::exit(1);
            }
        }
        return;
    }
    loop {
        match capture_live_events_with_filter(&interface, 0, timeout_ms, bpf.as_deref()) {
            Ok(events) => {
                for ev in events {
                    println!("{}", serde_json::to_string(&sanitized_event(&ev)).unwrap_or_else(|_| "{}".into()));
                }
            }
            Err(err) => {
                eprintln!("wirepulse-sensor: {err}");
                process::exit(1);
            }
        }
    }
}
