"""Command line entry point"""
import logging
import os
import signal
import sys
from logging.handlers import RotatingFileHandler
from threading import Thread


def _preload_config():
    """Pick up --config FILE from argv before netmon.config computes its constants."""
    args = sys.argv[1:]
    for i, arg in enumerate(args):
        if arg == '--config' and i + 1 < len(args):
            os.environ['NETMON_CONFIG'] = args[i + 1]
            break
        if arg.startswith('--config='):
            os.environ['NETMON_CONFIG'] = arg.split('=', 1)[1]
            break


_preload_config()

from netmon import __version__, capture, config, pcap_analyzer, store  # noqa: E402
from netmon.capture import ARPScanner, AdvancedPacketMonitor  # noqa: E402
from netmon.web import AUTH, app, configure_auth  # noqa: E402


def setup_logging(level='INFO'):
    os.makedirs(config.DATA_DIR, exist_ok=True)
    handlers = [logging.StreamHandler()]
    try:
        handlers.append(RotatingFileHandler(os.path.join(config.DATA_DIR, 'netmon.log'), maxBytes=5_000_000, backupCount=3))
    except OSError:
        pass
    logging.basicConfig(level=getattr(logging, str(level).upper(), logging.INFO), handlers=handlers,
                        format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    logging.getLogger('werkzeug').setLevel(logging.WARNING)


def start_monitor(interface=None, replay=None, write=None, bpf=None, rules=None, capture_backend=None):
    """Start packet monitor and ARP scanner in background"""
    backend = (capture_backend or os.environ.get('NETMON_CAPTURE_BACKEND', 'scapy') or 'scapy').strip().lower()
    capture.capture_state['backend'] = backend
    store.start()
    if str(os.environ.get('NETMON_THREAT_FEEDS', '')).strip().lower() in ('1', 'true', 'yes', 'on'):
        try:
            from netmon import threat_feeds
            threat_feeds.get_manager().start_background_sync()
        except Exception as exc:  # background sync is optional
            logging.getLogger('netmon.cli').warning('Threat feed background sync failed to start: %s', exc)
    monitor = AdvancedPacketMonitor(interface=interface, bpf=bpf, rule_paths=rules)
    if write:
        from scapy.utils import PcapWriter
        monitor.packet_writer = PcapWriter(write, append=True, sync=True)
        print(f"[+] Saving captured packets to {write}")
    if replay:
        Thread(target=monitor.replay_file, args=(replay,), daemon=True).start()
        return monitor

    if backend == 'dumpcap':
        from netmon.ring_capture import DumpcapLiveCapture, DumpcapRunner
        if not interface:
            raise SystemExit('--capture-backend dumpcap requires --interface')
        if not DumpcapRunner.available():
            raise SystemExit('dumpcap is not installed (install wireshark-common or use --capture-backend scapy)')
        out_dir = os.path.join(config.DATA_DIR, 'dumpcap')
        runner = DumpcapLiveCapture(interface, out_dir, bpf=bpf or '', on_packet=monitor.process_packet)
        runner.start()
        monitor.dumpcap_capture = runner
        print(f"[+] Capture backend: dumpcap (ring files in {out_dir})")
        return monitor

    # Start ARP Scanner
    scanner = ARPScanner(interface)
    scanner.start()

    # Start Packet Monitor
    capture_thread = Thread(target=monitor.start, daemon=True)
    capture_thread.start()
    return monitor


def _shutdown_runtime():
    monitor = capture.get_active_monitor()
    writer = getattr(monitor, 'packet_writer', None)
    if writer is not None:
        try:
            writer.close()
        except Exception:
            pass
    dumpcap_capture = getattr(monitor, 'dumpcap_capture', None)
    if dumpcap_capture is not None:
        try:
            dumpcap_capture.stop()
        except Exception:
            pass
    store.shutdown()
    try:
        from netmon import threat_feeds
        threat_feeds.get_manager().stop()
    except Exception:
        pass


def serve(host, port, tls_cert='', tls_key='', server='auto'):
    """Run the dashboard using Waitress (production), or Werkzeug when TLS is enabled."""
    def _on_term(signum, frame):
        raise KeyboardInterrupt

    try:
        old_term = signal.signal(signal.SIGTERM, _on_term)
    except (ValueError, OSError, AttributeError):
        old_term = None
    try:
        if tls_cert and tls_key:
            from werkzeug.serving import make_server
            print(f"[+] Serving with TLS (certificate: {tls_cert})")
            srv = make_server(host, port, app, threaded=True, ssl_context=(tls_cert, tls_key))
            try:
                srv.serve_forever()
            except KeyboardInterrupt:
                pass
            return
        mode = (server or config.SERVER or 'auto').lower()
        if mode in ('auto', 'waitress'):
            try:
                from waitress import serve as waitress_serve
            except ImportError:
                if mode == 'waitress':
                    raise SystemExit('waitress is not installed (pip install waitress)')
                waitress_serve = None
            if waitress_serve is not None:
                waitress_serve(app, host=host, port=port, threads=config.THREADS)
                return
        app.run(host=host, port=port, debug=False, threaded=True)
    finally:
        _shutdown_runtime()
        if old_term is not None:
            try:
                signal.signal(signal.SIGTERM, old_term)
            except (ValueError, OSError, AttributeError):
                pass


def main():
    import argparse

    if '--version' in sys.argv[1:] or '-V' in sys.argv[1:]:
        print(f"WirePulse {__version__}")
        return

    # Offline mode: full raw-text analysis of a capture file, no dashboard, no root needed
    if '--pcap' in sys.argv or any(a.startswith('--pcap=') for a in sys.argv):
        p = argparse.ArgumentParser(description='WirePulse - offline PCAP analysis')
        p.add_argument('--pcap', required=True, metavar='FILE', help='pcap/pcapng file to analyze')
        pcap_analyzer.add_cli_args(p)
        args = p.parse_args()
        pcap_analyzer.run_cli(args, args.pcap)
        return

    parser = argparse.ArgumentParser(description='WirePulse - live network security console')
    parser.add_argument('--version', action='version', version=f'%(prog)s {__version__}')
    parser.add_argument('--config', metavar='FILE', help='YAML/JSON config file (also NETMON_CONFIG env var)')
    parser.add_argument('--interface', '-i', default=config.INTERFACE or None, help='Network interface')
    parser.add_argument('--port', '-p', type=int, default=config.PORT, help=f'Web server port (default {config.PORT})')
    parser.add_argument('--host', default=config.HOST,
                        help=f'Web server bind address (default {config.HOST}; use 0.0.0.0 for remote access, which enables a password)')
    parser.add_argument('--password', help='Dashboard password (or NETMON_PASSWORD / NETMON_PASSWORD_HASH); auto-generated for non-local binds')
    parser.add_argument('--no-auth', action='store_true', help='Disable the dashboard password (not recommended)')
    parser.add_argument('--demo', action='store_true',
                        help='Run in public read-only demo mode (no auth, blocks all write APIs, defaults to samples/demo.pcap)')
    parser.add_argument('--pcap', metavar='FILE',
                        help='Analyze a pcap/pcapng file and print EVERYTHING as raw text (see --pcap --help)')
    parser.add_argument('--replay', metavar='FILE', help='Load a pcap/pcapng into the live dashboard instead of sniffing')
    parser.add_argument('--update-intel', action='store_true',
                        help='Download free threat blocklists and GeoIP/ASN databases, then exit')
    parser.add_argument('--log-level', default=config.LOG_LEVEL, help='Logging level (DEBUG, INFO, WARNING)')
    parser.add_argument('--write', '-w', metavar='FILE', help='Also save every captured packet to this pcap file')
    parser.add_argument('--bpf', metavar='FILTER', default=config.BPF or None,
                        help='Capture filter in tcpdump/BPF syntax (e.g. "tcp port 80 or udp port 53")')
    parser.add_argument('--capture-backend', choices=('scapy', 'dumpcap'),
                        default=os.environ.get('NETMON_CAPTURE_BACKEND', 'scapy') or 'scapy',
                        help='Live capture backend (default: scapy; dumpcap is opt-in and requires an interface)')
    parser.add_argument('--rules', action='append', metavar='PATH',
                        help='Additional YAML rule file or directory (repeatable); custom rules may also live in DATA_DIR/rules')
    parser.add_argument('--no-detections', action='store_true', help='Disable the behavioral/YAML detection engine')
    parser.add_argument('--tls-cert', metavar='FILE', default=config.TLS_CERT or None, help='TLS certificate (PEM) to serve HTTPS')
    parser.add_argument('--tls-key', metavar='FILE', default=config.TLS_KEY or None, help='TLS private key (PEM)')
    parser.add_argument('--server', choices=('auto', 'waitress', 'werkzeug'), default=config.SERVER,
                        help='WSGI server: auto (Waitress when installed, Werkzeug fallback), waitress or werkzeug')

    args = parser.parse_args()
    if bool(args.tls_cert) != bool(args.tls_key):
        parser.error('--tls-cert and --tls-key must be provided together')
    demo_mode = args.demo or str(os.environ.get('NETMON_DEMO_MODE', '')).strip().lower() in ('1', 'true', 'yes', 'on')
    if demo_mode:
        if args.interface:
            parser.error('--demo cannot be combined with live interface capture (-i); it replays samples/demo.pcap only')
        if args.write:
            parser.error('--demo cannot be combined with --write')
        os.environ['NETMON_DEMO_MODE'] = '1'
        args.no_auth = True
        candidates = [
            os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'samples', 'demo.pcap'),
            os.path.join(os.getcwd(), 'samples', 'demo.pcap'),
        ]
        demo_capture = next((c for c in candidates if os.path.isfile(c)), None)
        if not demo_capture:
            parser.error('--demo requires the bundled samples/demo.pcap capture')
        if args.replay:
            if not os.path.isfile(args.replay) or os.path.realpath(args.replay) != os.path.realpath(demo_capture):
                parser.error('--demo only replays the bundled samples/demo.pcap capture (arbitrary --replay files are blocked)')
        else:
            args.replay = demo_capture
    if args.no_detections:
        config.DETECTIONS = False
    if args.bpf:
        config.BPF = args.bpf
    if args.tls_cert:
        config.TLS_CERT, config.TLS_KEY = args.tls_cert, args.tls_key
    if args.capture_backend == 'dumpcap' and not args.replay and not args.interface:
        parser.error('--capture-backend dumpcap requires --interface')
    if args.interface:
        config.INTERFACE = args.interface
    config.HOST, config.PORT = args.host, args.port
    config.LOG_LEVEL = args.log_level

    setup_logging(args.log_level)
    if args.update_intel:
        from netmon import enrich
        enrich.update()
        return

    print("\n" + "=" * 80)
    print(f"WirePulse v{__version__} - Complete Network Analysis & Detection")
    print("=" * 80)

    start_monitor(interface=args.interface, replay=args.replay, write=args.write, bpf=args.bpf, rules=args.rules,
                  capture_backend=args.capture_backend)

    password = configure_auth(args.host, args.password, args.no_auth)
    scheme = 'https' if (args.tls_cert and args.tls_key) else 'http'
    shown = 'localhost' if args.host in ('127.0.0.1', 'localhost', '::1') else args.host
    print(f"[+] Web dashboard: {scheme}://{shown}:{args.port}")
    if args.demo or str(os.environ.get('NETMON_DEMO_MODE', '')).strip().lower() in ('1', 'true', 'yes', 'on'):
        print("[+] DEMO MODE: read-only public sandbox (all write/mutating API calls return 403)")
    elif password:
        if AUTH.get('hashed'):
            print(f"[+] Dashboard login: user '{AUTH['user']}', password from NETMON_PASSWORD_HASH")
        else:
            src = 'given' if (args.password or config.PASSWORD) else 'generated'
            print(f"[+] Dashboard login: user '{AUTH['user']}', password ({src}): {password}")
    elif args.host not in ('127.0.0.1', 'localhost', '::1'):
        print("[!] WARNING: dashboard is reachable from the network WITHOUT a password")
    print("[+] PCAP analysis: open the PCAP Lab tab in the dashboard, or run with --pcap FILE")
    print("[+] Press Ctrl+C to stop")
    print("=" * 80 + "\n")

    serve(args.host, args.port, tls_cert=args.tls_cert or '', tls_key=args.tls_key or '', server=args.server)


if __name__ == '__main__':
    main()
