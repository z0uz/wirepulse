# Staging & External Integration Checklist

These checks are intentionally opt-in because they require real external services,
root/CAP_NET_RAW, or a disposable host. Run them in staging before enabling the
corresponding feature in production.

## OIDC / SSO

```bash
NETMON_TEST_OIDC_ISSUER="https://idp.example.com" \
NETMON_TEST_OIDC_CLIENT_ID="wirepulse" \
python -m pytest -q tests/test_external_integrations.py::test_live_oidc_discovery_and_jwks
```

Then complete a browser login and verify:
- callback succeeds and session user is the OIDC `sub`
- `NETMON_OIDC_STATE_FILE` is on shared storage for multi-worker deployments (`0600`)
- `NETMON_OIDC_ADMIN_GROUP` is set explicitly; unset means every OIDC user is `viewer`

## Real firewall containment

Only run on a disposable VM/container with `NETMON_ALLOW_FIREWALL=1`:

```bash
NETMON_TEST_FIREWALL=1 \
NETMON_TEST_FIREWALL_IP=198.51.100.250 \
python -m pytest -q tests/test_external_integrations.py::test_live_firewall_block_unblock
```

Verify both `INPUT` and `FORWARD` rules are removed after unblocking. Set
`NETMON_FIREWALL_BACKEND=iptables|nft` to force a backend.

## External telemetry storage

```bash
# ClickHouse (create table wirepulse_events or override NETMON_TEST_CLICKHOUSE_TABLE)
NETMON_TEST_CLICKHOUSE_URL="http://clickhouse:8123" \
python -m pytest -q tests/test_external_integrations.py::test_live_clickhouse_export

NETMON_TEST_POSTGRES_DSN="postgresql://user:pass@host/db" \
python -m pytest -q tests/test_external_integrations.py::test_live_postgres_export

NETMON_TEST_DUCKDB_PATH="/tmp/wirepulse-test.duckdb" \
python -m pytest -q tests/test_external_integrations.py::test_live_duckdb_export
```

## Rust sensor & dumpcap

```bash
cd rust/wirepulse_core
cargo test --locked
cargo run --bin wirepulse-sensor -- --analyze-pcap ../../samples/demo.pcap

# Linux live capture (CAP_NET_RAW/root):
sudo cargo run --bin wirepulse-sensor -- --interface eth0 --count 100
```

Dumpcap backend (opt-in):

```bash
sudo python3 advanced_packet_monitor.py -i eth0 --capture-backend dumpcap
# or NETMON_CAPTURE_BACKEND=dumpcap
```

## Soak / fuzz

```bash
python scripts/fuzz_soak.py --seconds 300 --replays 5
python scripts/check_openapi_routes.py
```

The scheduled `Fuzz Soak` workflow runs a longer soak weekly.

## Remote audit anchoring

```bash
export NETMON_AUDIT_ANCHOR_URL="https://audit-sink.example/checkpoints"
export NETMON_AUDIT_ANCHOR_SECRET="long-random-secret"
```

WirePulse POSTs `{id, entry_hash, ts}` with `X-WirePulse-Anchor-Signature: sha256=...`.
The local anchor file (`<audit.db>.anchor.json`) is also written by default.

## Sensor bridge to fleet hub

```bash
python3 scripts/sensor_bridge.py \
  --sensor-bin rust/wirepulse_core/target/release/wirepulse-sensor \
  --interface eth0 --hub-url https://hub.example \
  --sensor-id sns-xxxx --sensor-key nms_xxxx --interval 15
```

`wirepulse-sensor` also accepts `--bpf "tcp port 443"` (requires `tcpdump` on the sensor host to compile the classic BPF program).
