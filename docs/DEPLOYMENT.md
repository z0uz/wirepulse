# Deployment & Configuration Guide

This guide covers running NetMon v3 in production: configuration files, authentication, TLS,
Docker/Compose, systemd, Prometheus, notifications and AI providers.

> **Legal note:** only capture on networks you own or are explicitly authorized to monitor. See
> [`SECURITY.md`](../SECURITY.md).

## Installation

```bash
git clone https://github.com/z0uz/advanced-packet-monitor.git
cd advanced-packet-monitor
python3 -m venv /opt/netmon/venv && /opt/netmon/venv/bin/pip install -r requirements.txt
```

Or as a package with console scripts: `pip install '.[extras]'` gives `netmon`, `pcap-analyzer`
and `netmon-intel`. `waitress` (production WSGI server), `pyyaml` (config + rules) and `requests`
are regular dependencies; `maxminddb`/`brotli` are optional extras. Live capture needs
root or `CAP_NET_RAW` (+ `CAP_NET_ADMIN` for some modes); replay and PCAP analysis do not.

## Configuration file

Settings can come from environment variables, a YAML/JSON file (`--config FILE` or
`NETMON_CONFIG=/path/netmon.yaml`), or both. **Environment variables take precedence** over the
file. Copy [`netmon.example.yaml`](../netmon.example.yaml) and edit:

```bash
sudo install -d -m 750 /etc/netmon
sudo cp netmon.example.yaml /etc/netmon/netmon.yaml
sudo chmod 600 /etc/netmon/netmon.yaml      # it may contain passwords / API keys / webhooks
sudo python3 advanced_packet_monitor.py --config /etc/netmon/netmon.yaml -i eth0
```

CLI flags override both (`--host`, `--port`, `--password`, `--bpf`, `--rules`, `--tls-cert`,
`--tls-key`, `--server`, `--log-level`, `--no-detections`, `--no-auth`).

## Environment variable reference

### Dashboard & server

| Variable | Default | Description |
|---|---|---|
| `NETMON_HOST` | `127.0.0.1` | Bind address. Non-loopback binds require a password (auto-generated if none given). |
| `NETMON_PORT` | `9000` | HTTP(S) port. |
| `NETMON_USER` | `admin` | Login username. |
| `NETMON_PASSWORD` | – | Plaintext password. Hashed in memory for login verification; still works for HTTP Basic. |
| `NETMON_PASSWORD_HASH` | – | PBKDF2/scrypt hash from Werkzeug, alternative to `NETMON_PASSWORD`. |
| `NETMON_NO_AUTH` | `0` | Disable authentication (localhost-only access). |
| `NETMON_SECRET_KEY` | generated | HMAC key for session cookies. If empty, a random key is generated in `DATA_DIR/session.key` (0600). |
| `NETMON_SESSION_HOURS` | `12` | Session cookie lifetime. |
| `NETMON_LOGIN_MAX_FAILURES` | `8` | Failed logins per IP within 5 minutes before lockout (HTTP 429 + `Retry-After`). |
| `NETMON_TLS_CERT`, `NETMON_TLS_KEY` | – | PEM certificate and private key to serve HTTPS directly. |
| `NETMON_SERVER` | `auto` | `auto` (Waitress when installed, else Werkzeug), `waitress`, or `werkzeug`. |
| `NETMON_THREADS` | `8` | Waitress worker threads. |
| `NETMON_METRICS_PUBLIC` | `0` | Expose `/metrics` without authentication. |
| `NETMON_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, … Logs go to stderr and `DATA_DIR/netmon.log` (rotating 5 MB × 3). |

### Storage & capture

| Variable | Default | Description |
|---|---|---|
| `NETMON_DATA_DIR` | `~/.local/share/netmon` | Data folder: `netmon.db`, reports, `session.key`, custom rules, blocklists, GeoIP DBs. |
| `NETMON_PERSIST` | `1` | Save history/alerts/suppressions/tokens to SQLite. `0` = memory only. |
| `NETMON_REPORT_TTL_HOURS` | `24` | Delete dashboard PCAP reports after this many hours. |
| `MONITOR_KEEP_PACKETS` | `10000` | Packets kept in memory for export/search. |
| `PCAP_MAX_UPLOAD_MB` | `500` | Dashboard upload limit. |
| `NETMON_BPF` | – | Capture filter in tcpdump/BPF syntax (also `--bpf`). |
| `NETMON_INTERFACE` | – | Default capture interface. |
| `NETMON_DETECTIONS` | `1` | Enable the detection engine (`0` or `--no-detections` disables it). |
| `NETMON_ALERT_COOLDOWN` | `300` | Seconds before the same rule fingerprint can fire again. |
| `NETMON_CUSTOM_RULES_DIR` | `DATA_DIR/rules` | Folder scanned for custom YAML rules. |
| `NETMON_RULES_DIR` | bundled `rulepacks/` | Folder with built-in rule files. |
| `NETMON_JA3_BLOCKLIST` | bundled `data/ja3_blocklist.txt` | Custom JA3 blocklist (`md5,label` per line). |

### Detection thresholds

| Variable | Default | Description |
|---|---|---|
| `NETMON_HOST_SWEEP_THRESHOLD` | `20` | Distinct hosts from one source within 60 s. |
| `NETMON_BEACON_MIN_CONNECTIONS` | `6` | Connections to the same `dst:port` before beacon scoring. |
| `NETMON_BEACON_MAX_JITTER` | `0.25` | Maximum interval coefficient of variation. |
| `NETMON_BEACON_MIN_INTERVAL` / `NETMON_BEACON_MAX_INTERVAL` | `3.0` / `600.0` | Accepted mean interval (seconds). |
| `NETMON_DNS_TUNNEL_MIN_QUERIES` | `8` | Suspicious queries from one source within 60 s. |
| `NETMON_DNS_TUNNEL_LABEL_LEN` | `40` | Minimum label length treated as suspicious. |
| `NETMON_NXDOMAIN_THRESHOLD` | `10` | NXDOMAIN responses to one client within 60 s. |
| `NETMON_EXFIL_BYTES` | `5242880` | Outbound bytes (private → public) before an exfil alert (5 MB). |
| `NETMON_EXFIL_RATIO` | `5.0` | Required out/in byte ratio. |
| `NETMON_ICMP_TUNNEL_MIN` / `NETMON_ICMP_TUNNEL_MIN_BYTES` | `10` / `100` | Large echo requests within 30 s / payload threshold. |
| `NETMON_RST_FLOOD_THRESHOLD` | `30` | RST packets between a pair within 10 s. |

### AI analyst

| Variable | Default | Description |
|---|---|---|
| `NETMON_LLM_PROVIDER` | `auto` | `auto`, `ollama`, `openai`, `anthropic`, `gemini`. |
| `NETMON_LLM_MODEL` | provider default | e.g. `qwen2.5-coder:3b`, `gpt-4o-mini`, `claude-3-5-haiku-latest`, `gemini-1.5-flash`. |
| `NETMON_LLM_BASE_URL` | provider default | e.g. `http://localhost:11434`, `https://api.openai.com/v1`, `http://localhost:1234/v1`. |
| `NETMON_LLM_API_KEY` | – | API key (falls back to `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`/`GOOGLE_API_KEY`). |
| `NETMON_LLM_TIMEOUT` | `120` | Request timeout (seconds). |
| `NETMON_LLM_MAX_TOKENS` | `800` | Maximum response tokens. |
| `NETMON_AI_INTERVAL` | `30` | Seconds between background live summaries. |
| `OLLAMA_URL` / `OLLAMA_MODEL` | `http://localhost:11434` / `qwen2.5-coder:3b` | Legacy Ollama settings (still honored). |

**Auto-detection rules** (`provider: auto`): with `NETMON_LLM_API_KEY` set, a model containing
`claude` selects Anthropic, `gemini` selects Gemini, anything else selects OpenAI-compatible. With
no key, a non-Ollama `base_url` selects OpenAI-compatible, provider API key env vars select that
provider, and otherwise Ollama is used.

Examples:

```yaml
# Local, private (default)
llm: {provider: ollama, model: qwen2.5-coder:3b, base_url: http://localhost:11434}

# OpenAI-compatible (OpenAI, Groq, OpenRouter, LM Studio, vLLM, llama.cpp server)
llm: {provider: openai, model: gpt-4o-mini, api_key: sk-..., base_url: https://api.openai.com/v1}

# Anthropic
llm: {provider: anthropic, model: claude-3-5-haiku-latest, api_key: sk-ant-...}

# Google Gemini
llm: {provider: gemini, model: gemini-1.5-flash, api_key: AIza...}
```

Only metadata summaries and redacted findings are sent to providers — never raw payloads or
credential values.

### Notifications

| Variable | Description |
|---|---|
| `NETMON_NOTIFY_WEBHOOK`, `NETMON_NOTIFY_WEBHOOKS` | Generic JSON webhook(s): `POST {"text": "...", "alert": {...}}`. `WEBHOOKS` is comma-separated. |
| `NETMON_SLACK_WEBHOOK` | Slack incoming webhook (`{"text": "..."}`). |
| `NETMON_DISCORD_WEBHOOK` | Discord webhook (`{"content": "..."}`, truncated to 1900 chars). |
| `NETMON_TELEGRAM_BOT_TOKEN`, `NETMON_TELEGRAM_CHAT_ID` | Telegram bot token and chat id. |
| `NETMON_NTFY_URL` | ntfy topic URL (priority mapped from severity, ASCII-safe title). |
| `NETMON_NOTIFY_MIN_SEVERITY` | Minimum severity to send (default `high`). |
| `NETMON_NOTIFY_COOLDOWN` | Seconds before the same rule/src/dst is notified again (default `300`). |
| `NETMON_SMTP_HOST`, `NETMON_SMTP_PORT` | SMTP server and port (default `587`). Port 465 uses implicit SSL; other ports use STARTTLS. |
| `NETMON_SMTP_USER`, `NETMON_SMTP_PASSWORD` | SMTP credentials (optional). |
| `NETMON_SMTP_TLS` | `1` (default) enables implicit SSL on port 465. |
| `NETMON_SMTP_STARTTLS` | `1` (default) enables STARTTLS on non-SSL ports. |
| `NETMON_EMAIL_FROM`, `NETMON_EMAIL_TO` | Sender and comma-separated recipients. Email is enabled when host and recipients are set. |

Notifications are delivered asynchronously from a bounded queue (1000 alerts); when full, new
notifications are dropped and counted (`netmon_notifications_total{outcome="dropped"}`). Test
delivery with **Settings → Send test notification** or `POST /api/notify/test`.

### Enrichment

| Variable | Description |
|---|---|
| `NETMON_GEOIP_DB`, `NETMON_ASN_DB` | MaxMind/DB-IP `.mmdb` files (or run `--update-intel` to download free DB-IP lite databases). |
| `NETMON_BLOCKLIST_DIR` | Folder of `.txt` blocklists (one IP/CIDR/domain per line). `--update-intel` downloads abuse.ch Feodo, Emerging Threats, Spamhaus DROP and CERT.pl lists. |

## Authentication setup

### Generate a password hash

```bash
# From the repo (uses the same PBKDF2 parameters as NetMon)
python3 -c "from netmon.auth import hash_password; print(hash_password('choose-a-long-password'))"

# Or with Werkzeug directly
python3 -c "from werkzeug.security import generate_password_hash as g; print(g('choose-a-long-password', method='pbkdf2:sha256:600000'))"
```

Put the output in `NETMON_PASSWORD_HASH` (or `password_hash:` in `netmon.yaml`) and leave
`NETMON_PASSWORD` empty. Login and Basic auth verify against the hash; the plaintext never needs
to exist on disk or in the environment. Note: with a hash-only configuration the startup banner
cannot print a password, and `--password` on the command line still takes precedence if given.

### Session secret

Set `NETMON_SECRET_KEY` to a long random value so sessions stay valid across restarts and do not
depend on `DATA_DIR`:

```bash
python3 -c 'import secrets; print(secrets.token_urlsafe(48))'
```

### API tokens

Create tokens from **API Tokens** in the dashboard or via the API:

```bash
curl -u admin:PASS -H 'Content-Type: application/json' -d '{"label":"prometheus"}' \
  http://localhost:9000/api/tokens
# {"id": 1, "label": "prometheus", "role": "admin", "token": "nm_...", ...}
```

The token is shown once; only its SHA-256 hash is stored. Use it as
`Authorization: Bearer nm_...` or `X-API-Key: nm_...`. Revoke with `DELETE /api/tokens/<id>` or the
dashboard. Tokens are not subject to CSRF (they are not ambient browser credentials).

### Login lockout

Failed logins are tracked per client IP. After `NETMON_LOGIN_MAX_FAILURES` (default 8) failures
within 5 minutes the IP receives `429 Too Many Requests` with `Retry-After` until the window
expires. Successful login resets the counter. Behind a reverse proxy, all clients share the proxy
IP unless the proxy passes the real client address and you account for it — consider limiting
login attempts at the proxy as well.

## TLS

### Native TLS

```bash
python3 advanced_packet_monitor.py -i eth0 --host 0.0.0.0 \
  --tls-cert /etc/netmon/tls/fullchain.pem --tls-key /etc/netmon/tls/privkey.pem \
  --server werkzeug
```

Native TLS is served by Werkzeug's TLS server, which requires the `cryptography` package
(`pip install '.[tls]'` or `pip install cryptography`). Session cookies are automatically marked
`Secure` when the request is HTTPS. For busy deployments prefer a reverse proxy.

### Reverse proxy (recommended)

Run NetMon on `127.0.0.1:9000` and terminate TLS at nginx, Caddy or Traefik. Example nginx:

```nginx
server {
    listen 443 ssl http2;
    server_name netmon.example.com;

    ssl_certificate     /etc/letsencrypt/live/netmon.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/netmon.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:9000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    # Server-Sent Events: disable buffering so alerts arrive instantly
    location /api/events {
        proxy_pass http://127.0.0.1:9000;
        proxy_set_header Host $host;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 1h;
    }
}
```

Caddy equivalent:

```
netmon.example.com {
    reverse_proxy 127.0.0.1:9000
}
```

When binding to localhost behind a proxy, remember that NetMon's "no password = localhost only"
guard checks the `Host` header. Set a password (or hash) for remote access through the proxy.

## Docker

```bash
docker build -t netmon .
docker run -d --name netmon --restart unless-stopped \
  --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN \
  -v netmon-data:/data \
  -e NETMON_HOST=0.0.0.0 -e NETMON_PASSWORD=change-me \
  netmon -i eth0
```

The image defaults to `NETMON_HOST=0.0.0.0`, `NETMON_DATA_DIR=/data`, `NETMON_SERVER=waitress`,
installs `tshark`, `tcpdump`, `iproute2`, `curl`, `maxminddb` and `brotli`, exposes port 9000 and
has a `HEALTHCHECK` on `/healthz`. Live capture requires `--net=host` and `NET_RAW` (the container
runs as root so raw sockets work). Offline analysis needs neither:

```bash
docker run --rm -v "$PWD":/cap netmon --pcap /cap/capture.pcap -o /cap/report.txt
```

### Docker Compose

A [`docker-compose.yml`](../docker-compose.yml) is included:

```bash
cp .env.example .env 2>/dev/null || true   # optional: NETMON_PASSWORD etc.
docker compose up -d --build
docker compose logs -f netmon
```

It mounts a named volume for `/data`, a bind mount for `./rules` (custom rules) and
`./netmon.yaml` (optional config, commented out by default), and sets `NETMON_CONFIG` when you
uncomment it.

## systemd

A ready unit is in [`deploy/netmon.service`](../deploy/netmon.service):

```bash
sudo cp deploy/netmon.service /etc/systemd/system/netmon.service
sudo systemctl daemon-reload
sudo systemctl enable --now netmon
sudo journalctl -u netmon -f
```

Adjust `ExecStart` (interface, config path, python path), `EnvironmentFile` (`/etc/netmon/netmon.env`
with `NETMON_PASSWORD=...` etc., mode 0600) and capabilities. The unit grants `CAP_NET_RAW` and
`CAP_NET_ADMIN` and uses `Restart=on-failure`. State lives in `StateDirectory=netmon`
(`/var/lib/netmon`), configured via `NETMON_DATA_DIR`.

## Prometheus

Scrape `/metrics` with Basic auth or a token:

```yaml
scrape_configs:
  - job_name: netmon
    metrics_path: /metrics
    authorization:
      credentials: nm_your_api_token_here
    static_configs:
      - targets: ['netmon-host:9000']
```

Or set `NETMON_METRICS_PUBLIC=1` on a trusted network and scrape without credentials. Useful
alerting expressions:

```promql
# Any critical/high alert raised in the last 10 minutes
increase(netmon_alerts_raised_total[10m]) > 0

# Detection engine stopped evaluating packets
rate(netmon_detections_evaluated_total[5m]) == 0 and netmon_packets_total > 0

# Notification delivery failures
increase(netmon_notifications_total{outcome="failed"}[15m]) > 0
```

## Health checks

`GET /healthz` is unauthenticated and returns `200 {"status": "ok", "version": "3.0.0", "paused": false, ...}`.
Use it for load balancers, Docker/Kubernetes probes and uptime checks. A paused capture still
returns `200` with `"paused": true` — alert on that field if pausing should page someone.

## Backup & retention

- **Database**: `DATA_DIR/netmon.db` (alerts, history, suppressions, token hashes). Back it up
  with `sqlite3 netmon.db ".backup backup.db"` or stop NetMon briefly. It contains captured
  metadata (IPs, domains, HTTP hosts/paths, alert evidence) — treat it as sensitive.
- **Reports**: `DATA_DIR/reports/` are auto-deleted after `NETMON_REPORT_TTL_HOURS` (default 24).
- **Session key**: `DATA_DIR/session.key` (or `NETMON_SECRET_KEY`). Rotating it invalidates all
  sessions; API tokens are unaffected.
- **Wipe everything**: stop NetMon and delete `DATA_DIR`.

## Hardening checklist

- [ ] Bind to `127.0.0.1` behind a TLS reverse proxy, or enable `--tls-cert/--tls-key`.
- [ ] Use `NETMON_PASSWORD_HASH` (or a secret manager) instead of plaintext passwords.
- [ ] Set a fixed `NETMON_SECRET_KEY`.
- [ ] Keep `NETMON_METRICS_PUBLIC=0` unless the metrics endpoint is on a trusted network.
- [ ] Create separate API tokens per integration and revoke unused ones.
- [ ] Restrict `/etc/netmon/netmon.yaml` to mode `0600`; it holds webhook URLs and LLM keys.
- [ ] Run as a dedicated user with only `CAP_NET_RAW`/`CAP_NET_ADMIN` (systemd unit does this).
- [ ] Prefer local Ollama for AI if traffic metadata must not leave the host.
- [ ] Limit retention: lower `NETMON_REPORT_TTL_HOURS`, periodically prune `netmon.db` or run with
      `NETMON_PERSIST=0` when history is not needed.
- [ ] Keep dependencies updated (Dependabot is configured) and watch security advisories.
- [ ] Review `SECURITY.md` and ensure you are authorized to monitor the network.
