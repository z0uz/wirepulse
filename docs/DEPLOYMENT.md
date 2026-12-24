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

## Internet-facing production

WirePulse is designed to sit **behind an HTTPS reverse proxy** (nginx or Caddy on the same host)
with the app bound to `127.0.0.1:9000`. `NETMON_ENV=production` makes startup **fail closed**:
it refuses to start with missing/weak credentials, an auto-generated or short session key,
no allowed-host list, public metrics, HTTP allowed, or an unsafe bind/proxy combination.

Ready-to-edit files in the repo:

- [`.env.production.example`](../.env.production.example) — production environment template
- [`docker-compose.prod.yml`](../docker-compose.prod.yml) — hardened container stack (read-only rootfs, dropped capabilities, loopback bind, healthcheck)
- [`deploy/nginx/wirepulse.conf`](../deploy/nginx/wirepulse.conf) — TLS 1.2/1.3, HTTP→HTTPS redirect, per-IP rate limits, SSE streaming, 100 MB upload cap
- [`deploy/Caddyfile`](../deploy/Caddyfile) — automatic HTTPS alternative

### 1. Generate secrets

```bash
# Password hash (never store the plaintext in env for production)
python3 -c "from netmon.auth import hash_password; print(hash_password('A-LONG-RANDOM-PASSWORD'))"

# Session signing key (>= 32 chars)
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
```

Copy `.env.production.example` to `.env.production`, set
`NETMON_ALLOWED_HOSTS=<your domain>`, `NETMON_PASSWORD_HASH`, `NETMON_SECRET_KEY`,
`NETMON_INTERFACE`, and `chmod 600 .env.production`. Keep `NETMON_HOST=127.0.0.1`,
`NETMON_TRUSTED_PROXIES=127.0.0.1,::1`, `NETMON_REQUIRE_HTTPS=1`, `NETMON_METRICS_PUBLIC=0`.
Leave `NETMON_NO_AUTH`, `NETMON_DEMO_MODE`, and public metrics off. Keep values unquoted and do
not shell-source this file: both the CLI `--env-file` loader and the container's raw `env_file`
preserve `$` characters in PBKDF2 hashes and API keys literally.

### 2. Validate before launch

```bash
python3 advanced_packet_monitor.py --env-file .env.production --check-production
# [+] Production configuration OK
```

`--env-file` reads raw `KEY=VALUE` pairs without shell expansion, so PBKDF2 hashes containing
`$` are not mangled (do not use `source .env.production`).

The same validation runs automatically at startup in production mode and exits non-zero with a
list of blocking problems instead of starting a misconfigured public service.

### 3. Put TLS in front of WirePulse

Point DNS `A`/`AAAA` at the host and open only **80/443** (plus your SSH/admin path/port) in the
host firewall and cloud security group. Do **not** expose port 9000 publicly.

**nginx (recommended):**

```bash
chmod 600 .env.production                     # keep secrets out of world-readable files
sudo mkdir -p /etc/nginx/conf.d
sudo cp deploy/nginx/wirepulse.conf /etc/nginx/conf.d/wirepulse.conf
sudo sed -i 's/netmon\.example\.com/your.domain.example/g' /etc/nginx/conf.d/wirepulse.conf
# Obtain the certificate (certbot webroot shown in the nginx config), then:
sudo nginx -t && sudo systemctl reload nginx
```

Keep nginx's `client_max_body_size` at least as large as `PCAP_MAX_UPLOAD_MB`. The supplied config
also rate-limits per client IP (`/login` and OIDC login/callback at 10 req/min, burst 5; general
requests at 20 req/s with a burst of 60) and disables buffering for SSE `/api/events`.

**Caddy alternative:** install `deploy/Caddyfile` as `/etc/caddy/Caddyfile`, set your domain, then
`sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy`. Caddy obtains
and renews certificates automatically.

### 4. Run WirePulse (loopback only)

**Docker Compose (hardened):**

```bash
docker compose -f docker-compose.prod.yml up -d --build
docker compose -f docker-compose.prod.yml ps
docker compose -f docker-compose.prod.yml logs -f netmon
```

The container keeps `NETMON_HOST=127.0.0.1` with host networking (needed for live capture on a
real interface), runs with a read-only root filesystem and only `NET_RAW`/`NET_ADMIN` capabilities,
persists state in the `wirepulse-data` volume and mounts a tmpfs at `/tmp`. Only nginx/Caddy on
the host is reachable from the internet. Validate the rendered config with
`docker compose -f docker-compose.prod.yml config` before deploying. The compose file uses
`env_file: format: raw` (Docker Compose v2.30+) so `$` characters in password hashes/API keys are
not interpolated; `NETMON_INTERFACE` from `.env.production` selects the capture interface.

**systemd:**

Install the unit in [`deploy/netmon.service`](../deploy/netmon.service), put the production
variables from `.env.production` into `/etc/netmon/netmon.env` (mode 0600, owned by root) **without**
`NETMON_DATA_DIR` so the unit's `/var/lib/netmon` state directory is used, keep the unit's
`Environment=NETMON_HOST=127.0.0.1`, and add `--check-production` to a deploy step or run
`python3 advanced_packet_monitor.py --env-file /etc/netmon/netmon.env --check-production` manually
before `systemctl restart netmon`. The unit grants only `CAP_NET_RAW`/`CAP_NET_ADMIN`, uses a
dedicated `netmon` user and `ProtectSystem=strict` with writable state in `/var/lib/netmon`.

### 5. Post-deploy verification

```bash
curl -fsS https://your.domain.example/healthz
curl -sSI http://your.domain.example/ | head -n 1          # expect 308 redirect to HTTPS
curl -sSI https://your.domain.example/healthz | grep -i strict-transport-security
# Direct app port must not be reachable from outside the host:
curl -m 3 http://YOUR_PUBLIC_IP:9000/healthz || echo "port 9000 not public (good)"
```

Then log in over HTTPS, confirm the cookie is `HttpOnly; Secure; SameSite=Lax`, create per-integration
API tokens instead of sharing the admin password, and check the Audit tab shows the real client IPs
(not only `127.0.0.1`). A wrong client IP means the proxy headers/trusted proxies are misconfigured.

### What production mode enforces

- **Trusted proxy headers only:** `X-Forwarded-For`/`X-Forwarded-Proto` are ignored unless the TCP
  peer is in `NETMON_TRUSTED_PROXIES`; real client IPs drive login throttling, audit logs and
  per-IP protection, and HTTPS scheme drives Secure cookies and HSTS.
- **Allowed hosts:** `Host` must match `NETMON_ALLOWED_HOSTS` (exact or `*.example.com`), blocking
  DNS-rebinding/Host-header poisoning; loopback health checks remain available locally.
  A bare `*` is rejected.
- **HTTPS required:** plaintext GET/HEAD gets a 308 redirect to HTTPS; plaintext API writes and
  form posts get 403. Cookies are `Secure` when HTTPS or production enforcement is active.
- **Fail-closed startup:** weak/default passwords, missing explicit session key, missing allowed
  hosts, `NETMON_METRICS_PUBLIC=1`, demo/no-auth mode, or a missing TLS/proxy configuration stop
  startup in production with actionable errors.
- **Headers/fingerprint:** app strips `X-Powered-By`, keeps CSP/frame denial/nosniff/referrer
  policy/COOP/CORP, and sends HSTS on HTTPS responses. The supplied nginx/Caddy config hides the
  upstream WSGI `Server` fingerprint (`proxy_hide_header Server` + `server_tokens off`); direct
  native TLS with Werkzeug still emits Werkzeug's own Server header unless put behind a proxy.

### Operational checklist

- [ ] Back up `DATA_DIR/netmon.db` and any custom rules; test a restore.
- [ ] Set retention (`NETMON_REPORT_TTL_HOURS`, `NETMON_RETENTION_DAYS`) to match policy.
- [ ] Restrict SSH and host firewall to admin IPs where possible; fail2ban or provider firewall in front of nginx.
- [ ] Configure TLS renewal monitoring (certbot timer/Caddy) and uptime checks against `/healthz`.
- [ ] Keep `NETMON_METRICS_PUBLIC=0`; scrape `/metrics` with a viewer/admin token from localhost or a private monitoring network.
- [ ] Review audit log/anchor settings and per-integration API tokens; rotate `NETMON_SECRET_KEY` to invalidate sessions if needed.
- [ ] Keep dependencies and the base Docker image updated; follow `SECURITY.md` disclosure process.
- [ ] Validate external IdP/firewall/storage integrations in staging before enabling them in production.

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
| `NETMON_ENV` | `development` | Set `production` for fail-closed validation and production defaults. |
| `NETMON_ALLOWED_HOSTS` | – | Comma-separated public hostnames accepted in `Host` (required in production; `*.example.com` supported). |
| `NETMON_TRUSTED_PROXIES` | – | Comma-separated IPs/CIDRs whose `X-Forwarded-For`/`X-Forwarded-Proto` headers are trusted. |
| `NETMON_REQUIRE_HTTPS` | `true` in production | Redirect plaintext GET/HEAD to HTTPS and reject plaintext writes; Secure cookies/HSTS. |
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

### API tokens and RBAC

Create tokens from **API Tokens** in the dashboard or via the API:

```bash
# Example: read-only Prometheus-style token with a 90-day expiry
curl -u admin:PASS -H 'Content-Type: application/json' \
  -d '{"label":"monitoring","role":"auditor","scopes":["metrics:read","telemetry:read"],"expires_in_days":90}' \
  http://localhost:9000/api/tokens
# {"id": 1, "label": "monitoring", "role": "auditor", "scopes": [...], "expires_at": "...", "token": "nm_...", ...}
```

The token is shown once; only its SHA-256 hash is stored. Use it as
`Authorization: Bearer nm_...` or `X-API-Key: nm_...`. Revoke with `DELETE /api/tokens/<id>` or the
dashboard. Tokens are not subject to CSRF (they are not ambient browser credentials). Expired
tokens are rejected and shown as `expired` in the token list.

Every non-public route is guarded by a centralized default-deny permission map
(`netmon/roles.py`) with a route/method coverage test. System roles:

| Role | Summary |
|---|---|
| `owner`, `admin` | Full control including token issuing. |
| `security_admin` | Security operations, rules, capture, response, audit, tokens read; **cannot issue/revoke tokens**. |
| `analyst` | Sanitized telemetry + raw packets/workbench, alerts/cases/suppressions, PCAP analysis, AI use, evidence capture; no containment execution or token/rule administration. |
| `responder` | Analyst permissions plus active containment execution (`response:execute`). |
| `viewer` | Sanitized read-only telemetry/alerts/rules/config/metrics/fleet; no raw packets, cases, audit, tokens, or mutations. |
| `auditor` | Viewer-safe telemetry plus audit read/verify/export, cases read/export and token metadata read. |
| `integration` | Ingest (`ingest:write`) and read-only telemetry/alerts/rules/config. |

Tokens may be narrowed further with `scopes` (a subset of the role permissions); unknown or
out-of-role scopes are rejected with `400`. Use `expires_in_days` (1–3650) for automatic expiry.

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
For production, use the complete hardened [`deploy/nginx/wirepulse.conf`](../deploy/nginx/wirepulse.conf)
(or [`deploy/Caddyfile`](../deploy/Caddyfile)) and set `NETMON_ENV=production`,
`NETMON_ALLOWED_HOSTS`, and `NETMON_TRUSTED_PROXIES=127.0.0.1,::1`.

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

`GET /healthz` is unauthenticated and returns `200 {"status": "ok", "version": "4.0.0", "paused": false, ...}`.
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

- [ ] For internet-facing use, follow the production section above: `NETMON_ENV=production`, `NETMON_ALLOWED_HOSTS`, `NETMON_TRUSTED_PROXIES`, and `--check-production`.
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
