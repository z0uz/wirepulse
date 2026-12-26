# Contributing to WirePulse

Thanks for your interest in improving WirePulse! This guide covers how to set up a
development environment, the conventions we follow and how to submit changes.

## Code of Conduct

By participating you agree to uphold our [Code of Conduct](CODE_OF_CONDUCT.md). Report
unacceptable behavior to the maintainer listed in that document.

## Ways to contribute

- **Bug reports** — use the bug report issue template; include your OS, Python version, exact
  command, logs (`~/.local/share/netmon/netmon.log`) and, if possible, a synthetic capture or
  the steps to reproduce with `samples/demo.pcap`.
- **Detection rules** — new built-in rules and JA3 fingerprints are very welcome. Include a
  sample event and a test.
- **Features & docs** — open an issue first for larger changes so we can agree on the design.
- **AI providers & notification channels** — small, well-tested additions to `netmon/llm.py` and
  `netmon/notify.py` are welcome.

## Development setup

Requires Python 3.10+ (3.13 recommended; CI runs 3.10–3.13). System tools `tshark` and `tcpdump` are optional but
used by some tests and the PCAP analyzer.

```bash
git clone https://github.com/z0uz/wirepulse.git
cd wirepulse
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pip install -e .
pre-commit install   # optional: runs ruff on commit
```

Run the checks:

```bash
make test      # pytest
make lint      # ruff
make smoke     # CLI + replay smoke tests
make coverage  # pytest with coverage report
```

Or directly:

```bash
python -m pytest -q
ruff check netmon tests scripts advanced_packet_monitor.py pcap_analyzer.py
python scripts/check_openapi_routes.py
```

Live capture requires root/`CAP_NET_RAW`; everything else (PCAP analysis, replay, tests) works
without privileges. **Only capture on networks you own or are authorized to monitor.**

## Project conventions

- **Python 3.10+ compatibility**: target Python 3.10 (CI covers 3.10–3.13); keep new code
  readable and avoid unnecessary syntax/new heavy dependencies.
- **Style**: Ruff rules `E4`, `E7`, `E9`, `F` (see `[tool.ruff]` in `pyproject.toml`). Line length
  limit is 140. Keep new code type-annotation friendly where it helps readability.
- **No new required heavy dependencies** without discussion. Optional features should degrade
  gracefully when a package or binary is missing (see `waitress`, `maxminddb`, `brotli`, `tshark`).
- **Secrets never stored or displayed**: cleartext credential findings are redacted by design.
  Never log raw credential values or send them to LLMs.
- **Backward compatibility**: keep existing CLI flags, environment variables, Basic auth, and
  the `/api/full-stats` response shape working. Add, don't break.
- **Thread safety**: capture, detection and web threads run concurrently. Guard shared state
  with `monitor_data['lock']` or the owning component's lock. Never block packet processing on
  network I/O (use the notification queue).
- **Dashboard** uses self-hosted static JS (`netmon/static/app.js`) with no external CDNs.
  Use the `apiFetch()` wrapper (adds the CSRF token) for mutations and escape untrusted values
  with the existing HTML-escaping helpers. Strict CSP/XSS cleanup is an active roadmap item.
- **Rules** live in `netmon/rulepacks/builtin.yml`; thresholds are gated by the detection engine
  using `config` values, so built-in rules should not hard-code numeric thresholds that duplicate
  config (override via `when:` only for non-threshold conditions).
- **Commits**: short imperative subject lines (`Add DNS tunneling detector`), focused commits.
  Reference issues with `Fixes #123`.

## Tests

- Put tests in `tests/test_*.py`; `tests/conftest.py` isolates `NETMON_DATA_DIR` in a temp folder.
- Mock network calls (`requests`, `smtplib`) — tests must run offline and quickly.
- For web tests, use Flask's `test_client()`; see `tests/test_web_v3.py`, `tests/test_rbac.py`,
  and `tests/test_production_hardening.py` for auth, RBAC, CSRF, token, proxy and lockout examples. Remember to restore `web.AUTH` and any singleton state in fixtures.
- For new detection rules or detectors, add a test in `tests/test_detections.py` that feeds
  synthetic `packet_info` dicts with a controlled `now` timestamp.
- New endpoints need tests and an entry in `docs/openapi.yaml` and `docs/API.md`.

## Adding a detection rule

1. Append the rule to `netmon/rulepacks/builtin.yml` with the next free `NETMON-NNN` id.
2. Map it to at least one MITRE ATT&CK technique (add the technique to `netmon/mitre.py` if it is
   new).
3. Document it in the built-in rules table in `docs/RULES.md`.
4. Add or extend a test in `tests/test_detections.py`.

## Adding an LLM provider or notification channel

- LLM providers: add a `_chat_<provider>` / `_stream_<provider>` pair in `netmon/llm.py`, extend
  provider auto-detection, and add mocked `requests` tests in `tests/test_llm.py`.
- Notification channels: subclass `notify.Channel` in `netmon/notify.py`, register it in
  `channels_from_config()`, document the env vars in `docs/DEPLOYMENT.md`, and add a test in
  `tests/test_notify.py`.

## Pull request process

1. Fork the repo and create a feature branch from `main` (`feature/...` or `fix/...`).
2. Keep the PR focused; update docs, `CHANGELOG.md` (`Unreleased` section) and tests.
3. Ensure CI is green: lint, tests on Python 3.10–3.13, CLI/API smoke tests, Docker build.
4. Fill in the pull request template and describe the change and how you tested it.
5. A maintainer will review. Security-sensitive changes may get extra scrutiny.

## Reporting security issues

Please do **not** open public issues for vulnerabilities. Follow the process in
[SECURITY.md](SECURITY.md#reporting-a-vulnerability).

## License

By contributing you agree that your contributions are licensed under the MIT License (see
[LICENSE](LICENSE)).
