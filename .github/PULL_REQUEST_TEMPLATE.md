## Summary

<!-- What does this PR change and why? Link related issues: Fixes #123 -->

## Type of change

- [ ] Bug fix
- [ ] New feature (detector, rule, notification channel, AI provider, API, UI)
- [ ] Documentation / packaging / CI
- [ ] Security hardening
- [ ] Breaking change (explain below and update CHANGELOG)

## How has this been tested?

<!-- Commands run, tests added, manual verification (e.g. replay of samples/demo.pcap). -->

## Checklist

- [ ] `ruff check netmon tests scripts advanced_packet_monitor.py pcap_analyzer.py` passes
- [ ] `python3 -m pytest -q` passes (new behavior has tests)
- [ ] Existing CLI flags, env vars, Basic auth and `/api/full-stats` shape remain compatible
- [ ] Docs updated (`README.md`, `docs/`, `docs/openapi.yaml` for API changes)
- [ ] `CHANGELOG.md` updated under `Unreleased` (for user-facing changes)
- [ ] No real packet captures, credentials, API keys or personal data are included
- [ ] New detection rules are documented in `docs/RULES.md` and mapped to MITRE ATT&CK
- [ ] I have only captured/tested on networks I own or am authorized to monitor
