# Support

WirePulse is community-supported open-source software provided under the MIT License. There is no
commercial SLA or guaranteed response time unless separately agreed in writing.

## Where to get help

- **Documentation**
  - [README](README.md) — quick start, features and configuration
  - [Deployment guide](docs/DEPLOYMENT.md) — production, Docker, systemd, reverse proxy, TLS
  - [Architecture](docs/ARCHITECTURE.md) — components, auth/RBAC, capture pipeline
  - [API & OpenAPI](docs/API.md) — REST API, authentication, curl examples
  - [Rules](docs/RULES.md) — detection rules and custom YAML
  - [AI setup](AI_SETUP.md) — Ollama and supported providers
  - [Integrations](docs/INTEGRATIONS.md) — external services and staging tests
- **Bug reports / feature requests** — use the GitHub issue templates. Include OS, Python version,
  exact command/config, logs with secrets redacted, and a synthetic capture or steps to reproduce.
- **Security vulnerabilities** — **do not** open a public issue. Follow
  [`SECURITY.md`](SECURITY.md#reporting-a-vulnerability) for private reporting.
- **Questions / ideas** — open a GitHub issue (or Discussions if enabled on the repository).

## Before opening an issue

1. Check the documentation and existing issues.
2. Update to the latest release and confirm the problem still occurs.
3. Run `python3 -m pytest -q` / `scripts/smoke_test.py` if relevant.
4. Redact credentials, API keys, webhook URLs and sensitive packet data from logs/captures.
5. Only test/capture on networks you own or are explicitly authorized to monitor.

## Supported versions

Security and bug fixes target the latest release line. See
[`SECURITY.md`](SECURITY.md#supported-versions); older versions may require upgrade before support.

## Deployment-specific support

External IdP, firewall, cloud/Storage, Kubernetes, or compliance requirements are deployment-specific.
The project provides documentation and optional adapters, not vendor support or regulatory
certification. For production hardening, see [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md), the
[threat model](docs/security/THREAT_MODEL.md), and [`TO_ENTERPRISE.md`](TO_ENTERPRISE.md).
