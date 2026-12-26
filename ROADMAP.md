# WirePulse Roadmap

WirePulse is an open-source, self-hosted network security console. This roadmap focuses on making
the project **safe, easy to run, and easy to contribute to**. Dates are intentionally not promised;
priorities are driven by security, usability, and community demand.

For the longer-term enterprise feature breakdown (multi-tenancy, HA data stores, compliance, etc.),
see [`TO_ENTERPRISE.md`](TO_ENTERPRISE.md), [`docs/security/THREAT_MODEL.md`](docs/security/THREAT_MODEL.md),
and [`docs/adr/`](docs/adr/README.md).

## Current baseline (v4.0.0+)

- [x] Live Scapy capture, replay, opt-in dumpcap PCAPNG backend, optional `tshark` dissection
- [x] 3-pane Wireshark-style workbench, display filters, streams, TLS keylog, diagnostics, PCAP Lab
- [x] Built-in MITRE ATT&CK detections, behavioral baselines, fingerprints, Sigma/Suricata import
- [x] Threat-intel feeds, notifications, AI analyst (local Ollama or opt-in external providers)
- [x] Incident case locker, STIX 2.1 export, hash-chained audit log + anchors
- [x] Guarded active containment (`record`/webhook/firewall), fleet hub, optional storage export
- [x] OIDC SSO, signed sessions, CSRF, login throttling, PBKDF2/scrypt passwords
- [x] Centralized default-deny RBAC (8 system roles) and scoped/expiring API tokens
- [x] Internet-facing production hardening: trusted proxies, allowed hosts, HTTPS enforcement,
      fail-closed production checks, nginx/Caddy/Docker/systemd assets
- [x] 280+ tests, Rust core/sensor baseline, CI/CodeQL/security/SBOM/fuzz/soak checks

## Near-term (open-source stabilization)

- [ ] **Strict CSP / XSS cleanup**
  - Remove inline `on*` handlers and `unsafe-inline` script CSP directives.
  - Replace unsafe `innerHTML` patterns with safe DOM/text rendering and add an XSS regression corpus.
- [ ] **Identity hardening**
  - MFA/WebAuthn + recovery codes for local/break-glass accounts.
  - Server-side session registry/revocation, idle/absolute timeout controls, session list.
  - Admin-defined roles and token rotation/last-used metadata.
- [ ] **Audit durability**
  - Periodic off-host signed checkpoints + WORM object storage support (S3 Object Lock/MinIO).
  - Alert on anchor/checkpoint failure instead of best-effort writes.
  - Backup/restore scripts and documented DR drill.
- [ ] **Release supply chain**
  - Release artifacts with SBOM, checksums, container provenance and signing.
  - Keep dependency/CVE scanning and security advisory process green.
- [ ] **Community & docs**
  - Keep architecture, deployment, API, threat model and ADR documentation current.
  - Good-first-issue backlog, example rules, contribution guide validation.
  - Optional GitHub Discussions for usage/design questions.

## Later / demand-driven

- Expanded protocol and stream parity (Rust/ScaPy parity corpus, HTTP/2/3/QUIC, SMB, etc.)
- PostgreSQL/ClickHouse/object storage/Redis + durable worker queue for multi-node deployments
- Fleet sensor mTLS enrollment, signed config/updates, durable sensor spooling
- Plugin/extension boundary (out-of-process/sandboxed) and richer API/SDK/CLI
- Playbooks/approval workflows and additional response adapters (cloud security groups/EDR)
- Kubernetes Helm chart / Terraform modules / air-gapped packaging

## Not planned for the open-source core by default

Multi-tenant SaaS isolation, compliance certification (SOC 2/ISO), 24/7 commercial SLA/support,
and commercial licensing packaging are enterprise/deployment-specific concerns. They are described
in `TO_ENTERPRISE.md` as optional paths, not open-source launch blockers.

## How to influence the roadmap

- Open an issue using the feature request template; include the use case and deployment constraints.
- For larger changes, open a design discussion/issue first so maintainers can agree on scope.
- Security issues: follow [`SECURITY.md`](SECURITY.md); do not open public issues for vulnerabilities.
- Roadmap items are not commitments or dates; security fixes and maintainer capacity take priority.
