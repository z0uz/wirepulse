# Governance

WirePulse is a **maintainer-led open-source project** licensed under the MIT License. This document
explains how decisions, contributions, and releases are handled so the project stays predictable,
secure, and welcoming.

## Maintainers

- **Project lead / maintainer:** Zaher El Siddik ([@z0uz](https://github.com/z0uz))
- Additional maintainers may be added by nomination and agreement based on sustained, high-quality
  contributions, security judgment, and community stewardship.

Maintainers are responsible for:

- Reviewing and merging pull requests, with extra scrutiny for security-sensitive changes.
- Triage of issues and security reports, and coordinating security releases.
- Release tagging, artifact publishing, and keeping CI/security checks healthy.
- Protecting the project's legal/ethical scope: authorized network monitoring only.
- Keeping architecture decisions and the threat model current.

## Decision making

- Day-to-day technical decisions use **lazy consensus** in issues/PRs: if no maintainer objects and
  CI/review requirements are met, changes can merge.
- Significant or hard-to-reverse architecture/security decisions use **Architecture Decision
  Records** in [`docs/adr/`](docs/adr/README.md) and the threat model in
  [`docs/security/THREAT_MODEL.md`](docs/security/THREAT_MODEL.md).
- Maintainers make final decisions when consensus is unclear; decisions and rationale should be
  documented in the relevant issue, PR, or ADR.
- Security issues follow the private reporting and coordinated disclosure process in
  [`SECURITY.md`](SECURITY.md).

## Contributions

- Follow [`CONTRIBUTING.md`](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
- Pull requests need CI green (lint, tests, Rust, security, Docker) and maintainer review.
- No CLA is currently required; contributions are accepted under the MIT License (inbound =
  outbound).
- Breaking changes to CLI flags, environment variables, API shapes, or storage schemas require
  documentation, a `CHANGELOG.md` entry, and migration/rollback notes where practical.
- Be respectful of the project's ethical scope: this tool is for authorized network monitoring,
  defensive security, education, and research on networks you own or have permission to monitor.

## Releases

- Semantic versioning (`MAJOR.MINOR.PATCH`) and a `CHANGELOG.md` release section.
- Release tags follow `vX.Y.Z`; the tag, `netmon.__version__` and `pyproject.toml` version must match.
- Releases publish Python distributions and multi-arch container images from CI with SBOM/checksums
  and provenance/signing as pipeline hardening permits.
- Security fixes may be prepared privately and released with coordinated advisories when needed.

## Becoming a maintainer

Contributors who consistently show:

- high-quality code/tests/docs and careful reviews,
- sound security judgment and respectful collaboration,
- reliability in following through on issues/PRs, and
- alignment with the project's open-source and ethical mission

may be invited to help maintain the project. Maintainership is earned through participation, not
paid or assigned automatically.

## Scope changes and forks

The MIT License permits forks and independent distributions. Maintainers may decline features that
conflict with security, maintainability, licensing, or the project's legal/ethical scope. If a fork
diverges substantially, it should use a distinct name/identity to avoid confusing users.
