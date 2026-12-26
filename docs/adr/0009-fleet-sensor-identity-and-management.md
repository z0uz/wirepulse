# ADR-0009: Fleet Sensor Identity, Enrollment and Signed Management

| Field | Value |
|---|---|
| Status | Proposed |
| Date | 2026-12-23 |
| Deciders | Architecture, Security, Platform, Ops (TBD) |
| Related | E3.4–E3.7, E3.8, E4.1, TM-FLEET-01–05 |

## Context

Distributed fleet currently uses `netmon/fleet.py`: sensors register on the hub, receive a
`nms_...` key (stored hashed at hub), and POST heartbeats/alerts with sensor ID/key headers. It is
simple and works for small trusted deployments, but lacks mTLS/per-sensor certificates, key
rotation/revocation workflow, anti-replay timestamps/nonces, signed configuration/software updates,
durable spooling on disconnect, and per-site/tenant management. Enterprise fleets across sites/VPCs
need strong device identity and remote lifecycle management without giving sensors inbound shells.

## Decision Drivers

- Strong per-sensor identity with rotation/revocation/expiry and tenant/site scoping.
- Replay/spoof resistance and signed event/config/update integrity.
- Outbound-only sensor connectivity; hub must not expose inbound remote shell.
- Durable buffering/backpressure and observable loss during outages.
- Works for thousands of sensors with staged rollout/rollback and audit.

## Options Considered

| Option | Pros | Cons | Decision |
|---|---|---|---|
| Shared per-sensor bearer key (current) | Simple | Replayable, no mTLS, rotation/revocation basic, trust weak for internet | Upgrade path only / dev mode |
| Per-sensor client certificates (mTLS) + enrollment token | Strong identity, revocation/rotation, standard PKI, outbound-only | Cert lifecycle/CA ops; CRL/OCSP or short-lived certs | **Recommended** |
| OIDC client credentials/JWT per sensor | Standard token ecosystem | Requires IdP dependency; device identity less strong than mTLS | Optional alternative for cloud-native |
| VPN-only with shared key | Network isolation helps | Still need app identity/revocation; complex per-sensor VPN | Network defense layer, not sole identity |

## Decision

Adopt **per-sensor mTLS certificates issued by a dedicated sensor CA** (or customer PKI), with a
one-time enrollment token short TTL to bootstrap certificate signing; certificates short-lived and
rotatable, revocable immediately. All sensor→hub traffic uses HTTPS over TLS with mutual auth.
Events/config/updates include signed envelopes with timestamp/nonce/idempotency ID to prevent
replay; hub enforces per-sensor/site/tenant scoping and rate limits. Introduce a sensor management
plane: desired-state config versions (interface, BPF/filters, capture profile, rules, sampling,
tags), signed config bundles, staged rollout with health checks and rollback; software update
packages signed and verified by sensor; telemetry for packet rate/drops/queue/backpressure. Sensors
keep a bounded encrypted local spool with loss accounting. Remote actions are limited to
allowlisted lifecycle commands (restart capture, reload config, rotate cert) queued and audited;
no arbitrary remote shell. Retain bearer-key mode as explicit dev/legacy option with warning if
possible.

## Consequences

- **Positive:** Strong device trust, internet-safe sensors, rotation/revocation, signed config/updates, fleet observability, tenant/site scoping.
- **Negative / costs:** PKI/CA/enrollment UX, certificate rotation/monitoring; signed update infrastructure; durable sensor spool storage; more tests.
- **Neutral / follow-ups:** Customer-managed PKI vs built-in CA per deployment; model supports cloud/VM/sensor appliance.

## Security, Privacy, and Compliance

- TLS 1.2+/mTLS required; certificate pinning/CA validation; private keys protected on sensor (TPM/keystore/file perms), never sent to hub.
- Enrollment tokens single-use/short TTL; revocation propagates quickly; audit enroll/revoke/rotate; expired/revoked cert rejected.
- Signed events/config/update bundles verified before apply; rollback on failed health check; no unsigned updates; anti-replay window/cache.
- Hub validates sensor payload schema/size/alert count/rate; sensor-supplied alert content treated untrusted (no auto-response execution).
- Sensor spool may contain sensitive metadata/alerts: encrypted at rest, bounded, retention/tenant policy; no raw payloads uploaded by default unless configured with explicit policy.
- No inbound remote shell from hub; management commands least privilege and audited.

## Migration and Rollout

1. Design CA/cert/enrollment flow and API; add compatibility layer for existing bearer-key sensors with deprecation warning.
2. Implement mTLS on hub/edge, sensor cert rotation/revocation; add replay/idempotency and schema validation.
3. Add sensor inventory/tags/site/tenant in DB, heartbeat/telemetry metrics, durable spool/backoff.
4. Add signed config desired-state reconciliation and staged rollout; then signed binary/package update.
5. Test with containerized sensors, network partition/outage, expired/revoked cert, replay attempt, and upgrade rollback.

## Verification

- mTLS handshake, expired/revoked/wrong-CA cert rejection, enrollment token single-use/expiry, rotation/replay tests.
- Schema/size/rate abuse tests for heartbeat/alerts; tenant/site isolation tests.
- Outage spool/replay/idempotency and loss accounting tests.
- Config/update signature verification, staged rollout/rollback, no-shell boundary tests.
- Scale test for sensor count/heartbeat/ingest fan-in.

## Open Questions

- Built-in sensor CA vs customer PKI vs both per tenant?
- Sensor spool storage encryption/key management model?
- Update distribution mechanism (hub relay vs artifact registry/CDN) and offline/air-gap support?
- Minimum sensor hardware/OS matrix and certificate renewal automation?
