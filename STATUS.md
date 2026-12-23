# Status

Updated: 2026-12-22. Version: 0.2.0-dev (pre-1.0).

Viaduct is a self-hosted, end-to-end encrypted access and egress tunnel. It is
usable now for single users and small labs. It is **not** yet enterprise-ready,
audited or certified. This page lists what exists and what is still missing.

## Implemented

- Single Go binary for relay, agent, client and Windows TUN.
- Mutual TLS, challenge tokens, AES-256-GCM end-to-end sessions, remote DNS,
  TCP and UDP over SOCKS5, optional HTTP proxy and Windows TUN front end.
- Per-node certificates and tokens, Node Wizard single-use and shared links,
  standby queue, health-based failover, revocation, LAN relay candidates.
- Per-node derived E2E keys with `key_id` (ADR 0004).
- Separated offline root / relay intermediate CA and short-lived renewable
  node certificates (ADR 0005).
- Manual per-node key rotation with one-epoch overlap and automatic agent
  refresh via `POST /node-key` (ADR 0006).
- Deny-by-default policy engine with subject/destination rules, explicit
  deny precedence and audit of every allow/deny decision (ADR 0007).
- Append-only hash-chained JSONL audit log with offline verification
  (`viaduct audit verify`) and legacy-prefix support (ADR 0008).
- Per-IP auth/dashboard failure limiting, opt-in geolocation, dashboard TLS
  or explicit plain-HTTP opt-in.
- CI: gofmt, vet, build, race tests, govulncheck, cross-compilation, CodeQL,
  Dependabot, Docker clean and impaired end-to-end tests.

## Verified

- Full local test suite passes (`go test ./... -count=1`) and race tests pass
  in CI.
- `govulncheck ./...` reports no known vulnerabilities on the pinned toolchain
  and dependencies.
- Docker end-to-end runs pass in CI on the normal and impaired topologies.
- The key rotation path is covered by unit and integration tests: epoch
  derivation, rotation overlap, `/node-key`, relay key-id checks, agent
  refresh, client derivation and PEER_READY advertisement.
- Policy tests cover default deny, explicit deny precedence, subject and host
  wildcards, CIDRs, port ranges, protocol checks, validation, atomic save and
  audit of every decision. Audit tests cover chain creation, resume, tamper
  detection, legacy prefixes and offline verification.

## Not yet done

- Phase 2: OIDC identity, RBAC and admin API/console. The policy engine and
  decision audit exist, but data-plane enforcement is still Phase 3 work.
- Phase 3: policy enforcement in the data plane, multi-relay failover,
  backup/restore tooling.
- Phase 4: service installers, signed auto-update, guided onboarding.
- Phase 5: sustained load/soak numbers, external penetration test, SBOM,
  signed releases.
- Master-key rotation automation (per-node epoch rotation exists; changing
  the shared master key still needs re-enrollment).
- No external security audit; make no enterprise-ready, SOC 2 or ISO 27001
  claims.
- Physical hardware endurance (thermal, power, radio) and long-duration soak
  remain environment-specific and are not claimed.

See [`docs/enterprise-plan.md`](docs/enterprise-plan.md) for the roadmap and
[`docs/threat-model.md`](docs/threat-model.md) for residual risks.
