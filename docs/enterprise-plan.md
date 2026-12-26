# Viaduct Enterprise Plan (Final)

Date: 2026-12-22 (status updated 2026-12-24)
Status: Approved direction. Phase 0 and Phase 1 are done: per-node E2E keys
(ADR 0004), enrollment/renewal audit events, HTTP listener hardening, optional
dashboard TLS, explicit plain-HTTP dashboard opt-in, separated
offline-root/intermediate signer and short-lived renewable node certificates
(ADR 0005), and automated per-node key rotation with one-epoch overlap
(ADR 0006). Phase 2 identity and policy is in progress: the deny-by-default
policy engine, hash-chained audit, OIDC/RBAC admin API and console (ADR 0007,
ADR 0008, ADR 0009), durable hashed sessions, local break-glass, per-IP admin
failure limits and the audit read/verify API (ADR 0011) are done. Data-plane
egress policy enforcement is done (ADR 0010). The remaining Phase 2 gap is
per-user/per-device data-plane credentials. The product direction is recorded
in `docs/product-strategy.md`. Nothing in this document is a certification
claim.

## 1. Honest baseline

What Viaduct has today:

- One Go binary for relay, agent, client and Windows TUN. About 21k lines.
- Mutual TLS with a private CA, HMAC challenge tokens, AES-256-GCM end-to-end
  between client and agent with per-session keys and strict sequence numbers.
- One active egress node plus a FIFO standby queue with health-based
  automatic failover, per-node enrollment and revocation, and direct fallback
  so the client stays online when the tunnel is down.
- A reference deployment with one relay, one active node and a standby queue.
  The relay host is a single point of failure by design.
- Verification: unit and integration tests, race tests, fuzz targets, seeded
  fault schedules, Docker topologies, WSL virtual hardware and a soak script.

What it is not today:

- It is not multi-user. There is one client role, one shared client token, and
  one shared `e2e_key` for all enrolled nodes.
- It has no identity provider, SSO, MFA, RBAC or per-user policy.
- The relay dashboard is read-only with a bearer token. It requires TLS or a
  loopback listen; plain HTTP elsewhere needs explicit opt-in. The health
  listener exposes `/status` on loopback.
- The enrollment CA key lives on the relay host.
- State is JSON files with mtime reload; there is no database, backup or
  restore tooling.
- No HA relay, signed releases, SBOM, external security audit or compliance
  evidence.

Rating before this work: junior to mid-level. The protocol and testing are
solid. The product, identity, operations and assurance layers are missing.

## 2. Positioning and demand

**Position:** a self-hosted zero-trust access and egress platform for small
teams, labs and privacy-conscious operators. Key difference from a classic
VPN: access is granted per identity and policy, the relay forwards ciphertext
only, and any spare device can be an egress node with one link.

**Why the demand is real:**

- NIST SP 800-207 defines ZTA around a Policy Engine, Policy Administrator
  and Policy Enforcement Point, with continuous verification instead of
  one-time network trust. The 2025 NIST SP 1800-35 practice guide shows the
  same core components and warns that identity, endpoint and analytics feeds
  are required for real policy decisions.
- NCSC ZTNA guidance says access must be explicitly authorized from multiple
  independent signals about user identity, device identity and health, that
  decisions are continual, and that ZTNA depends on a wider identity and
  monitoring foundation.
- The 2026 Versa ZTNA survey reports adoption driven by user experience (47%)
  and security (37%), with regulated sectors driven by attack-surface
  reduction (69% healthcare, 65% financial). Only 54% verify identity more
  than once at login, and best practice lags across all eight measured
  capabilities. That gap is the opening for a product that makes continuous
  verification and audit easy to adopt.
- OWASP ASVS 5.0 (section 16) gives concrete logging and monitoring
  requirements that buyers and reviewers ask for.

**Value tiers:**

1. **Team access** (highest willingness to pay). SSO login, device
   enrollment, per-user and per-group policy, audit export, admin console,
   TLS everywhere, support for managed relays.
2. **Resilient egress** (differentiator). Keep the node queue and failover,
   add per-device keys, multi-relay failover and link-quality steering.
3. **Privacy and sovereignty** (self-hosted niche). No third-party cloud
   dependency by default, local-first secrets, opt-in telemetry only.
4. **Developer experience** (demand driver). One-command install, one-click
   join links, clear status, quiet upgrades.

## 3. Target architecture (v2)

Map to NIST SP 800-207 components:

- **Policy Engine (control plane):** evaluates identity (OIDC claims), device
  (enrollment state, key age, health), resource (target host/port set) and
  environment (time, relay posture). Returns allow, deny or require
  re-auth. Logs every decision.
- **Policy Administrator:** creates session grants, issues short-lived
  session certificates/keys, tells enforcement points to open or close a
  path.
- **Policy Enforcement Point:** the existing relay data path plus the client
  proxy and node. It enforces per-stream allows, not just "is this peer
  authenticated".
- **Supporting feeds:** identity provider, audit store, node health
  telemetry, admin configuration. All optional for the single-user mode so
  single-user deployments keep working.

Planned technical changes:

- **Key isolation.** Replace the shared `e2e_key` with per-agent keys and a
  per-session key agreement mediated by the control plane. Keep the relay
  blind to payload keys. Add key IDs and rotation with overlap.
- **Identity.** OIDC authorization code + PKCE for the admin console and
  clients; device enrollment bound to a user; short-lived device tokens;
  RBAC roles: owner, admin, operator, auditor, viewer.
- **Policy.** Declarative resource/policy file (YAML or JSON) with deny by
  default, target allowlists per group, and explicit node selection rules.
  The relay maps tokens to subjects, distributes digest-checked policy
  snapshots and audits decisions; the active agent enforces each `OPEN`.
- **Audit and SIEM.** Current JSONL audit becomes a documented schema with
  event IDs, severity and retention. Add hash chaining, syslog/HTTP export,
  and admin UI filtering. Never log payload or secrets.
- **TLS control plane.** Dashboard and admin API over TLS with short-lived
  sessions, CSRF protection, secure cookies, and optional local CA. Plain HTTP
  only in explicit local-only mode.
- **Separated signer.** Move the enrollment CA key to an offline or separate
  signer process. The relay holds at most a limited intermediate.
- **Resilience.** Multi-relay control plane (active/active stateless relays
  behind a shared store), agent multi-homing, health checks, graceful drain,
  backup/restore tooling.
- **Observability.** Prometheus metrics, OpenTelemetry traces (opt-in),
  structured logs, health endpoints with readiness and liveness separation.
- **Clients.** Windows service, Linux systemd, macOS launchd, Android
  foreground service, plus a signed auto-update channel.
- **Supply chain.** Reproducible builds, signed binaries and Docker images,
  SBOM (CycloneDX), dependency review, `govulncheck`, CodeQL and OpenSSF
  Scorecard.

## 4. Final roadmap and exit criteria

### Phase 0: Truth reset and governance (implemented in this branch)

- Rewrite docs to state what is and is not proven. Add this plan, threat
  model, security policy, contributing guide, code owners and ADRs.
- Add audit logging, auth and dashboard failure rate limits, opt-in
  geolocation, and CI security checks.
- Exit criteria: docs match code; `go test ./...` passes; CI includes
  `govulncheck` and CodeQL; no unverified enterprise claims remain.

### Phase 1: Security foundations (complete)

- Per-device E2E keys with key IDs: done (ADR 0004). Automated per-node key
  rotation with one-epoch overlap: done (ADR 0006).
- Enrollment mint/use/revoke, certificate renewal and admin actions are
  audited; audit events for node connect/queue already exist.
- HTTP listeners have header limits, method guards and security headers;
  dashboard TLS is opt-in. Plain HTTP is allowed only on loopback or with the
  explicit `dashboard_allow_plain_http: true` risk acceptance.
- Offline root CA and intermediate relay CA; short-lived node certificates
  (default 30 days) with token-authenticated renewal: done (ADR 0005).
- Geolocation remains strictly opt-in and off by default.
- Exit criteria: key compromise of one node does not expose another node's
  traffic; replay and downgrade tests pass; threat model updated and tested.
  Phase 1 exit criteria are met for the current scope.

### Phase 2: Identity and policy MVP

- OIDC login (Google Workspace, Microsoft Entra, Okta or generic): done
  (ADR 0009). Local one-time break-glass admin login (CLI-issued hashed token,
  short TTL, owner session capped at one hour, per-IP failure limit): done
  (ADR 0011). MFA is delegated to the IdP.
- RBAC: done (`internal/rbac`). Per-group target allowlists are expressed as
  policy rules; the console edits policy JSON, not per-rule forms yet.
- Admin API and console with TLS, session cookies, CSRF/Origin checks and
  audit on every write: done. Sessions use hashed IDs; an optional atomic
  0600 `session_store` keeps them across a single-relay restart (ADR 0011).
  Multi-replica session sharing and a distributed revocation list are not
  built.
- Policy engine package with table-driven tests: done (ADR 0007).
  Dry-run connection check API and console form: done (ADR 0010). Audit
  read/verify API (`audit.read`) and console audit panel: done (ADR 0011).
  Node/enrollment/role admin APIs remain open.
- Data-plane egress policy enforcement: done (ADR 0010). The relay maps
  client tokens to subjects (`client_subject`, `client_identities`) and
  pushes digested snapshots. The active agent resolves targets, evaluates
  every candidate IP, reports every decision for relay audit and returns
  `policy_denied`. Denied traffic never falls back direct; enforcement also
  disables direct fallback while fresh relay status says it is on. Outdated
  agents and clients are rejected by an enforcing relay.
- Exit criteria (partially met): a team of 5 users with 2 roles and 3 target
  groups can sign in with OIDC, save policy rules through the admin API, and
  inspect recent audit decisions through the `audit.read` API; traffic is
  filtered per connection with audited decisions. Policy subjects on the data
  path are bearer-token subjects, not per-user OIDC logins or devices; policy
  editing is still JSON text; node/enrollment/role APIs are not built.

### Phase 3: Data plane v2 and resilience

- Workload identity (CI OIDC/mTLS), per-user or per-device data-plane
  credentials, and device posture.
- Multi-relay registration, health, graceful drain and session migration.
- Resumable stream option and better backpressure under loss.
- Backup and restore of state; migration from JSON files.
- Exit criteria: killing any one relay does not drop active sessions beyond
  a bounded reconnect window; restore drill passes.

### Phase 4: Clients and operator experience

- Windows service and installer; Linux packages; macOS and Android clients.
- Signed auto-update with rollback and channel pinning.
- Guided onboarding with device posture checks and a self-service device
  list (revoke, rename, view last seen).
- Exit criteria: a non-technical user installs and connects in under five
  minutes on each supported platform.

### Phase 5: Production hardening and assurance

- Load and soak tests with published numbers; failure injection matrix.
- Threat-model-driven penetration test by an external firm; fix findings.
- SBOM, signed releases, reproducible builds, dependency review, OpenSSF
  Scorecard, SECURITY.md and vulnerability disclosure process.
- Optional compliance mapping (SOC 2 / ISO 27001 readiness) only after
  evidence exists. No certification claims before an audit.
- Exit criteria: external test report with no open high or critical issues;
  release artifacts verifiable with cosign; rollback tested.

### Phase 6: Commercial packaging (only if the goal is revenue)

- License and pricing, hosted control plane option, support terms, SLAs,
  docs site, migration guides from Twingate/Cloudflare/Tailscale-style tools.
- Exit criteria: three design partners deploy in production and pay or sign
  a letter of intent.

## 5. Execution plan for this branch (Phase 0 + first Phase 1 slice)

Implemented now:

1. `internal/audit`: append-only JSON Lines audit logger with 0600 files,
   rotation at 8 MiB, field sanitization and concurrent-write safety. Wired
   into the relay with an optional `audit_log` config path. Events:
   `auth.success`, `auth.failed`, `auth.rate_limited`, `peer.replaced`,
   `dashboard.auth_failed`, `dashboard.rate_limited`,
   `node.promoted`, `node.failover`, `node.switch`, `node.revoked`.
2. Per-IP failed-authentication limiter for the mTLS data port and for the
   dashboard API. Defaults: 10 failures per 300 seconds. Successful auth
   resets the key. Dashboard returns HTTP 429 with `Retry-After`. Config:
   `auth_max_failures` and `auth_failure_window_seconds`.
3. Geolocation lookup is now opt-in via `geo_lookup: true` and off by
   default, so no node public IP leaves the relay over plain HTTP unless the
   operator asks for it.
4. Governance documents: `docs/enterprise-plan.md`, `docs/threat-model.md`,
   `SECURITY.md`, `CONTRIBUTING.md`, `.github/CODEOWNERS` and the ADRs under
   `docs/adr/`.
5. CI security: `govulncheck` job added to CI; CodeQL workflow; Dependabot
   for Go modules and GitHub Actions.
6. Version bumped to `0.2.0-dev`. Existing deployments are untouched.

Review gates for this branch: `gofmt`, `go vet`, `go build`, full
`go test ./...`, targeted race tests, `govulncheck`, and a diff review.

Next phase: workload identity and per-device data-plane credentials, signed
audit checkpoints, then remaining Phase 3 reliability and assurance work
(multi-relay failover, backup/restore, external pentest, SBOM, signed
releases). Identity and policy: OIDC, RBAC, admin API, deny-by-default policy
engine, data-plane enforcement by the active agent, durable admin sessions,
local break-glass, anti-replay/rate-limited admin endpoints, audit
read/verify and audit on every allow/deny decision are in place. Key rotation
with overlap completed Phase 1.

## 6. Risks and decisions that need the owner

- **Goal:** portfolio-grade project vs commercial product. This plan works
  for both, but Phase 6 only matters if revenue is the goal.
- **Scope discipline:** the identity and policy work is larger than the
  current codebase. Do not market features before their exit criteria pass.
- **Protocol changes:** per-session keys will break old clients. Use a
  version field and an explicit compatibility window.
- **Single-operator risk:** one maintainer is a bus-factor risk. Add a second
  reviewer or at least documented runbooks and release steps.
- **Budget:** external penetration testing and compliance audits cost money.
  Plan for them before making enterprise sales claims.
- **Legal:** deployment on third-party networks needs operator permission.

## 7. Metrics that prove progress

- Security: failed auth blocked ratio, time to revoke a node, percentage of
  traffic with per-session keys, open high/critical findings.
- Reliability: reconnect time after relay kill, failover time, p95 tunnel
  setup time, bytes lost on failover.
- Operations: mean time to restore from backup, audit events exported per
  day, percentage of admin actions audited.
- Product: time to first successful tunnel for a new user, active devices per
  team, weekly policy denials reviewed.

## 8. Sources

- NIST SP 800-207, Zero Trust Architecture (2020):
  https://nvlpubs.nist.gov/nistpubs/specialpublications/NIST.SP.800-207.pdf
- NIST SP 1800-35, Implementing a Zero Trust Architecture (2025):
  https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.1800-35.pdf
- NCSC, Zero Trust Network Access reference architectures and guidance:
  https://www.ncsc.gov.uk/collection/zero-trust/zero-trust-network-access-ztna/ztna-reference-architectures
  and https://www.ncsc.gov.uk/sites/default/files/2026-05/NCSC-Zero-Trust-Network-Access-(ZTNA)_0.pdf
- Versa Networks, 2026 ZTNA Diagnostic Survey Report:
  https://versa-networks.com/documents/annual-reports/report-ztna-2026.pdf
- OWASP ASVS 5.0:
  https://raw.githubusercontent.com/OWASP/ASVS/v5.0.0/5.0/OWASP_Application_Security_Verification_Standard_5.0.0_en.pdf
