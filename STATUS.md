# Status

Updated: 2026-12-26. Version: 0.2.0-dev (pre-1.0).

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
- Data-plane egress policy enforcement (ADR 0010): the relay binds client
  tokens to authenticated subjects and pushes digested policy snapshots to
  agents. The active agent evaluates the resolved destination for each open,
  reports every decision for relay audit, and denies with `policy_denied`.
  Denied connections and tunnels while relay status says enforcement is on
  never fall back to a direct connection. Outdated agents and clients are
  rejected by an enforcing relay. The relay writes one `policy.decision`
  audit record per evaluated connection open with the authenticated actor.
  Relay and client dashboards show policy status.
- Append-only hash-chained JSONL audit log with offline verification
  (`viaduct audit verify`) and legacy-prefix support (ADR 0008).
- Optional admin plane (ADR 0009, ADR 0011): OIDC authorization code + PKCE
  login, RS256 ID token verification, RBAC roles (viewer, auditor, operator,
  admin, owner), server-side sessions with hashed IDs, an optional 0600 atomic
  durable session store, one-time local break-glass owner tokens (hashed file,
  short TTL, CLI), per-IP login and break-glass failure limits, CSRF and Origin
  checks, policy GET/PUT API, dry-run policy check API, audit read and verify
  API for `audit.read`, a static console with policy, connection test, audit
  and break-glass panels, and audit of every admin action. Non-loopback admin
  listeners require TLS; the admin block requires `audit_log`.
- Per-IP auth/dashboard/admin failure limiting, opt-in geolocation, opt-in
  public-IP echo lookup (`public_ip_lookup`, off by default), dashboard TLS or
  explicit plain-HTTP opt-in.
- Byte-based, auto-tuned, memory-bounded flow control (`internal/flow`):
  negotiated via `byte_flow_control` on `SESSION_INIT`/`SESSION_ACK` with
  per-stream `InitialWindow` on `OPEN`/`OPEN_OK` (4 MiB initial, 8 MiB max,
  32 MiB shared session cap across 1,000 concurrent streams). Falls back
  cleanly to legacy 16-frame mode with older peers; zero relay change required.
- Built-in sensitive-destination deny (`internal/policy/sensitive.go`): blocks
  loopback, unspecified, link-local, cloud metadata (`169.254.169.254`,
  `fd00:ec2::254`, `metadata.google.internal`), RFC1918 private, IPv6 ULA,
  CGNAT, multicast, and IPv4-mapped IPv6 equivalents by default before allow
  rules run. Explicit opt-in via `allow_sensitive_destinations: true` in the
  policy JSON.
- Pipelined per-chunk propagation delay in `internal/wan` and
  `integration/proxy_test.go`, plus configurable throughput floor in
  `docker/e2e-test.sh` (`MIN_MIBPS`, default `0.50` MiB/s clean; the impaired
  overlay sets `0.10` MiB/s because the 45ms/1% link samples near
  0.2 MiB/s).
- Release pipeline draft (`.github/workflows/release.yml`, not yet tagged or
  published) with cross-compiles, `SHA256SUMS`, SPDX SBOM, keyless Cosign
  blob signing/verification, and `scripts/install.sh`.
- Phase 1 demand validation kit (`docs/validation.md`) and research/RICE log
  (`docs/research-log.md`). Flutterwave IP whitelisting confirmed in primary
  vendor docs; Safaricom Daraja partially confirmed (verify live portal during
  interviews).
- Reproducible Phase 0/2 benchmarks (`integration/bench_test.go`, results in
  [`docs/baseline.md`](docs/baseline.md)).
- CI: gofmt, vet, build, race tests, govulncheck, cross-compilation, CodeQL,
  Dependabot, Docker clean and impaired end-to-end tests.

## Verified

- Phase 2 foundations verification on 2026-12-26 (Windows `go1.27.5`, branch
  `phase2-foundations` branched from `phase0-baseline` at `862527e`):
  - `gofmt -l .`, `go vet ./...`, `go build ./...`: pass.
  - `go test -race -count=1 -cover` passed on `internal/flow` (80.2%),
    `internal/wan` (83.2%), `internal/policy` (86.4%), `internal/rbac` (100.0%),
    `internal/link` (82.8%), `internal/proto` (68.8%), `internal/agent` (51.6%)
    and `internal/client` (44.5%).
  - `FuzzWindowUpdates` (`-fuzztime=3s`): 501,480 execs, 0 failures.
  - `go test -count=1 -timeout 3m ./integration`: pass (63.507s).
  - Byte-flow benchmark (`VIADUCT_BENCH=1`, `ConnectPolicy: "tunnel"`,
    `BytesDown` verified): 300 ms 1-stream warm 16 MiB reached **142.77 Mbps**
    (11.7x vs 12.23 Mbps baseline; clears 100 Mbps target). 300 ms 8 MiB cold
    reached 54.07 Mbps; 16 MiB cold 86.37 Mbps; 4 streams 208.29 Mbps.
    Memory remained `1.02 MiB` idle / `2.66 MiB` after 8 MiB download.
  - Simulated loss matrix (`VIADUCT_LOSS_BENCH=1`, `internal/wan`, 40 ms RTT,
    2 MiB): 0% = 135.67 Mbps, 1% = 11.95 Mbps, 5% = 4.58 Mbps, 10% = 2.70 Mbps
    (caveat: serial per-chunk sleep model, not real TCP SACK/congestion).
- Not yet proven on 2026-12-26: coverage on `internal/agent` (51.6%) and
  `internal/client` (44.5%) is still below the 70% target; release workflow
  and `scripts/install.sh` have not been run against a live tag/clean Linux
  host; no real-kernel `tc netem` loss benchmark yet; GitHub CI not yet run
  for `10cbb41` / `phase0-baseline` / `phase2-foundations`.
- Phase 0 baseline verification on 2026-12-26 (Windows `go1.27.5`, branch
  `phase0-baseline` branched from `feat/adr0011-admin-sessions-audit-api` at
  `10cbb41`):
  - `gofmt -l .`: clean; `go vet ./...`: pass; `go build ./...`: pass;
    `govulncheck ./...`: no vulnerabilities found.
  - `go test ./... -count=1 -cover`: all packages pass except
    `TestAndroidScriptShellSyntax` in `internal/nodewizard` (WSL and Git
    `bash.exe` are blocked inside the Windows sandbox).
  - `TestUnenforcedPolicyAllowsLegacyClient`: passed 200/200 runs under
    `-race` after adding `waitListening` in `internal/relay/relay_test.go`.
  - `go test -race -count=1 ./internal/link ./internal/config ./internal/agent ./internal/client ./internal/relay`: pass.
  - Baseline numbers recorded in [`docs/baseline.md`](docs/baseline.md):
    1-stream throughput is 85.46 Mbps (40 ms), 36.24 Mbps (100 ms),
    18.18 Mbps (200 ms), 12.23 Mbps (300 ms) and 9.19 Mbps (400 ms);
    fresh-stream loopback added latency is +2.24 ms p50 / +2.31 ms p95;
    stripped `windows/amd64` binary is 12.70 MiB.
  - Note: an initial benchmark run with default `tunnel_fallback` silently
    switched to `pc_direct` at 200 ms+ RTT (`tunnel is not ready`);
    `bench_test.go` now pins `ConnectPolicy: "tunnel"` and verifies
    `BytesDown` delta.
- Not yet proven on 2026-12-26: GitHub CI run for `10cbb41` /
  `phase0-baseline`, `TestAndroidScriptShellSyntax` on this host (sandbox
  blocked), Linux/macOS binary sizes, and loss/jitter matrix.
- Local verification on 2026-12-24: `gofmt`, `go vet`, `go build` and the
  full `go test ./... -count=1` suite pass on the current tree.
- CI on `main` runs the race suite, `govulncheck` (no known vulnerabilities on
  the pinned toolchain and dependencies), cross-compilation for four targets,
  and Docker clean plus impaired end-to-end tests. The latest `main` run
  passed all jobs.
- Dashboards and screenshots were refreshed from a real local relay, agent and
  client loopback topology with host-identifying fields masked.
- The key rotation path is covered by unit and integration tests: epoch
  derivation, rotation overlap, `/node-key`, relay key-id checks, agent
  refresh, client derivation and PEER_READY advertisement.
- Policy tests cover default deny, explicit deny precedence, subject and host
  wildcards, CIDRs, port ranges, protocol checks, validation, atomic save and
  audit of every decision. Audit tests cover chain creation, resume, tamper
  detection, legacy prefixes and offline verification.
- Data-plane policy tests cover config validation, snapshot chunk assembly
  and rejection, forged subject overwrite, allow and default-deny decisions,
  single audit records, counters, relay sync status, legacy peer rejection,
  SOCKS/HTTP denial mapping, and integration tests for allow, default deny,
  forged subjects and no direct fallback when the tunnel is lost. The policy
  enforcement integration tests run against a real relay, agent, client and
  origin over loopback.
- Admin tests use a local fake OIDC provider and cover login/PKCE, token
  signature/issuer/audience/nonce/expiry checks, rejected algorithms, role
  mapping and default role, RBAC deny on policy writes, CSRF and Origin
  checks, session expiry, strict policy save, audit events, durable session
  restart survival and store validation, break-glass issue/use/expiry/replay/
  rate limit, login rate limiting, audit filtering/pagination, rotated-log
  reads and tamper detection in the verify API. Config tests cover admin
  validation and paths.
- Local quality gates on the ADR 0011 tree: `gofmt`, `go vet`, `go build`,
  `go test ./... -count=1`, targeted race tests and the full CI run.

## Not yet done

- Policy limits: the active agent is the enforcement point, so a compromised
  agent can dial any destination and lie in its decision report. The relay
  cannot verify target dials without seeing payloads. Client identity is a
  bearer token mapped to subjects; there is no device attestation or per-user
  login on the data path. Policy is enforced per connection, not per packet.
- Admin gaps: no multi-replica session sharing or distributed revocation (the
  optional durable store is one local file per relay); no node/enrollment/role
  admin API yet; the console edits policy JSON rather than per-rule forms;
  audit read/verify covers the active file and one rotated predecessor, not
  older archives or signed checkpoints.
- Phase 3 remaining: multi-relay registration, graceful drain and session
  migration; backup/restore tooling; workload identity (CI OIDC/mTLS); signed
  audit checkpoints and decision receipts; resumable streams.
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
