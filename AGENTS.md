# AGENTS.md — project memory for Viaduct

This file is the standing brief for every AI or human contributor. Read it
before making changes. Keep it short and accurate.

## North star

Build Viaduct into a genuinely strong, high-value, self-hosted zero-trust
access and egress platform that can serve thousands of users. It must be
production-ready and enterprise-grade in fact, not in marketing:
real security properties, real tests, real operations, and honest claims.
Product thesis (2026-12-22, five-round research loop): Viaduct is the
self-hosted zero-trust egress platform for people, workloads and AI agents.
It turns networks and devices the customer already owns into policy-controlled
exit points with verifiable proof: one binary, no client VPN driver, no public
inbound ports, relay sees ciphertext only, deny-by-default policy, and a
tamper-evident audit trail. Read `docs/product-strategy.md` before proposing
new features. Do not build a mesh VPN, a prompt/DLP firewall, or an L7 TLS
interception proxy. Keep the free core complete.

The step-by-step plan is in `docs/enterprise-plan.md`.

## Hard rules

- Never put private keys, tokens or passwords in docs, chat, commits or tests.
  `secrets/` and `run/` are gitignored. Test tokens only.
- Keep direct fallback: a client stays online when the relay is down.
- Do not claim "enterprise-ready", SOC 2, ISO 27001 or similar without an
  external audit and evidence. State what is proven and what is not.
- Do not keep personal deployment details, device names, hostnames, IPs,
  tokens or one-off operator scripts in the repository. Keep the product
  generic and repeatable for any operator.
- Prefer small, reviewable slices. Each slice needs tests, docs and a clean
  check run.
- Follow ASD-STE100 style in user-facing writing: short sentences, simple
  words, active voice. Say what was checked and what was not.
- Do not commit or push secrets. Do not force-push `main`.
- Go floor is set in `go.mod` (`go 1.26.12` at the time of writing). Raise it
  when `govulncheck` finds standard-library issues; also raise the
  `golang:` tag in `docker/Dockerfile`.

## Quality gates for every change

Run the smallest useful set, then the full set for protocol/security work:

```sh
gofmt -l .                 # must be empty
go vet ./...
go build ./...
go test ./... -count=1     # integration takes about 50s
"$(go env GOPATH)/bin/govulncheck" ./...
```

CI runs gofmt, vet, build, race tests, govulncheck, cross-compiles
(linux/amd64, linux/arm64, android/arm64, windows/amd64), Docker clean and
impaired end-to-end tests, and CodeQL. Keep `main` green.

## Architecture map

- `internal/relay` — rendezvous, pairing, node queue/failover, dashboard,
  health/wizard listener, audit wiring.
- `internal/agent` — egress node: relay dial loop, tunnel, stats, certificate
  renewal, key refresh, reachability reports.
- `internal/client` — SOCKS5/HTTP proxy, tunnel, local dashboard, fallback.
- `internal/link` — mTLS link and challenge-response auth.
- `internal/auth` — token envelopes and HMAC proofs.
- `internal/secure` — AES-256-GCM session layer and HKDF per-node keys.
- `internal/enroll` — wizard tokens, node credentials, revocation, renewal,
  key rotation, enrollment audit events.
- `internal/certgen` — CA, intermediate CA, leaf certificates, TLS configs.
- `internal/nodewizard` — public enrollment pages, install scripts, binaries.
- `internal/policy` — deny-by-default policy engine, subjects/destinations,
  audit of every allow/deny decision.
- `internal/rbac` — fixed admin roles and permissions.
- `internal/admin` — optional admin listener: OIDC login with PKCE, sessions
  (in memory or hashed durable store), per-IP failure limits, one-time local
  break-glass, CSRF/Origin checks, policy and audit read/verify APIs, static
  console, admin audit events.
- `internal/audit` — append-only hash-chained JSONL audit log with rotation,
  bounded filtering/pagination reads and offline `viaduct audit verify`.
- `internal/config` — strict config parsing and validation for all roles.
- `cmd/viaduct` — single binary: relay, agent, client, tun, init,
  node-init, enroll, ca, audit, admin, version, dns.

## Security invariants (keep these true)

1. The relay forwards ciphertext only; it never holds the E2E key for a
   session.
2. Each enrolled node gets its own HKDF-derived E2E key and `key_id`; legacy
   shared-key fallback is explicit. Key rotation uses epochs and a one-epoch
   overlap (ADR 0004, ADR 0006).
3. The root CA key can stay offline. The relay should hold only an
   intermediate CA (`viaduct ca intermediate`). Node certificates are
   short-lived (default 30 days) and auto-renew with the per-node token.
   See ADR 0005.
4. Audit and auth events never log tokens, wizard links, payloads or keys.
5. The dashboard needs TLS or loopback; plain HTTP on another address needs
   `dashboard_allow_plain_http: true` (explicit risk acceptance).
6. All HTTP listeners set header size limits, timeouts and security headers.
7. Auth and dashboard failures are rate limited per IP.
8. Egress policy is deny-by-default, explicit deny wins, and every policy
   decision is audited (ADR 0007).
9. Audit lines form a SHA-256 hash chain that `viaduct audit verify` checks
   offline (ADR 0008).
10. The admin listener requires `audit_log`, OIDC login (PKCE, state, nonce,
    RS256 ID token checks), roles from `role_map`/`default_role`, session
    cookies with CSRF and Origin checks on writes, and TLS for any
    non-loopback address (ADR 0009). Admin writes are audited. Optional
    `admin.session_store` persists only hashed session IDs with mode 0600 and
    atomic replacement; `admin.break_glass_file` enables a hashed, one-time,
    short-lived local owner token (ADR 0011). Admin login and break-glass
    failures are rate limited per IP. Audit reads and verification require
    `audit.read`.
11. Egress policy is enforced per open by the active agent (ADR 0010): the
    relay maps client tokens to authenticated subjects, pushes digest-checked
    snapshots and audits one `policy.decision` per report. Policy denials
    never fall back direct; direct fallback is also off while fresh relay
    status says enforcement is on; enforcing relays reject outdated agents
    and clients.

## Current roadmap state

- Phase 1 (demand validation): kit ready in `docs/validation.md` and
  `docs/research-log.md`; awaiting maintainer interviews (Gate G1: >=12/20 hit
  problem in last 6 months and >=8/20 agree to try a build). Do not start Phase 3
  until G1 passes and the maintainer approves.
- Phase 2 (foundations): largely complete locally on `phase2-foundations`
  (branched from `phase0-baseline` at `862527e`; CI/push pending):
  - per-chunk propagation delay in `internal/wan` and `integration/proxy_test.go`,
    plus throughput floor in `docker/e2e-test.sh`: done;
  - byte-based auto-tuned flow control (`internal/flow`, 300 ms 1-stream warm
    142.77 Mbps, legacy peer fallback, fuzzed): done;
  - built-in sensitive-destination deny (`internal/policy/sensitive.go`): done;
  - release workflow (`.github/workflows/release.yml`) and `scripts/install.sh`
    drafted (untagged / unpublished pending approval): done;
  - simulated loss matrix recorded in `docs/baseline.md`: done (re-measure on
    Linux `tc netem` before considering QUIC);
  - coverage raised: `rbac` 100%, `link` 82.8%, `flow` 80.2%, `policy` 86.4%,
    `wan` 83.2%; remaining gap: `agent` 51.6% and `client` 44.5% (target 70%).
- Phase 1 (security foundations):
  - per-node E2E keys (ADR 0004): done;
  - enrollment + renewal audit events, listener hardening, optional
    dashboard TLS: done;
  - offline root + intermediate CA, short-lived node certs with renewal
    (ADR 0005): done;
  - plain HTTP dashboard opt-in: done;
  - automated E2E key rotation with one-epoch overlap (ADR 0006): done.
- Phase 2 (identity and policy): in progress.
  - deny-by-default policy engine with audit of every decision (ADR 0007): done;
  - hash-chained audit log and offline verify (ADR 0008): done;
  - OIDC login, RBAC, admin API/console with TLS, sessions, CSRF and audit
    of admin actions (ADR 0009): done;
  - durable hashed sessions, one-time local break-glass, per-IP admin
    failure limits, audit read/verify API and console panels (ADR 0011): done;
  - data-plane egress policy enforcement with authenticated bearer-token
    subjects, relay-pushed snapshots, agent evaluation, audit of every
    decision, no direct fallback on denial and outdated-peer rejection
    (ADR 0010): done;
  - remaining Phase 2 gap: per-user/per-device data-plane credentials.
- Phase 3: workload identity (CI OIDC/mTLS) and per-device data-plane
  credentials; signed audit checkpoints and decision receipts; static egress
  verification; multi-relay failover; backup and restore.
- Phase 4: service installers, signed auto-update, guided onboarding.
- Phase 5: load/soak numbers, external pentest, SBOM, signed releases.
- Phase 6: commercial packaging only if revenue is the goal.

## Decisions still owned by the maintainer

Goal (portfolio vs commercial), budget for external pentest/compliance,
a second reviewer/maintainer, the protocol migration window for future
key-format changes, and the naming conflict with the unrelated Airbnb
Viaduct GraphQL project (see `docs/product-strategy.md`).

## Deployment rules

- `relay.json` dashboard on a non-loopback address needs TLS
  (`dashboard_tls_cert`, `dashboard_tls_key`) or explicit
  `dashboard_allow_plain_http: true` on a trusted network.
- `relay.json` admin block requires `audit_log`, `policy_file` and OIDC
  settings; a non-loopback `admin.listen` requires `admin.tls_cert` and
  `admin.tls_key`. Configure `redirect_url` to the public
  `https://<admin-host>/admin/callback` and `role_map` group names to roles
  (`viewer`, `auditor`, `operator`, `admin`, `owner`). Optional
  `admin.session_store` keeps hashed sessions across restarts (0600 state
  file). Optional `admin.break_glass_file` enables one-time owner tokens from
  `viaduct admin break-glass -config relay.json`; keep it disabled when not
  needed and protect the relay host as owner access.
- Upgrade the relay and clients before rotating nodes to a new key epoch.
  Agents need `ping_url` to pick up rotations.
- Next slice: run maintainer Phase 1 interviews (`docs/validation.md`), push
  branches for CI + release dry-run verification (with maintainer approval),
  raise `internal/agent` and `internal/client` coverage to >=70%, and run a
  real-kernel `tc netem` loss benchmark before deciding on QUIC. Rotate any
  relay role tokens and E2E key from earlier working transcripts before the
  next live deployment.
- Keep deployment-specific files out of git. `secrets/` and `run/` are local
  only.
