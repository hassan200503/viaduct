# AGENTS.md — project memory for Viaduct

This file is the standing brief for every AI or human contributor. Read it
before making changes. Keep it short and accurate.

## North star

Build Viaduct into a genuinely strong, high-value, self-hosted zero-trust
access and egress platform that can serve thousands of users. It must be
production-ready and enterprise-grade in fact, not in marketing:
real security properties, real tests, real operations, and honest claims.
The step-by-step plan is in `docs/enterprise-plan.md`.

## Hard rules

- Never put private keys, tokens or passwords in docs, chat, commits or tests.
  `secrets/` and `run/` are gitignored. Test tokens only.
- Keep the direct fallback: the PC stays online when the phone/relay is down.
- Do not claim "enterprise-ready", SOC 2, ISO 27001 or similar without an
  external audit and evidence. State what is proven and what is not.
- Do not change the live phone/Termux data unless the task asks for it.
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
  renewal, reachability reports.
- `internal/client` — SOCKS5/HTTP proxy, tunnel, local dashboard, fallback.
- `internal/link` — mTLS link and challenge-response auth.
- `internal/auth` — token envelopes and HMAC proofs.
- `internal/secure` — AES-256-GCM session layer and HKDF per-node keys.
- `internal/enroll` — wizard tokens, node credentials, revocation, renewal,
  enrollment audit events.
- `internal/certgen` — CA, intermediate CA, leaf certificates, TLS configs.
- `internal/nodewizard` — public enrollment pages, install scripts, binaries.
- `internal/audit` — append-only JSONL audit log with rotation.
- `internal/config` — strict config parsing and validation for all roles.
- `cmd/viaduct` — single binary: relay, agent, client, tun, init,
  node-init, enroll, ca, version, dns.

## Security invariants (keep these true)

1. The relay forwards ciphertext only; it never holds the E2E key for a
   session.
2. Each enrolled node gets its own HKDF-derived E2E key and `key_id`; legacy
   shared-key fallback is explicit. See ADR 0004.
3. The root CA key can stay offline. The relay should hold only an
   intermediate CA (`viaduct ca intermediate`). Node certificates are
   short-lived (default 30 days) and auto-renew with the per-node token.
   See ADR 0005.
4. Audit and auth events never log tokens, wizard links, payloads or keys.
5. The dashboard needs TLS or loopback; plain HTTP on another address needs
   `dashboard_allow_plain_http: true` (explicit risk acceptance).
6. All HTTP listeners set header size limits, timeouts and security headers.
7. Auth and dashboard failures are rate limited per IP.

## Current roadmap state

- Phase 0 (governance, audit, rate limits, opt-in geo, CI security): done.
- Phase 1 (security foundations):
  - per-node E2E keys (ADR 0004): done;
  - enrollment + renewal audit events, listener hardening, optional
    dashboard TLS: done;
  - offline root + intermediate CA, short-lived node certs with renewal
    (ADR 0005): done;
  - plain HTTP dashboard opt-in: done;
  - still open: automated E2E key rotation with overlap.
- Phase 2 (identity and policy): next. OIDC login, RBAC, admin API/console,
  policy engine with deny-by-default allowlists and audit on every decision.
- Phase 3: data-plane v2 policy enforcement, multi-relay failover, backup and
  restore.
- Phase 4: service installers, signed auto-update, guided onboarding.
- Phase 5: load/soak numbers, external pentest, SBOM, signed releases.
- Phase 6: commercial packaging only if revenue is the goal.

## Decisions still owned by the maintainer

Goal (portfolio vs commercial), budget for external pentest/compliance,
a second reviewer/maintainer, and the protocol migration window for future
key-format changes.

## Live deployment notes

- Phone-hosted hotspot `Viaduct`; relay and agent in Termux. See
  `RUNBOOK.md` and `STATUS.md` for the current state.
- On the next phone redeploy: the existing relay config listens on
  `0.0.0.0:48451` without dashboard TLS, so add `dashboard_allow_plain_http:
  true` (trusted hotspot) or configure dashboard TLS. Upgrade the relay
  before enrolling nodes with a new build.
