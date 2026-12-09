# Status

Updated: 2026-12-09

## Current state

| Area | State | Evidence |
| --- | --- | --- |
| Repository scaffold | complete | this repo, pushed to GitHub |
| Phase 0 research | complete | `docs/research.md` |
| Phase 1 architecture | complete | `docs/architecture.md` |
| Protocol + auth + E2E crypto | implemented | `internal/proto`, `internal/auth`, `internal/secure`; unit tests green |
| Relay / Agent / Client | implemented | `internal/relay`, `internal/agent`, `internal/client`; integration suite green |
| Dashboard | implemented | `internal/client/dashboard`; state/counters asserted in tests |
| Automated tests | green locally | `go test -race ./...` passes; see below |
| Docker + netem harness | green locally | clean and impaired topologies both pass end-to-end |
| CI on default branch | configured | `.github/workflows/ci.yml` (test, cross-compile, docker e2e) |
| Real hardware validation | **not performed** | `RUNBOOK.md` is the procedure |

## What automation proves (local runs, 2026-12-09)

All commands below were executed on this machine; GitHub Actions status is
separate and visible on the repository.

- `go vet ./...`, `go build ./...`, `gofmt -l .` clean.
- `go test -race ./...` — pass.
  - End-to-end HTTP through SOCKS5 with remote DNS, 1 MiB byte-exact both
    directions, 48 concurrent channels without cross-talk.
  - Auth: wrong token, wrong cert role, missing credentials and challenge
    replay are all rejected; reasons surface (e.g. `cert_role_mismatch`).
  - Faults: Relay restart auto-reconnect; Agent connectivity drop fails
    cleanly then recovers; Client network change triggers role takeover;
    wrong protocol version fails closed; unsupported SOCKS commands rejected.
  - Relay status contains no E2E key material; pairing reflects real state.
  - Channel lifecycle: half-close races fixed; 15 s soak at ~250 req/s
    (≈3.8k requests, ≈126 MB) leaves zero channels and the tunnel fully usable
    afterwards.
  - Impairment (Go proxy harness): 35 ms ± 8 ms latency, 0.5% loss and a
    4 MiB/s/direction bandwidth cap preserve byte-exact correctness with
    graceful throughput degradation.
- Docker topology (`deploy/docker-compose.test.yml`) with fresh PKI generated
  in-container: all end-to-end checks pass (8 MiB download and 4 MiB upload
  byte-exact, 24 parallel channels, relay/dashboard state, no key material in
  status).
- Docker impaired topology (`deploy/docker-compose.impaired.yml`, `tc netem`
  45 ms ± 10 ms one-way and 1% loss on both agent and client): all correctness
  checks still pass; 16 MiB transfer took ≈52.7 s, consistent with the
  impairment.
- `linux/arm64` cross-compilation of the Agent binary exercised via the build
  script and CI job definition.

### Local real-binary smoke test (public internet, not campus)

Using the built `windows-amd64` artifact and `viaduct init` on one machine
(relay, agent and client as separate processes, custom ports):

- Dashboard showed `connected`, `paired` and `session_active` end to end.
- `curl --socks5-hostname 127.0.0.1:11080 https://example.com` returned the
  real page ("Example Domain", 577 bytes) with remote DNS.
- `https://api.ipify.org` through the tunnel returned the machine's public
  egress IP, as expected.
- An 8 MiB HTTPS download through the tunnel completed byte-count-identical
  to a direct download (8,415,594 bytes); that endpoint throttled both direct
  and tunneled transfers to the same ≈278 KB/s in this environment.
- Client dashboard counters exactly matched Agent `/stats`
  (`bytes_down`/`bytes_in` = 8,415,594), and both channel counters returned to
  zero after the transfer.

This exercises the shipped binary, config files and real TLS/DNS against the
public internet, but not campus Wi-Fi, the Pi, or the VPS.

## What only the owner can prove

- The Agent runs on the real Raspberry Pi and survives reboots via systemd.
- Campus Wi-Fi actually permits the outbound TLS connection and sustained
  traffic (and the ICT policy check).
- Real uplink throughput/latency from the Pi to the chosen VPS.
- A 24-hour unattended soak on the real path.
- Real browser rendering through the SOCKS5 proxy.

## Current confidence

Simulation confidence is high for protocol correctness, security properties
and recovery behaviour. Real-world confidence remains **unproven** until the
RUNBOOK protocol is executed on the actual VPS, Pi, campus Wi-Fi and home
network. This file will be updated with those measurements when they exist.
