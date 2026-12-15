# Status

Updated: 2026-12-15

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
| Real hardware validation | **not performed** — replaced by the emulation proof; physical proof remains unproven | `RUNBOOK.md` is the procedure; `docs/virtual-hardware.md` states the limits |
| Virtual-hardware validation (qemu ARM64, WSL systemd) | complete | `scripts/virtual-hardware.ps1`; `evidence/VIRTUAL_HARDWARE-20261210-230608.md` |
| Production deployment on zrok (no VPS) | **deployed & verified live** | `scripts/production-up.ps1`; RUNBOOK §0d; 2026-12-11 E2E log |
| Android/Termux installs | **fixed & deployed** | `internal/androiddns` (Tailscale dnsproxyd, BSD-3-Clause); `viaduct dns`; installer DNS preflight; 14/14 WSL tests; served manifest hashes updated |
| Node wizard + dashboard node switching | complete | RUNBOOK §0c; `internal/nodewizard`; switch UI in `internal/client/dashboard` |
| 24 h virtual soak | **interrupted — no continuous-24 h claim** | 648 samples, 647 ok over ~21 h wall-clock; host sleep (2 large gaps) + app restart killed it at 17:24:52Z; details below |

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

## Virtual-hardware validation (2026-12-10)

With no hardware, VPS or campus access available, the deployment path is
validated on a single machine: WSL2 (Ubuntu, systemd) runs the real
`linux/arm64` agent binary under qemu-user binfmt with the shipped systemd
unit, a userspace WAN emulator imposes 45 ms ± 10 ms latency, 1% loss and a
4 MiB/s cap, and a deterministic local origin makes every transfer
SHA-256-verifiable. See `docs/virtual-hardware.md` for the design and limits.

- One-command reproduction:
  `powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\virtual-hardware.ps1`
- Verified by the harness: agent provenance (real ARM64 ELF, shipped unit
  byte-identical), Windows→WSL reachability, pairing, 8 MiB byte-exact under
  impairment, remote DNS at egress, 4 MiB echo, 24 parallel channels,
  headless-browser rendering, and SIGKILL / WAN outage / relay restart /
  client restart / full WSL reboot recovery.
- Honest count of the latest report: **14 passed, 0 skipped, 0 failed** in
  `evidence/VIRTUAL_HARDWARE-20261210-230608.md` (the public-HTTPS assertion
  passes through the harness's explicit SKIP path when WSL egress is
  unavailable; the summary prints passed/skipped/failed separately).
- 12 seeded fault schedules × 5 steps pass (2026-12-11, 147 s); fuzz smokes
  (`FuzzReadFrame`, `FuzzSocksRequest`) pass.
- Production on zrok (2026-12-11, `run/production`): relay + public wizard
  share + reserved private share live; simulated friend nodes enrolled over
  the real public URL; HTTPS 200 through client → relay → zrok → node;
  one-click node switch verified; killing the active node auto-failed-over
  with zero client reconnects.
- 24 h virtual soak: **interrupted before completion; no continuous-24 h
  claim is made** (`run/soak/20261210-232003/`). The probe — a 256 KiB
  SHA-256-checked fetch through the full tunnel every 60 s — ran 648 times:
  647 ok, 1 failure (a curl=28 timeout at 2026-12-10T22:30:57Z). Three
  environment events broke continuity, none of them tunnel defects: host
  sleep (263 min and 116 min gaps) and the desktop app restart at
  ~17:25Z on 2026-12-11 that killed the soak client ~4 h before the window
  ended. Memory stayed healthy across the sampled period (first-30 vs
  last-30 samples: client RSS 14.3 MB → 13.1 MB avg; agent memory
  42.4 MB → 43.3 MB avg — sub-MB drift, overlapping bands, no unbounded
  growth). Every sample that ran was byte-exact and fully paired; latency
  ranged roughly 40–160 ms through the 45 ms/10 ms/1 %/4 MiB-s impaired
  path. A clean, uninterrupted 24 h run remains available: keep the host
  awake and rerun `scripts\soak.ps1 -Hours 24 -IntervalSec 60`.

## What only the owner can prove

The virtual-hardware harness replaces the *execution* of several deployment
steps on emulated hardware; it does not replace the *physical* proof below.

- The Agent runs on the real Raspberry Pi and survives reboots via systemd.
- Campus Wi-Fi actually permits the outbound TLS connection and sustained
  traffic (and the ICT policy check).
- Real uplink throughput/latency from the Pi to the chosen VPS.
- A 24-hour unattended soak on the real path.
- Real browser rendering through the SOCKS5 proxy.

## Current confidence

Simulation confidence is high for protocol correctness, security properties
and recovery behaviour. The virtual-hardware harness extends that to the
deployment path (real ARM64 agent binary, shipped systemd unit, impairment,
recovery) on emulated hardware. Real-world confidence remains **unproven**
until the RUNBOOK protocol is executed on the actual VPS, Pi, campus Wi-Fi and
home network. This file will be updated with those measurements when they
exist.

## Production deployment status (2026-12-13)

The zrok-backed production stack runs on the owner's Windows PC: relay
(127.0.0.1:7443, wizard on 18083), Windows client (SOCKS5 11090, dashboard
18799), local node, a private data-path zrok share (token `viaduct-relay`)
and a public wizard share pinned to the name behind
`https://do591xskc0aa.shares.zrok.io`. Friend devices enroll through that one
link and queue; the active node serves while standbys wait.

Self-healing in place:

- A watchdog pass every 10 s revives the private share, the public share
  (re-published under its pinned name, so the URL never changes), the relay,
  the client and the local node if any of them dies.
- Bring-up retries the public-share publish (the controller occasionally EOFs
  the first ziti auth) and holds the watchdog's pass mutex, so the scheduled
  pass cannot race a restart and start duplicate shares or relays.
- The zrok access forwarder has its own watchdog; the stack restarts at
  every logon (`viaduct-production.cmd` in the Startup folder); PC sleep and
  hibernate are disabled on AC power.
- The relay records when each node last disconnected; the dashboard shows
  "last seen <ago>" for offline devices instead of a bare "offline".

Known ceilings, stated honestly:

- **zrok free tier is 5 GB/day (rolling 24 h) per account.** All tunnel
  traffic between the client and remote nodes crosses zrok's cloud. Exceeding
  the quota disables the running shares until the window drains — light
  browsing, AI tools and chat fit comfortably; sustained video streaming does
  not. The relay byte counters on the dashboard measure what is consumed.
- Everything still runs on one physical machine: a power cut or OS-level
  failure of that PC takes the whole tunnel down until it returns.
- A node only shows online while its device is powered, unlocked enough for
  background execution and permitted by its OS to keep the process alive;
  the per-node last-seen time is the diagnostic for the rest.

## Android node self-recovery after a Wi-Fi drop (2026-12-15)

A phone node (`node-22`) stayed `offline — last seen 11m ago` after its Wi-Fi
returned. Relay/dashboard logic was correct: local nodes reconnected on their
own, while `node-22` never re-registered (and sent no reachability reports),
so its agent/supervisor was no longer running on the phone. The phone-side
supervision was hardened in `internal/nodewizard/wizard.go`:

- **Reopening Termux revives the node:** the installer writes an idempotent,
  interactive-only hook to `$PREFIX/etc/profile.d/viaduct-node.sh`,
  `~/.profile`, `~/.bashrc` (and `~/.bash_profile` if present) that calls
  `start-node.sh`. `start-node.sh` gained a pidfile fallback when `pgrep` is
  unavailable and detaches stdin.
- **Wedged access legs self-heal:** `run-node.sh` polls the agent stats
  endpoint (`127.0.0.1:18082/stats`); after ~90 s without `"connected":true` it
  recycles `zrok2 access private` (the access supervisor respawns it), and
  after ~5 min it recycles the agent process. `run-zrok.sh` treats signal
  exits (`RC >= 128`) as deliberate and excludes them from the
  wipe-and-re-enable threshold.
- **Verified:** `TestAndroidInstallerSurvivesTermuxKill` passes; full
  `go test -race ./...`, `go vet ./...`, `gofmt` clean; the generated
  `run-node.sh`, `run-zrok.sh`, `start-node.sh` and hook all pass `bash -n`.
- **Deployed live:** production rebuilt (`fd34c64-dirty`) and verified — public
  URL unchanged (`https://do591xskc0aa.shares.zrok.io`), live `/a.sh` carries
  the watchdog/hook, manifest serves the new `viaduct-android-arm64` hash
  `28c3f121…` (zrok2 unchanged, so no 106 MB re-download), HTTPS 200 through
  SOCKS, `node-1` active / `node-16` standby.
- **Owner action:** on the phone, re-run the same install command from the
  wizard link. Identity reuse keeps `node-22`; only the ~9 MB viaduct binary
  is re-downloaded because its hash changed. No new link is needed.

## Android/Termux DNS fix (2026-12-15)

Android has no `/etc/resolv.conf`, and Go's cgo resolver is unavailable in a
`CGO_ENABLED=0` build, so both `viaduct` and `zrok2` fell back to a loopback
nameserver and every pure-Go lookup failed with `connection refused` (curl
still worked via Bionic). Both binaries now install `internal/androiddns`
before any network use: Android's `dnsproxyd` resolver when available, with a
Termux `$PREFIX/etc/resolv.conf` fallback. `viaduct dns api-v2.zrok.io` makes
the resolver state diagnosable, and the installer runs that check as a
preflight before enrolling.

Verified on this machine: all 14 resolver tests pass under WSL Linux, the full
Go suite/vet/gofmt are green, the cross-compiled `viaduct-android-arm64` and
`zrok2-linux-arm64` are PIE AArch64 and contain `dnsproxyd`, and the public
manifest/installer now serve the new hashes and the DNS preflight. The
remaining step is an install on a real phone with a fresh wizard link.
