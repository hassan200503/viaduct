# Virtual Hardware Validation

How Viaduct's deployment path is proven without any physical hardware, any
VPS, any spend, and any campus access — and exactly what this can and cannot
prove.

## Why emulation

The owner has no money, no hardware, no VPS, no Raspberry Pi and no campus
network access. The honest way to exercise the real deployment path is to make
one Windows machine behave like both halves of the topology:

- **Egress side (WSL2 Ubuntu, systemd):** the real `linux/arm64` agent binary,
  executed through qemu-user binfmt, supervised by the shipped
  `deploy/systemd/viaduct-agent.service` (byte-identical, hash-compared
  host↔guest).
- **Client side (Windows host):** the real `windows/amd64` client binary with
  its SOCKS5 listener and dashboard, plus a real headless Chromium.
- **Distance and damage (test-only):** a userspace WAN emulator
  (`cmd/viaduct-wan`) imposes 45 ms latency, 10 ms jitter, 1% loss and
  4 MiB/s per direction in front of the relay.
- **Deterministic origin:** `cmd/viaduct-origin` serves known byte patterns
  so every transfer is verified by SHA-256, never by "it looked fine".

## What is proven (14/14 checks, `evidence/VIRTUAL_HARDWARE-20261210-230608.md`)

ARM64 provenance (ELF `e_machine=0xb7`, binfmt enabled, unit hashes equal,
MainPID running through qemu); Windows→WSL reachability; pairing and SOCKS5
bring-up; 8 MiB byte-exact bulk transfer under WAN impairment; remote-DNS
semantics; 4 MiB upload echo; 24 parallel channels; headless browser
rendering; SIGKILL recovery; WAN outage recovery; relay restart; client
restart; full WSL reboot. Public-internet HTTPS is asserted only when WSL
egress works and is otherwise counted explicitly as SKIP (the summary prints
passed/skipped/failed separately).

Complementary in-process verification that emulation cannot express:

- 12 seeded fault schedules × 5 steps (`integration/schedule_test.go`) —
  every scheduled fault is survived and the tunnel returns to health.
- Fuzz targets: frame parsing and SOCKS5 request parsing fail closed.
- Backoff bounds: the client retries forever without unbounded delay.
- Node queue: promotion, most-recent-standby switching and failover
  re-pairing (`internal/relay/relay_test.go`), proven live on the production
  zrok stack on 2026-12-11.

## What is NOT proven by this

- That a specific campus Wi-Fi permits the connection, or that a physical Pi
  behaves identically (user-mode qemu is not a Pi).
- Real public-internet throughput from inside the WSL VM (egress currently
  blocked there); no internet-speed claims are made.
- Thermal, power or radio events on physical hardware.

## Reproduce

```powershell
# full proof (rebuild + provision + all checks); do NOT run while a soak is active
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\virtual-hardware.ps1
# fast rerun of the same checks on the current build
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\virtual-hardware.ps1 -SkipBuild
```

The 24-hour soak is separate (`scripts\soak.ps1`): one 256 KiB SHA-256-verified
probe per minute across the impaired path, with per-sample health gates, a CSV
log and a Markdown summary at completion. Endurance is the one property that
cannot be simulated, so it is never shortened.

See `RUNBOOK.md` §0b/§0d for the no-hardware protocol and the production zrok
deployment.
