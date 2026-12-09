# Status

Updated: 2026-12-08 (initial build session)

## Current state

| Area | State | Evidence |
| --- | --- | --- |
| Repository scaffold | in progress | this repo |
| Phase 0 research | complete | `docs/research.md` |
| Phase 1 architecture | complete | `docs/architecture.md` |
| Protocol + auth + E2E crypto | not started | — |
| Relay / Agent / Client | not started | — |
| Dashboard | not started | — |
| Automated tests (unit/integration/fault/load/soak) | not started | — |
| Docker + netem harness | not started | — |
| CI green on default branch | not started | — |
| Real hardware validation | **not performed** | `RUNBOOK.md` is the procedure |

## What is actually proven

Nothing yet beyond the repository existing. This file will be updated with
command output and CI run links as work lands. No claim of real-world success
will be made here.

## What only the owner can prove

- The Agent runs on the real Raspberry Pi and survives reboots via systemd.
- Campus Wi-Fi actually permits the outbound TLS connection and sustained
  traffic (and the ICT policy check).
- Real uplink throughput/latency from the Pi to the chosen VPS.
- A 24-hour unattended soak on the real path.
- Real browser rendering through the SOCKS5 proxy.

## Current confidence

Low, because the implementation has not been written or tested yet. Confidence
will be updated with concrete test and CI evidence, not assertions.
