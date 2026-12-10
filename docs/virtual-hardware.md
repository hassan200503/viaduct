# Virtual-hardware validation

How Viaduct's deployment path is validated on a single machine with no
Raspberry Pi, no VPS and no campus network access — and what that proof does
and does not cover.

## Why

The owner has no hardware. The only honest way to exercise the deployment is
to make one machine behave like both halves of the topology while keeping the
real artifacts real: the actual cross-compiled `linux/arm64` agent binary, the
actual shipped systemd unit, the actual Windows client binary, and
deterministic, SHA-256-verifiable traffic.

## Topology

Windows host: the real `viaduct-windows-amd64.exe` client (SOCKS5 on 11080,
dashboard on 18787). WSL2 Ubuntu with systemd enabled:

- `viaduct-vhw-relay.service` — test relay, `127.0.0.1:17443`, health/status
  on 18081.
- `viaduct-vhw-wan.service` — userspace WAN emulator in front of the relay:
  45 ms ± 10 ms latency, 1% loss, 4 MiB/s per direction. The agent connects
  through it; stopping/starting the unit simulates a Wi-Fi outage.
- `viaduct-agent.service` — the **shipped unit, byte-identical** (SHA-256
  compared host vs guest), running `/usr/local/bin/viaduct`: the real
  `linux/arm64` ELF (machine type `0xb7` verified) executed through qemu-user
  binfmt. Stats on 18082.
- `viaduct-vhw-origin.service` — deterministic origin on 19000; `/bytes?n=N`
  emits a fully reproducible pattern, so every transfer is hash-checked.

Windows→WSL localhost forwarding carries the client's connection, so the
client lives on Windows and every server-side role lives in WSL. WSL→Windows
listeners are blocked on this host; do not invert the topology without
proving connectivity first.

## What is proven

`scripts/virtual-hardware.ps1` rebuilds, provisions, exercises and reports in
one command:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\virtual-hardware.ps1
```

Checks include:

- Agent provenance: real ARM64 ELF, binfmt enabled, shipped unit unchanged.
- Windows→WSL reachability, pairing, SOCKS5 bring-up, dashboard up.
- 8 MiB byte-exact download under impairment; 4 MiB echo upload.
- 24 parallel channels, each byte-exact.
- Remote DNS at egress (domain names resolved by the agent).
- Headless-browser rendering through SOCKS5.
- Recovery: agent SIGKILL, WAN outage, relay restart, client restart and a
  full WSL reboot — each followed by a byte-exact 1 MiB transfer.
- Public HTTPS through the tunnel — only when the VM has internet egress;
  otherwise reported as `SKIP`, never counted as a pass.

Evidence reports land in `evidence/VIRTUAL_HARDWARE-<stamp>.md` with the
environment, artifact hashes, PIDs and per-check details; per-run artifacts
land in `run/vhw/<stamp>/`. Both directories are git-ignored.

## Endurance (soak)

`scripts/soak.ps1 -Hours 24 -IntervalSec 60` probes a 256 KiB payload through
SOCKS5 every 60 s for 24 h, checking SHA-256, pairing and agent state on every
sample, writing `soak.csv`, `soak.log` and a final `soak-summary.md` under
`run/soak/<stamp>/`. A clean run is ~1440 samples with zero failures and flat
memory. Host sleep or reboot invalidates the continuous-endurance claim;
restart a clean soak and document the interruption.

## What this cannot prove

- That a specific campus Wi-Fi network permits the connection (policy,
  portal and radio behaviour).
- That a physical Raspberry Pi or VPS behaves identically (thermal, drivers,
  real uplink).
- Real public-internet throughput from this VM (it currently has no egress);
  speed claims require the RUNBOOK's real-path measurements.
- That user-mode qemu execution matches bare-metal ARM timing.

The physical validation protocol remains in `RUNBOOK.md`; the limits above are
restated in `STATUS.md`. Emulation replaces the *execution* of deployment
steps, not the physical proof.
