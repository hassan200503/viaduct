# Phase 0 Baseline Measurements

Date: 2026-12-26. Measured on branch `phase0-baseline` (branched from
`feat/adr0011-admin-sessions-audit-api`, commit `10cbb41`, on top of `main`
at `6e3195b`).

## Environment

- OS / arch: Windows (`windows/amd64`)
- Go toolchain: `go1.27.5` (`CGO_ENABLED=1`, `gcc` available)
- Topology: in-process relay, agent, client and HTTP origin over loopback
  (`127.0.0.1`), with `ConnectPolicy: "tunnel"` and a `BytesDown` delta
  assertion so direct fallback cannot skew throughput.
- Delay model: `integration/bench_test.go` uses a pipelined FIFO timer queue
  applying `RTT / 4` one-way propagation delay to every chunk on each
  direction of both legs (client <-> relay and relay <-> agent), with 0% loss
  and no bandwidth cap.

## Reproducing

```sh
# Throughput, fresh-stream latency, and heap memory
VIADUCT_BENCH=1 go test -v -count=1 -timeout 5m -run '^TestBaselineBenchmark$' ./integration

# Binary size
go build -trimpath -o viaduct.exe ./cmd/viaduct
go build -trimpath -ldflags "-s -w" -o viaduct-stripped.exe ./cmd/viaduct
```

## Throughput (8 MiB per stream, 16 x 32 KiB = 512 KiB fixed window)

| End-to-end RTT | 1 stream | 4 streams | 1-stream formula ceiling (`512 KiB / RTT`) |
| --- | --- | --- | --- |
| 0 ms (loopback) | 630.51 Mbps (75.16 MiB/s) | 771.35 Mbps (91.95 MiB/s) | — |
| 40 ms | 85.46 Mbps (10.19 MiB/s) | 342.82 Mbps (40.87 MiB/s) | 104.86 Mbps |
| 100 ms | 36.24 Mbps (4.32 MiB/s) | 144.11 Mbps (17.18 MiB/s) | 41.94 Mbps |
| 200 ms | 18.18 Mbps (2.17 MiB/s) | 73.00 Mbps (8.70 MiB/s) | 20.97 Mbps |
| 300 ms | 12.23 Mbps (1.46 MiB/s) | 48.93 Mbps (5.83 MiB/s) | 13.98 Mbps |
| 400 ms | 9.19 Mbps (1.10 MiB/s) | 36.80 Mbps (4.39 MiB/s) | 10.49 Mbps |

This confirms P1: at 300 ms emulated RTT a single stream reaches 12.23 Mbps,
well below the 100 Mbps Phase 2 target.

## Fresh-stream latency (loopback, 50 samples, keep-alives disabled)

| Path | p50 | p95 |
| --- | --- | --- |
| Direct origin | 1.14 ms | 2.53 ms |
| Through tunnel | 3.38 ms | 4.83 ms |
| Added overhead | +2.24 ms | +2.31 ms |

## Memory (in-process relay + agent + client + origin on loopback)

- Idle after pairing (post-GC): `1.08 MiB` heap alloc, `37` goroutines
- Immediately after 8 MiB download: `2.98 MiB` heap alloc, `43` goroutines

## Binary size (`windows/amd64`)

- `-trimpath`: `19,127,296` bytes (`18.24 MiB`)
- `-trimpath -ldflags "-s -w"`: `13,319,168` bytes (`12.70 MiB`)

## Notable finding during baseline run

An initial run using default `ConnectPolicy` (`tunnel_fallback`) silently
switched to `pc_direct` (`reason="tunnel is not ready"`) right after the
1-stream transfer at 200, 300 and 400 ms RTT, reporting loopback speeds
(6,244–10,815 Mbps) instead of tunnel speeds. `bench_test.go` now pins
`ConnectPolicy: "tunnel"` and verifies `BytesDown` delta. This reinforces the
gateway requirement never to fall back to a direct connection.

## Package statement coverage snapshot

Measured with `go test ./... -count=1 -cover` before the final
`config_test.go` addition:

| Package | Coverage |
| --- | --- |
| `internal/link` | 25.2% |
| `internal/client` | 43.1% |
| `internal/agent` | 46.8% |
| `internal/rbac` | 0.0% |
| `internal/netif` | 0.0% |
| `internal/tunmode` | 3.6% |
| `internal/androiddns` | 0.0% |
| `cmd/viaduct` | 9.1% |
| `internal/policy` | 85.5% |
| `internal/admin` | 74.7% |
| `internal/audit` | 76.4% |
| `internal/auth` | 92.6% |
| `internal/config` | 86.6% |
| `internal/enroll` | 81.2% |
| `internal/relay` | 69.0% |
| `internal/secure` | 84.7% |
| `internal/wan` | 82.1% |
| `internal/wizard` | 82.3% |

## Not measured here

- Real-kernel `tc netem` loss/jitter matrix in Linux CI / Docker.
- Linux/macOS binary sizes.
- `TestAndroidScriptShellSyntax` inside the Windows sandbox (both WSL
  `bash.exe` and Git `bash.exe` are blocked by sandbox policy).

## Phase 2 results (2026-12-26, branch `phase2-foundations`)

### Byte-based auto-tuned flow control (`internal/flow`)

Settings: `MinStreamWindow = 32 KiB`, `DefaultInitialStreamWindow = 4 MiB`,
`MaxStreamWindow = 8 MiB`, `DefaultMaxSessionWindow = 32 MiB` (1,000
concurrent streams share 32 KiB each = 32 MiB hard cap).

| End-to-end RTT | Before (16x32 KiB) | After (byte-flow) | Gain |
| --- | --- | --- | --- |
| 0 ms (loopback) | 630.51 Mbps (1s) / 771.35 Mbps (4s) | 603.91 Mbps (1s) / 638.45 Mbps (4s) | — |
| 40 ms | 85.46 Mbps (1s) / 342.82 Mbps (4s) | 297.94 Mbps (1s) / 668.34 Mbps (4s) | 3.5x / 1.9x |
| 100 ms | 36.24 Mbps (1s) / 144.11 Mbps (4s) | 155.07 Mbps (1s) / 564.36 Mbps (4s) | 4.3x / 3.9x |
| 200 ms | 18.18 Mbps (1s) / 73.00 Mbps (4s) | 79.59 Mbps (1s) / 300.98 Mbps (4s) | 4.4x / 4.1x |
| 300 ms (8 MiB cold) | 12.23 Mbps (1s) | 54.07 Mbps (1s) | 4.4x |
| 300 ms (16 MiB cold) | — | 86.37 Mbps (1s) | — |
| 300 ms (16 MiB warm) | — | **142.77 Mbps (1s)** | **11.7x vs baseline** |
| 300 ms (4 streams) | 48.93 Mbps | 208.29 Mbps | 4.3x |
| 400 ms | 9.19 Mbps (1s) / 36.80 Mbps (4s) | 40.92 Mbps (1s) / 159.76 Mbps (4s) | 4.5x / 4.3x |

- Fresh-stream loopback latency (50 samples): added p50 `+2.16 ms`, p95
  `+3.22 ms`.
- Heap memory (post-GC): `1.02 MiB` idle (`34` goroutines), `2.66 MiB` after
  8 MiB download (`41` goroutines).
- `TestBaselineBenchmark` now asserts warm 300 ms 1-stream >= 100 Mbps.
- `FuzzWindowUpdates`: 501,480 execs in 3s, 0 failures.

### Simulated loss matrix (`VIADUCT_LOSS_BENCH=1`, `internal/wan`, 40 ms RTT, 2 MiB)

| Loss | Elapsed | Throughput |
| --- | --- | --- |
| 0% | 0.124 s | 135.67 Mbps |
| 1% | 1.404 s | 11.95 Mbps |
| 5% | 3.663 s | 4.58 Mbps |
| 10% | 6.205 s | 2.70 Mbps |

Caveat: `internal/wan` models loss with a serial 180–430 ms sleep per lost
32 KiB chunk rather than real TCP congestion control and SACK. Measure with
real-kernel `tc netem` on Linux before deciding on QUIC transport.
