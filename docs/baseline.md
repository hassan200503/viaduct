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

- Loss/jitter matrix (0%, 1%, 5%, 10% loss) — deferred to Phase 2 after
  `internal/wan` applies per-chunk delay.
- Linux CI run and Docker clean/impaired e2e throughput.
- `TestAndroidScriptShellSyntax` inside the Windows sandbox (both WSL
  `bash.exe` and Git `bash.exe` are blocked by sandbox policy).
