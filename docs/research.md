# Phase 0 — Research

Status: complete (2026-12-08). This document records the decisions made before
implementation. Sources are public vendor documentation and the referenced
articles; any latency figures are estimates that must be measured on the real
path (see `RUNBOOK.md`).

## 1. Implementation language

| Criterion | Python (asyncio) | Go | Rust |
| --- | --- | --- | --- |
| Development speed | Fast, but async TLS, SOCKS5 and careful cancellation are error-prone | Fast; TLS, SOCKS5 parsing and concurrency are straightforward | Slower; borrow checking and async runtime choices add time |
| Concurrency model | Single-threaded event loop; one blocking call stalls every channel | Goroutines + channels; simple per-connection and per-channel isolation | Tokio tasks; excellent but more ceremony |
| ARM cross-compilation | Requires an interpreter or a frozen build; native wheels/ARM quirks | `GOOS=linux GOARCH=arm64 go build`; no runtime | `cross`/musl toolchains; very good once configured |
| Footprint on a Raspberry Pi | Interpreter + packages; tens of MB, more RAM | One static binary; a few MB, low RSS | One static binary; smallest, low RSS but longer build |
| Test tooling | pytest + asyncio plugins | `go test`, race detector, built-in fuzzing | cargo test; mature |
| Operational failure modes | Dependency drift, interpreter upgrades | Single artifact, no runtime dependency | Single artifact, no runtime dependency |

**Decision: Go (standard library only).**

Go wins on the combination that matters for this project: a single auditable
binary per node, trivial ARM cross-compilation for the Pi, first-class TLS and
cryptography in the standard library, and a concurrency model that maps cleanly
to one tunnel connection with many multiplexed channels. Zero third-party
modules removes supply-chain and arm-wheel risk. Python was rejected primarily
for event-loop stalls and deployment weight on the Pi; Rust was rejected for
development time relative to Go for a single-owner tool.

## 2. Free-tier relay hosting

Facts checked 2026-12-08. Free tiers change without notice; re-check before
provisioning.

| Provider | Free compute | Egress / bandwidth | Expiry? | Region near East Africa | Provisioning |
| --- | --- | --- | --- | --- | --- |
| **Oracle Cloud Always Free** | Ampere A1: 2 OCPU + 12 GB total (halved from 4/24 in June 2026); 2× AMD micro | **10 TB/month** | No, for the life of the account; idle instances can be reclaimed after 7 days; capacity errors are common | Johannesburg and Cape Town (South Africa) | Web console or OCI CLI/Terraform; signup can be strict |
| Google Cloud free tier | 1× e2-micro (shared, 1 GB) in three US regions | ~1 GB/month egress | No, but egress is far too small | No Africa free region; nearest is Europe | CLI/Terraform, but region locked |
| AWS free tier | t2/t3.micro, 12 months only | 100 GB/month | **Expires after 12 months** | `af-south-1` Cape Town | CLI/Terraform |
| Fly.io | Free plan includes $5/month of usage | Usage-metered; no dedicated free egress allowance | No, but only $5 credit | Johannesburg (`jnb`) | `flyctl`, fast |
| Render | Free web service 512 MB, 750 h/month; free static sites | ~5 GB/month reported; free services spin down | Free Postgres expires; web services sleep | No Africa region | Git push; no raw long-lived TCP on the free tier |

**Decision: Oracle Cloud Always Free, home region Johannesburg (or Cape Town).**
It is the only free tier with enough egress for real browsing (10 TB/month) and
a permanently free, capable ARM VM. The relay is a small, always-on TCP
forwarder, so 1 OCPU / 6 GB (or 2/12) is ample. Known risks: capacity
shortages at provisioning time, the 7-day idle-reclaim policy, and a 2026
allowance cut — the runbook keeps resource usage visible and small.
Estimated Johannesburg latency from Nairobi is ~40–90 ms; the owner measures
the real value in `RUNBOOK.md` rather than trusting this estimate.

## 3. Transport security

| Option | Benefits | Costs / risks |
| --- | --- | --- |
| Raw TLS sockets (mTLS) | Standard library, battle-tested, easy cert rotation, works through TCP-only restrictive networks, survives captive portals/NAT | Needs a framing layer; TLS itself is not a tunnel; metadata is visible at the relay unless an inner layer is added |
| QUIC | Stream multiplexing, 0-RTT, better loss recovery | UDP is frequently blocked or throttled on restrictive networks; adds a large third-party dependency; harder to debug |
| WireGuard as a library | Excellent performance, small protocol | VPN semantics (IP layer), kernel/userspace complexity, not designed for application-level single-user pairing; owner explicitly wants a self-built tool |

**Decision: TLS 1.3 (minimum 1.2) with mutual TLS for node authentication,
plus a second, end-to-end AES-256-GCM layer between Agent and Client.**

The outer TLS session authenticates Agent→Relay and Client→Relay with
certificates issued by a private CA, and a token challenge-response adds a
second factor. The inner layer uses a 32-byte pre-shared key known only to the
Agent and Client, with HKDF-derived, per-session directional keys. The Relay
mirrors ciphertext and never sees requested hostnames or payloads. This is a
real end-to-end property, not just hop-by-hop TLS.

Why not "just WireGuard/Tailscale": those are general-purpose VPNs. They would
solve the network problem but not provide the requested single-agent pairing,
role authentication, application-level channel isolation, in-process dashboard,
or a codebase the owner can audit and own. WireGuard's IP-level semantics also
make the traffic more visibly VPN-like to a restrictive network. This project is
deliberately an application tunnel, not a VPN replacement.

## 4. Testing and validation tooling

- **Go `testing`** for unit and integration tests, including the race detector
  and native fuzzing for the frame decoder.
- **Docker Compose** for a four-node integration topology (relay, agent, client,
  origin) on a bridge network, run locally and in CI.
- **`tc netem`** inside the containers to add 20–80 ms latency, jitter and
  0.5–2 % packet loss on the agent/client links. Containers need
  `CAP_NET_ADMIN`; the harness records baseline vs impaired throughput.
- **`iperf3`** in the real-world runbook to characterize the real network uplink
  between the Pi and the VPS. iperf3 is not used inside the simulated tunnel;
  the runbook explains how to run it directly and how to compare.
- **GitHub Actions** for lint, unit, native integration, Docker integration,
  netem, short soak and cross-compiled artifacts on every push.
- **A deterministic origin server** (`cmd/viaduct-origin`) gives repeatable
  payloads and SHA-256 checks for integration and impairment tests.

## 5. UI approach

A local web dashboard served by the Client is the right fit: it works on
Windows, macOS and Linux without a native toolkit, it is reachable at
`http://127.0.0.1:8787`, and it can poll a small JSON endpoint.

**Decision: a single embedded HTML page (HTML + CSS + vanilla JS) served by the
Client using the Go standard library.** No Node build step, no CDN, no external
fonts, no framework. It is a status/control surface, so clear real-time
feedback and a premium visual system matter more than a component framework.
The page is embedded at compile time with `go:embed`, which keeps deployment to
one binary.

## Sources

- Oracle Always Free resources documentation and 2026 coverage of the Ampere A1
  reduction (fastero.com, 2026-12-03; docs.oracle.com; community.oracle.com).
- Google Cloud Free Program documentation (docs.cloud.google.com/free).
- AWS Free Tier FAQs; Fly.io pricing; Render/free-tier comparisons (flaviocopes,
  2026-09).
- Go documentation for `crypto/tls`, `crypto/x509`, `crypto/ecdsa`,
  `crypto/cipher`, `net` and `go:embed`.
- Linux `tc-netem(8)`; Docker Compose documentation; GitHub Actions
  documentation.
