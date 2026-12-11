# Viaduct

**A private, end-to-end encrypted span between a campus network and home.**

Viaduct is a single-owner tunneling system in three roles:

- **Relay** — a small public VPS that pairs one Agent with one Client.
- **Agent** — a Raspberry Pi (or any Linux box) physically on the university
  Wi-Fi. It is the only node that opens internet connections.
- **Client** — the home laptop. It exposes a local SOCKS5 proxy and a live
  dashboard.

One Go binary, three subcommands, no third-party runtime dependencies. Traffic
is protected by mutual TLS on every hop **and** by a second AES-256-GCM layer
between Agent and Client, so the Relay only ever sees ciphertext.

> **Legal / policy note.** University networks commonly have acceptable-use
> policies covering always-on devices, traffic relaying and VPN-like use.
> Before deploying the Agent on campus hardware, confirm with Tom Mboya
> University ICT (`ict@tmu.ac.ke`) that this specific use is permitted. This
> project does not claim legal clearance. Build and test in simulation first.

## Architecture

```mermaid
flowchart LR
    B["Browser"] -->|"SOCKS5 127.0.0.1:1080"| C["Client"]
    C -->|"dashboard 127.0.0.1:8787"| D["Dashboard"]
    C <==>|"mTLS + token"| R["Relay (VPS)"]
    A["Agent (campus Wi-Fi)"] <==>|"mTLS + token"| R
    C -. "AES-256-GCM end-to-end" .-> A
    A --> T["Internet targets"]
```

Detailed design: [`docs/architecture.md`](docs/architecture.md). Phase 0
decisions: [`docs/research.md`](docs/research.md).

## Status

This repository is under active development by an autonomous build. See
[`STATUS.md`](STATUS.md) for exactly what is proven by automation and what still
requires the owner's physical hardware. **Nothing here is a claim that the
system works on the real campus network yet.** The procedure that proves the
rest is [`RUNBOOK.md`](RUNBOOK.md).

## Quick start (simulation)

Prerequisites: Go 1.24+ (or use the CI toolchain), and Docker for the
containerised tests.

```sh
git clone https://github.com/hassan200503/viaduct.git
cd viaduct

# 1. Build the single binary
go build -o viaduct ./cmd/viaduct

# 2. Generate a private CA, certificates, tokens and the E2E key.
#    Replace the host with your relay's DNS name (or use an IP).
./viaduct init --out ./secrets --relay-host relay.example.com \
  --relay-addr relay.example.com:7443 \
  --relay-ip 203.0.113.10

# 3. On the VPS (copy only relay.json, ca.pem, relay.pem, relay-key.pem)
./viaduct relay -config ./secrets/relay.json

# 4. On the Pi (copy only agent.json, ca.pem, agent.pem, agent-key.pem)
./viaduct agent -config ./secrets/agent.json

# 5. On the home laptop (copy only client.json, ca.pem, client.pem, client-key.pem)
./viaduct client -config ./secrets/client.json
```

Then open <http://127.0.0.1:8787> and point a browser or app at:

- **SOCKS5 host:** `127.0.0.1`
- **SOCKS5 port:** `1080`

The local SOCKS5 proxy supports TCP `CONNECT` with IPv4, IPv6 and domain-name
targets. For domain targets the name is resolved by the Agent on the campus
side, not by the home machine. Use "SOCKS5 with remote DNS" (e.g. Firefox
"Proxy DNS when using SOCKS v5" or `curl --socks5-hostname`) where available.

**Do not expose the dashboard or SOCKS listener to the network.** Both bind to
loopback by default.

## Tests

```sh
go test ./...                    # unit + native integration
go test -race ./...              # race detector
VIADUCT_SOAK_SECONDS=60 go test ./integration -run TestSoak -v

# Full four-node Docker topology with fresh PKI (exit code comes from `test`)
docker compose -f deploy/docker-compose.test.yml --profile e2e up --build -d
cid=$(docker ps -aq -f "label=com.docker.compose.service=test")
docker wait "$cid" && docker inspect --format '{{.State.ExitCode}}' "$cid"
docker compose -f deploy/docker-compose.test.yml --profile e2e down -v

# Same topology behind tc netem (45ms ±10ms one-way, 1% loss on both sides)
docker compose -f deploy/docker-compose.test.yml \
  -f deploy/docker-compose.impaired.yml --profile e2e up --build -d
```

The GitHub Actions workflow runs gofmt/vet/build, the race-enabled unit and
integration suite, the clean and impaired Docker topologies, and cross-compiles
the binaries for `linux/amd64`, `linux/arm64` and `windows/amd64`.

## Hardware-free validation

No Pi, VPS or campus network is needed to reproduce the deployment validation
on one machine: WSL2 with systemd runs the real `linux/arm64` agent binary
under qemu-user binfmt with the shipped unit, a userspace WAN emulator adds
latency, jitter, loss and a bandwidth cap, and a deterministic local origin
makes every transfer SHA-256-verifiable.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\virtual-hardware.ps1
```

The harness reports passed/skipped/failed counts explicitly; a check that
cannot be exercised in the VM (for example public HTTPS when the VM has no
internet egress) is reported as `SKIP`, never as a pass. See
[`docs/virtual-hardware.md`](docs/virtual-hardware.md) for the design, the
check list, and the limits of what this can and cannot prove.

## Node Wizard: one-click enrolled egress nodes

Any spare Android phone (Termux), Linux shell or Windows PC can become an
egress node by tapping a single link. The relay operator mints wizard links
(`viaduct enroll -config relay.json`) — single-use, or **shared**: one link
sent to many friends, each device that opens it enrolled as its own node with
its own credentials until the device cap is hit (`viaduct enroll -shared
-uses 20`). The friend's one tap detects the platform (Windows auto-downloads
the installer; Android shows one copy-paste Termux command; Linux one shell
line), downloads the right binary, enrolls the device, writes the config and
starts an auto-reconnecting node. Enrolled nodes queue on the relay: only the
head is active, the rest wait in FIFO order, and when the active node dies
the next standby is promoted automatically and clients re-pair. Nodes are
individually revocable; revoking a shared link cuts every node it enrolled.
See the [Node Wizard section in the
RUNBOOK](RUNBOOK.md#0c-node-wizard-one-click-enrolled-egress-nodes) for setup,
queue/failover semantics, and the live verification log.

## Production deployment on zrok (no VPS, no spend)

One command brings up the full production topology on the laptop: the relay,
the zrok public share that serves the wizard over the internet, the reserved
zrok private share that enrolled nodes dial account-free, and minted wizard
links — with your client on SOCKS5 11090 and a dashboard
(http://127.0.0.1:18799) that shows every node's platform, addresses and
queue state and switches nodes with one click.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\production-up.ps1
```

Verified end-to-end on 2026-12-11: enrollment over the public URL, node
join, HTTPS through client → relay → zrok → node, one-click switching and
automatic failover with zero client reconnects. See the
[production section in the RUNBOOK](RUNBOOK.md#0d-production-deployment-on-zrok-one-command-no-vps)
for the topology, operations and honest limits.

## Security model in one paragraph

The Relay has a TLS listener with a private CA and requires client
certificates. After TLS, each peer proves knowledge of a per-role token with an
HMAC over a fresh 32-byte challenge. Agent and Client then establish a separate
session key derived from a pre-shared E2E key and a random session ID, and wrap
every target request and data frame in AES-256-GCM with strict sequence
numbers. The Relay forwards ciphertext only. Certificates, tokens and keys are
generated locally by `viaduct init`, written with restrictive permissions, and
excluded from git. See [`docs/architecture.md`](docs/architecture.md) for the
protocol and failure-mode table.

## Limitations

- TCP only. SOCKS5 `UDP ASSOCIATE` and `BIND` are rejected; no UDP DNS inside
  the tunnel (domain names are resolved by the Agent).
- Single user, single Relay, single Agent, single Client.
- In-flight streams are not resumed across a Relay/Agent restart. The tunnel
  reconnects and new streams work; old ones fail cleanly.
- Slow streams can apply head-of-line backpressure to other channels because
  TCP multiplexing is not aware of stream priorities.
- The Relay can observe metadata (timing, sizes, channel counts) and can deny
  service. It cannot decrypt payloads.
- No traffic obfuscation, DPI evasion or censorship circumvention.
- The dashboard is bound to loopback. Do not expose it.
- Windows service installation is not provided; Linux/systemd is the supported
  deployment path for the Agent.
- Real campus Wi-Fi, the Raspberry Pi, the VPS and a 24-hour run have **not**
  been validated by this build. Use [`RUNBOOK.md`](RUNBOOK.md).

## Legal

MIT licensed. Use only on networks and hardware you are authorised to use.
See the policy note above and the full note in [`RUNBOOK.md`](RUNBOOK.md).
