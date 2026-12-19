# Viaduct

**A private, end-to-end encrypted tunnel that carries your home computer's
internet traffic through a device sitting on a campus network — joined by
friends with one click, and validated without owning a single piece of
hardware.**

Current deployment (2026-12-19): the relay runs on a free shellter.me
FreeBSD account at `193.200.238.186:48450`; the PC runs only the client when
the tunnel is needed. Details: [`docs/relay-hosting.md`](docs/relay-hosting.md)
and [`STATUS.md`](STATUS.md).

Viaduct is a single-binary, zero-dependency tunneling system written in Go.
It pairs one *client* (your laptop) with one *active egress node* (any device
on a network you want to borrow) through a *relay*, keeps a pool of standby
nodes warm for automatic failover, and exposes the whole system to you through
a local SOCKS5 proxy and a live dashboard.

```
browser / curl
   │  SOCKS5 127.0.0.1:1080
   ▼
Client (home laptop) ══ mTLS ══▶ Relay ◀══ mTLS ══ Agent (egress node)
   │                              │                    │
   └──── AES-256-GCM end-to-end ──┘                    ▼
        (relay forwards ciphertext only)          internet targets
```

- **Client** — runs at home. Exposes a loopback SOCKS5 proxy (TCP `CONNECT`
  and UDP `ASSOCIATE`, IPv4/IPv6/domain targets with remote DNS) and a live
  dashboard. The optional Windows TUN front end (`viaduct tun`) extends that
  UDP path to apps that cannot speak SOCKS5, including browser WebRTC.
- **Relay** — the only publicly reachable component. Pairs one client with the
  head of a node queue, authenticates every peer with mutual TLS plus
  role-specific challenge tokens, and forwards **ciphertext only**.
- **Agent (node)** — runs on the egress network. The *active* node opens all
  internet connections; every other enrolled node waits in a FIFO standby
  queue and is promoted automatically when the active node disappears.

One Go binary implements all roles (`relay`, `agent`, `client`, and `tun` on
Windows) plus `init` (PKI generation), `node-init` (node configuration),
`enroll` (wizard-link management) and a `dns` diagnostic used by the Android
installer. The core tunnel imports only `golang.org/x/net` and the Go
standard library. The optional Windows TUN front end embeds
`xjasonlyu/tun2socks/v2` (MIT), `wireguard-go` (MIT) and the signed Wintun
DLL; see `THIRD_PARTY_NOTICES.md`.

---

## Why it exists

The original problem: use a university Wi-Fi connection from 2 km away with no
money, no mobile data, no VPS and no hardware to leave on campus. Radio range
is physics and cannot be engineered around — so Viaduct does the only honest
thing that achieves the same practical result: a device that *is* on the
campus network (yours, a friend's phone, any spare laptop) relays your
traffic over the normal internet. Every part of the system is designed to be
brought up on a laptop with zero spend, and to let non-technical friends
contribute an egress node by tapping a single link.

The system is validated to an unusually high standard for a personal project:
byte-exact protocol checks, seeded fault schedules, fuzzed parsers, a
hardware-free full-deployment proof, and an endurance soak — all reproducible
from this repository. What has and has not been proven is stated explicitly
in [`STATUS.md`](STATUS.md); the 24-hour soak was interrupted by host sleep
and an app restart, so no continuous-24 h claim is made. Nothing in this
README overclaims.

---

## Features

**Tunnel and data path**

- SOCKS5 proxy on the client (loopback by default) with TCP `CONNECT` and UDP
  `ASSOCIATE`, IPv4, IPv6 and domain targets; domain names are resolved at the
  egress.
- **Windows TUN front end** (`viaduct tun`, elevated): captures the IPv4
  default routes with Wintun and sends UDP (WebRTC media, QUIC, games) through
  the tunnel while TCP takes the physical adapter directly. This is what makes
  a browser broadcast work without a SOCKS5-aware app. See
  [TUN mode](#tun-mode-browser-webrtc-and-udp).
- Optional HTTP proxy on the client (loopback, `CONNECT` plus plain HTTP) and
  automatic Windows per-user system proxy; no administrator rights needed.
  This covers browsers and other proxy-aware apps, not raw-socket traffic.
  `system_env_proxy` additionally publishes `HTTP_PROXY`/`HTTPS_PROXY` for new
  command-line programs.
- **Direct fallback** (`connect_policy: tunnel_fallback`, the default): if the
  node path cannot open a stream, the client dials the target with its own
  internet so a node-side outage does not take the PC offline. `tunnel` and
  `direct` force one path.
- **Relay-side node health supervision:** agents probe direct internet every
  5s and report it with their stats. If the active node loses internet (or its
  stats stop), the relay moves the client to a standby that still reports
  internet within seconds; it never promotes a node known to be offline.
- Multiplexed channels over one TLS connection; per-channel framing with
  strict bounds (`internal/proto`).
- End-to-end AES-256-GCM between client and agent with sequence numbers; the
  relay never holds the session key.
- Automatic reconnect with bounded exponential backoff (verified never to
  give up or diverge — `internal/backoff`).

**Node fleet**

- Enrolled nodes authenticate with per-node certificates and tokens.
- Only the queue head is active; standbys wait in FIFO order and the next one
  is promoted the moment the active node disconnects. Connected clients
  re-pair automatically.
- The relay also supervises node health: an active node that loses internet
  (or stops sending stats) is replaced automatically by a standby that still
  has internet.
- Enrolled nodes receive the relay's private LAN addresses as
  `relay_candidates`, so a node on the same network can reconnect over the
  LAN when the primary relay path is down.
- One-click node switching from the dashboard (promote any online node).
- Per-node revocation; revoking a shared wizard link revokes every node it
  enrolled.
- Legacy anonymous agents are still accepted (newest connection wins) for
  backward compatibility.

**Enrollment (Node Wizard)**

- The relay operator mints wizard links: single-use, or **shared** — one link
  enrolls many devices, each with its own credentials, up to a device cap.
- The wizard page detects the visitor's platform and shows exactly one
  primary action: Windows opens with an automatic installer download,
  Android shows one copy-paste Termux command, Linux/Mac one shell line.
- Enrolled nodes dial a relay address they can reach: the relay's public
  port (currently `193.200.238.186:48450`), a private zrok share in the
  no-VPS topology, or a LAN candidate when both sides share a network.
  Contributors need no accounts, no port forwarding and no configuration.
- The public queue view (`/q`) exposes node ids and states only — never
  tokens.

**Operations**

- Live dashboard: connection state, session state, byte counters,
  reconnect attempts, the full node table with platform, addresses and queue
  positions, and one-click switching.
- JSON status endpoints on every role for scripted monitoring.
- Structured logging with in-memory ring buffers.

---

## Security model

- **Mutual TLS everywhere.** The relay runs its own private CA and requires
  client certificates from both agents and clients.
- **Challenge tokens.** After TLS, each peer proves knowledge of a per-role
  token with an HMAC over a fresh 32-byte challenge; challenges are
  single-use, blocking replay.
- **End-to-end confidentiality.** Client and agent derive a session key from
  a pre-shared E2E key plus a random session id and wrap every request and
  data frame in AES-256-GCM with strict sequence numbers. The relay can
  observe metadata (timing, sizes, channel counts) and deny service; it
  cannot decrypt payloads.
- **Least-privilege enrollment.** A node's credentials let it be *an egress
  node and nothing else*: node configs never contain client credentials, and
  client configs with node identities are rejected. A compromised node cannot
  impersonate another node or the client.
- **Local-first secrets.** `viaduct init` generates the CA, leaf
  certificates, tokens and the E2E key locally, writes them with restrictive
  permissions, and they are excluded from version control. Enrollment tokens
  are bearer secrets — treat wizard links like passwords.
- **Loopback defaults.** SOCKS5, the optional HTTP proxy and the dashboard
  bind to `127.0.0.1` by default. Keep them there; they have no authentication
  layer of their own.

Full protocol, threat discussion and failure-mode table:
[`docs/architecture.md`](docs/architecture.md).

---

## Quick start

### Current deployment: remote relay (shellter.me)

The relay now runs on an always-on public host, not on the PC. As of
2026-12-19 it is a shellter.me FreeBSD shared shell account (`hassan03`):

- Public endpoint: `193.200.238.186:48450` (TCP, from the account's IPv4 port
  slot). Health/status stays on `127.0.0.1:8081` on the host.
- Files on the host in `~/viaduct`: `viaduct-freebsd-amd64`, `relay.json`,
  `ca.pem`, `relay.pem`, `relay-key.pem`, `start.sh`, `relay.log`.
- No root and no systemd on that host: the relay runs in a detached `tmux`
  session inside a restart loop. `start.sh` recreates the session; crontab
  runs it at `@reboot` and every 5 minutes.
- PKI was generated on the PC in `secrets/relay-pki` with
  `viaduct init --relay-host 193.200.238.186 --relay-ip 193.200.238.186 \
  --relay-addr 193.200.238.186:48450 --relay-listen 0.0.0.0:48450`.
  `secrets/` holds private keys and is git-ignored. Keep `ca-key.pem` on the
  PC only; never copy it to the host.
- The PC runs only the client, when needed:
  `dist\viaduct.exe client -config secrets\relay-pki\client.json` (SOCKS5
  `127.0.0.1:1080`, dashboard `http://127.0.0.1:8787`). Do not enable the
  Windows system proxy, TUN or autostart on the PC.
- A device on the campus network must run the agent
  (`secrets/relay-pki/agent.json` or an enrolled node) to supply the egress.
  See [`docs/relay-hosting.md`](docs/relay-hosting.md) → "Live deployment"
  and [`STATUS.md`](STATUS.md) → "What remains".

Host risks to know: shellter.me gives no SLA, no root and 150 MB of disk; the
account is archived after 90 days without a login; and its banner states "no
tunnels / proxies / exit nodes", so an admin can suspend the relay account.
Build a `freebsd/amd64` binary with
`GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o dist/viaduct-freebsd-amd64 ./cmd/viaduct`
(or a `linux/amd64` binary for a normal VPS).

### Local PC-only topology (zrok overlay, optional)

Previously the whole stack ran on the Windows PC through zrok; that setup was
removed from the PC on 2026-12-19. The script still exists for a no-VPS local
topology. One command brings up the relay, a zrok public share serving the
wizard over the internet, the reserved zrok private share that nodes dial
account-free, your client with SOCKS5 + HTTP proxy + dashboard, and your first
minted wizard links. On Windows the HTTP proxy is also installed as the
per-user system proxy automatically. It is idempotent and safe to re-run.

```powershell
git clone https://github.com/hassan200503/viaduct.git
cd viaduct
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\production-up.ps1
```

You get:

| Endpoint | Where |
| --- | --- |
| SOCKS5 proxy | `127.0.0.1:11090` |
| HTTP proxy | `127.0.0.1:11091` |
| Windows system proxy | set automatically while the client runs |
| Dashboard | `http://127.0.0.1:18799` |
| Wizard + public queue | printed by the script (a `*.shares.zrok.io` HTTPS URL) |

![Viaduct operator dashboard — live connection state, session, throughput, SOCKS5 endpoint and the egress-node queue with one-click switching](docs/screenshots/dashboard.png)

The operator dashboard at a glance: mTLS relay link, campus agent pairing and
the end-to-end AES-256-GCM session all live; SOCKS5 endpoint with copy button;
the egress-node queue showing every enrolled node's state, host and last-seen
time; one-click **Switch node**; and the current wizard address ready to copy
and send to a friend.

Point any browser or application at the SOCKS5 listener ("SOCKS5 with remote
DNS", e.g. `curl --socks5-hostname 127.0.0.1:11090`), and send the wizard URL
to anyone whose network you want to borrow. On Windows, browsers and other
system-proxy-aware apps use `127.0.0.1:11091` automatically; apps that ignore
the system proxy are not redirected.

Running the relay on a normal VPS is the same binary with a `relay.json`; see
[`RUNBOOK.md`](RUNBOOK.md) section 5 and [`docs/relay-hosting.md`](docs/relay-hosting.md).

---

## TUN mode (browser WebRTC and UDP)

Browser broadcasts (YouTube, Facebook, Meet) use UDP for the media path. The
SOCKS5 UDP proxy only helps apps that speak SOCKS5; Chrome does not. The
optional Windows TUN front end closes that gap:

- IPv4 UDP (STUN/RTP/RTCP, QUIC) is captured and sent through the Viaduct
  tunnel to the active node.
- TCP stays on the physical adapter by default (`split_tcp: true`) so the
  relay and ordinary browsing do not hairpin through the tunnel.
- DNS is installed on the TUN adapter (public resolvers by default) so
  name resolution does not depend on a node-local resolver.

Prerequisites: Windows, an **elevated** terminal, the client already running,
an agent built with the UDP data plane, and `wintun.dll` next to the binary.

```powershell
# One-time: download the signed Wintun DLL into dist\ plus its license
.\scripts\fetch-wintun.ps1

# Build the Windows binary (dist\viaduct-windows-amd64.exe)
.\scripts\build.ps1

# Elevated: start the client first, then the TUN front end.
# Uses run\production\tun.json when present, else scripts\tun.example.json.
.\scripts\run-tun.ps1
```

The launcher requests elevation itself if needed. Edit the config's `proxy`
field to match the client's `socks_listen` (production uses
`127.0.0.1:11090`). The config installs `198.18.0.1/15` on a Wintun adapter
named `Viaduct`. Stop with **Ctrl+C**; the split routes and adapter DNS are
removed on exit. If the process is killed, the routes are marked
`store=active` and disappear on reboot; the next run deletes them before
starting.

Equivalent manual start from an elevated prompt:

```powershell
.\dist\viaduct-windows-amd64.exe tun -config .\run\production\tun.json
```

**Agent on the same PC.** Without help, the agent's own target sockets follow
the new TUN routes. TCP survives as a detour, but UDP would loop through the
tunnel. Set `egress_interface` in `agent.json` to the physical adapter name
(e.g. `"Wi-Fi"`) so the agent dials targets, DNS and its egress probes
directly:

```json
{
  "egress_interface": "Wi-Fi"
}
```

Remote nodes do not need this field. When TUN mode is active, prefer
`"connect_policy": "tunnel"` in `client.json`: direct fallback is still safe
with `split_tcp`, but strict tunnel mode keeps proxied TCP on the node.

This is a Windows-only, IPv4-only v1. IPv6 traffic still leaves through the
physical adapter, link-local/multicast discovery may be affected, and BIND is
still rejected.

---

## Quick start (manual, three machines)

Prerequisite: Go 1.24+.

```sh
git clone https://github.com/hassan200503/viaduct.git
cd viaduct
go build -o viaduct ./cmd/viaduct

# Generate a private CA, leaf certificates, role tokens and the E2E key.
./viaduct init --out ./secrets --relay-host relay.example.com \
  --relay-addr relay.example.com:7443

# On the relay host — copy relay.json, ca.pem, relay.pem, relay-key.pem
./viaduct relay -config ./secrets/relay.json

# On the egress node — copy agent.json, ca.pem, agent.pem, agent-key.pem
./viaduct agent -config ./secrets/agent.json

# On your laptop — copy client.json, ca.pem, client.pem, client-key.pem
./viaduct client -config ./secrets/client.json
```

Then open `http://127.0.0.1:8787` and use SOCKS5 `127.0.0.1:1080`.

---

## Enrolling nodes: the one-click wizard

Mint links on the machine that holds the relay state:

```powershell
.\viaduct.exe enroll -config relay.json                # one single-use link
.\viaduct.exe enroll -config relay.json -shared        # one shared link (25 devices)
.\viaduct.exe enroll -config relay.json -shared -uses 20
.\viaduct.exe enroll -config relay.json -list          # tokens + enrolled node ids
.\viaduct.exe enroll -config relay.json -revoke <token-or-node-id>
```

Send one link to any number of people. When they open it, the page shows a
single action for their platform:

- **Windows** — the download of `w.bat` starts on page open; double-clicking
  it enrolls the device, installs an autostart task and starts the node.
- **Android (Termux)** — one copy command; pasting it into Termux installs
  the binary, enrolls, takes a wake lock and starts the node.
- **Linux / macOS** — one `curl … | sh` line.

Each device becomes its own node with its own certificate and token, dials
the relay forever with backoff, and waits in the queue until it is needed.

![The one-click wizard page a friend sees after opening the shared link — platform detected, installer already downloading, nothing installed until a step is run](docs/screenshots/wizard.png)

The wizard page a friend sees: the platform is detected, the installer starts
downloading on page open, and the page explains exactly what will happen.
Nothing is installed until a step is run; the link is shared and each device
that completes a step becomes its own node.

The wizard and the full enrollment flow are documented in the
[Node Wizard section of the RUNBOOK](RUNBOOK.md#0c-node-wizard-one-click-enrolled-egress-nodes).

---

## Verification

Viaduct's guiding rule is **truth over green checkmarks**: a skipped check is
reported as a skip, evidence must be reproducible, and no result is claimed
that was not reproduced. The repository ships four layers of verification.

**1. Unit, integration and algorithmic tests**

```sh
go vet ./...
go test ./...                       # unit + in-process end-to-end integration
go test -race ./...

# Deterministic seeded fault schedules (kill/restart/outage matrix):
VIADUCT_FAULT_SCHEDULES=12 VIADUCT_FAULT_STEPS=5 \
  go test ./integration -run TestSeededFaultSchedules

# Fuzzed protocol and SOCKS parsers (fail closed, never panic):
go test ./internal/proto  -run '^$' -fuzz '^FuzzReadFrame$'   -fuzztime 10s
go test ./internal/client -run '^$' -fuzz '^FuzzSocksRequest$' -fuzztime 10s
```

**2. Hardware-free full-deployment proof.** No Pi, VPS or campus network is
required to reproduce the deployment validation on one machine: WSL2 with
systemd runs the *real* `linux/arm64` agent binary under qemu-user binfmt
behind the *shipped* systemd unit, a userspace WAN emulator imposes 45 ms
latency, 10 ms jitter, 1% loss and a 4 MiB/s cap, and a deterministic origin
makes every transfer SHA-256-verifiable.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\virtual-hardware.ps1
```

The harness proves cross-compilation provenance (ELF machine type, binfmt,
unit hashes), Windows↔WSL reachability, pairing, byte-exact bulk transfer
under impairment, remote DNS, upload round-trips, 24 concurrent channels,
headless browser rendering through SOCKS5, and recovery from SIGKILL, WAN
outage, relay restart, client restart and full VM reboot. Checks that cannot
be exercised in the VM are reported as `SKIP`, never as passes. Design and
limits: [`docs/virtual-hardware.md`](docs/virtual-hardware.md).

**3. Docker topologies** (four nodes with fresh PKI, plain and impaired):
`deploy/docker-compose.test.yml`, `deploy/docker-compose.impaired.yml`.

**4. Endurance soak.** `scripts\soak.ps1` drives a byte-exact probe through
the production tunnel every 60 seconds for 24 hours and writes a CSV plus a
Markdown summary. Completion criteria are strict: every probe byte-exact,
fully paired, no unbounded memory growth, and every failed sample
root-caused. Results live under `run/soak/` (git-ignored) and are summarised
in [`STATUS.md`](STATUS.md).

---

## Repository layout

```text
cmd/viaduct/           one binary: relay, agent, client, init, node-init, enroll
cmd/viaduct-origin/    deterministic HTTP origin for verification
cmd/viaduct-wan/       userspace WAN impairment proxy (test-only)
cmd/viaduct-shelf/     utility commands
viaduct-squeeze/       optional HTML weight reduction (Cloudflare Worker + Rust)
internal/agent/        egress node: dials relay, opens target connections
internal/client/       SOCKS5/HTTP proxy listeners, dashboard, system proxy
internal/relay/        pairing, node queue, promotion, enrollment server
internal/enroll/       wizard-link minting, shared links, per-node revocation
internal/nodewizard/   one-click wizard page (platform detection, installers)
internal/link/         mTLS link with reconnect and backoff
internal/proto/        channel framing (fuzz target)
internal/secure/       end-to-end AES-256-GCM session layer
internal/auth/         challenge tokens, replay protection
internal/certgen/      PKI generation for init
internal/config/       strict per-role JSON configuration
internal/wan/          latency/jitter/loss/bandwidth impairment
internal/backoff/      bounded retry policy
internal/status/       JSON status structures
internal/androiddns/   Android/Termux DNS resolver setup (Tailscale, BSD-3)
internal/netif/        network interface helpers
internal/tunmode/      Windows TUN front end (Wintun + tun2socks)
internal/wizard/       complete setup generator (`viaduct init`)
internal/logging/      structured logging
internal/logbuf/       in-memory ring buffers for logs
internal/version/      build version metadata
integration/           in-process end-to-end harness, seeded fault schedules
deploy/                systemd units, Termux support, Docker test topologies
scripts/               build, production-up/autostart, virtual-hardware, soak,
                       run-tun, fetch-wintun, node/zrok builds, drill helpers
docs/                  architecture, research decisions, virtual-hardware design,
                       relay-hosting (live deployment) and plan-b notes
```

---

## Limitations (stated plainly)

- **SOCKS5 TCP and UDP, plus an optional Windows TUN.** `CONNECT` and
  `UDP ASSOCIATE` are carried through the tunnel; `BIND` is rejected. Browser
  WebRTC needs the bundled `viaduct tun` front end (or another TUN-to-SOCKS
  tool) because browsers ignore the SOCKS5 UDP proxy. TUN mode is
  Windows-only, IPv4-only and needs administrator rights; it is a split
  tunnel (TCP direct, UDP through the node), not a full VPN. Domain names are
  resolved at the egress.
- **Automatic system proxy is Windows-only and proxy-aware-only.** It updates
  the per-user WinINET/Internet Settings proxy while the client runs and
  restores the previous settings on clean shutdown; `system_env_proxy` does
  the same for `HTTP_PROXY`/`HTTPS_PROXY` inherited by newly started
  programs. Apps that ignore both (many games, raw sockets, some updaters)
  still use the local underlay.
- **Failover needs one honest path.** Automatic relay-side failover moves the
  client to another node that has internet, but the PC must still be able to
  reach that node's relay: over its own internet (normal case) or over the LAN
  when the PC's WAN is down and an enrolled node is on the same network. A PC
  with no network path at all cannot be kept online; the LAN candidates make
  the same-LAN case work (relay bound to the LAN, firewall port 7443 open).
- **Throughput follows the path.** The zrok overlay adds a round trip between
  relay and node and measured far below direct in production (1 MB: ~0.25 Mbps
  tunnel vs ~5 Mbps direct). The current shellter.me relay path has not been
  throughput-tested with a real campus agent yet. Direct fallback and LAN
  candidates avoid extra hops when available, but Viaduct is not a bandwidth
  accelerator.
- **Single user, single relay, one active node.** The standby pool exists for
  availability, not for bandwidth aggregation.
- **Streams are not resumed** across a relay/agent restart: the tunnel
  reconnects and new streams work; in-flight streams fail cleanly.
- **Per-channel flow control.** Each channel has a bounded write queue and an
  end-to-end credit window, so a slow target blocks only its own channel and
  does not stall control frames or other channels. Throughput is still bounded
  by the shared TLS connection.
- **The relay sees metadata** (timing, sizes, channel counts) and can deny
  service. It cannot decrypt payloads. There is no traffic obfuscation or DPI
  evasion — this is a personal tunnel, not a censorship-resistance tool.
- **Dashboard, SOCKS5 and the HTTP proxy are loopback-only** by design. Do
  not expose them.
- **The relay needs an always-on host and is a single point of failure.** The
  current relay runs on a free shared FreeBSD shell account (shellter.me,
  `193.200.238.186:48450`): no root, no systemd (tmux restart loop plus a
  crontab keeper), 150 MB of disk, no SLA, and the account is archived after
  90 days without a login. The site banner says "no tunnels / proxies / exit
  nodes", so an admin can suspend the account. If the relay host is down, the
  tunnel is down ([`docs/relay-hosting.md`](docs/relay-hosting.md)).
- **Physical claims are bounded.** Real campus Wi-Fi behaviour, a physical
  Raspberry Pi and real VPS throughput are validated by emulation or still
  pending; the 24-hour soak on the production path is incomplete; and the
  Windows TUN/UDP path is not yet validated end to end. The remote relay is
  verified from the PC (TLS handshake and a temporary PC agent–client pair
  with a SOCKS5 HTTP 200 fetch), but traffic through a real campus agent on
  that relay is still to be proven. [`STATUS.md`](STATUS.md) says exactly
  which is which. Emulation proves the software path, not radio physics or
  thermal survival.

---

## Acceptable use

University networks almost always have acceptable-use policies covering
always-on devices, traffic relaying and VPN-like use. Before deploying a node
on any network you do not own, get explicit permission from its operator.
This software does not grant legal clearance and its authors make no claim
about the permissibility of any specific deployment. Use it only on networks
and hardware you are authorised to use.

## License

MIT. The Android DNS resolver in `internal/androiddns` is adapted from
Tailscale (BSD-3-Clause) and uses `golang.org/x/net`; see
`THIRD_PARTY_NOTICES.md` and `internal/androiddns/LICENSE`.
