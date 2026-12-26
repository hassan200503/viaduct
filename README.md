# Viaduct

> **Project status (2026-12-24): pre-1.0, not yet enterprise-ready.**
> The data plane and key lifecycle are well tested. An optional admin plane
> with OIDC login, RBAC and a policy API exists, and the active agent enforces
> egress policy with relay-pushed snapshots and audited decisions. There is no
> external security audit yet. Do not describe this project as enterprise-ready,
> ISO 27001 or SOC 2 certified. See
> [`docs/enterprise-plan.md`](docs/enterprise-plan.md),
> [`docs/threat-model.md`](docs/threat-model.md) and [`SECURITY.md`](SECURITY.md).

Viaduct is a self-hosted zero-trust egress and access platform. One
*client* connects to one *active egress node* through a *relay*. The relay
pairs peers, keeps a pool of standby nodes warm, and forwards **ciphertext
only**. The client exposes a SOCKS5 proxy, an optional HTTP proxy, and a local
dashboard.

Use it to reach or egress through networks you are authorized to use: a lab,
an office, a partner site, a cloud VPC, or a spare device on another network.
One Go binary provides every role, and any machine can join the node pool with
one enrollment link. Product direction and research are in
[`docs/product-strategy.md`](docs/product-strategy.md).

```text
apps / browser / curl
   │  SOCKS5 127.0.0.1:1080
   ▼
Client ══ mTLS ══▶ Relay ◀══ mTLS ══ Agent (egress node)
   │                 │                    │
   └──── AES-256-GCM end-to-end ─────────┘
        (relay forwards ciphertext only)  ▼
                                     internet targets
```

- **Client** — exposes loopback SOCKS5 (TCP `CONNECT`, UDP `ASSOCIATE`,
  IPv4/IPv6/domain targets with remote DNS), optional HTTP proxy, a local
  dashboard, and an optional Windows TUN front end.
- **Relay** — the only publicly reachable component. It pairs one client with
  the head of a node queue and authenticates every peer with mutual TLS plus
  role challenge tokens.
- **Agent (node)** — runs on the egress network. The active node opens all
  target connections; standby nodes wait in FIFO order and are promoted
  automatically.

The core tunnel uses only the Go standard library and `golang.org/x/net`. The
optional Windows TUN front end embeds `tun2socks`, `wireguard-go` and the
signed Wintun DLL; see `THIRD_PARTY_NOTICES.md`.

---

## Features

**Tunnel and data path**

- SOCKS5 proxy (loopback by default) with TCP `CONNECT` and UDP `ASSOCIATE`;
  domain names resolve at the egress.
- Optional HTTP proxy and automatic per-user Windows system proxy.
- **Direct fallback** (`connect_policy: tunnel_fallback`, the default): if the
  node path cannot open a stream, the client dials the target directly, so a
  node-side outage does not take the client offline. `tunnel` and `direct`
  force one path. Direct fallback is disabled for policy denials and while
  fresh relay status says egress policy is enforced.
- **Deny-by-default policy engine** (`internal/policy`): rules bind subjects
  (users, groups, workloads, agents) to hosts, wildcard domains, CIDRs, ports
  and protocols. Explicit deny wins (ADR 0007).
- **Data-plane policy enforcement** (ADR 0010): the relay maps client tokens
  to authenticated subjects (`client_subject` and `client_identities`), pushes
  digest-checked policy snapshots to agents, and audits one `policy.decision`
  event per evaluated connection open. The active agent resolves the target,
  evaluates every candidate address, dials the allowed resolved IP and returns
  `policy_denied` for blocked traffic. SOCKS5 replies `0x02` and the HTTP
  proxy replies `403`. An enforcing relay rejects outdated agents and clients
  that do not advertise `policy-v1`.
- **Optional admin plane** (`internal/admin`): OIDC login (authorization code
  + PKCE, RS256 ID token verification), RBAC roles (viewer, auditor,
  operator, admin, owner), hashed server-side sessions (optional atomic
  durable store), one-time local break-glass owner login, per-IP failure
  limits, CSRF and Origin checks, a policy GET/PUT API, a dry-run connection
  test API, audit read/verify API and a small static console. Non-loopback
  listeners need TLS, the admin block requires `audit_log`, and admin actions
  are audited (ADR 0009, ADR 0011). It is off unless configured in
  `relay.json`.
- **Windows TUN front end** (`viaduct tun`, elevated): sends UDP (WebRTC,
  QUIC, games) through the tunnel while TCP takes the physical adapter
  directly. It is Windows-only, IPv4-only and split, not a full VPN.
- Relay-side node health supervision: agents probe their internet every 5 s
  and report it; the relay moves the client to a healthy standby within
  seconds and never promotes a node known to be offline.
- Multiplexed channels over one TLS connection with bounded framing.
- End-to-end AES-256-GCM with sequence numbers between client and agent.
- Automatic reconnect with bounded exponential backoff.

**Node fleet and enrollment**

- Enrolled nodes authenticate with per-node certificates and tokens.
- One active node plus a FIFO standby queue; automatic promotion and
  re-pairing when the active node drops.
- Enrolled nodes get the relay's private LAN addresses as `relay_candidates`,
  so a node on the same network can reconnect over the LAN.
- One-click node switching from the relay dashboard.
- Per-node revocation; revoking a shared wizard link revokes every node it
  enrolled.
- **Node Wizard:** mint single-use links, or one **shared** link that enrolls
  many devices up to a cap. The page detects the visitor's platform and shows
  one action for Windows, Android/Termux, or Linux/macOS. Each device becomes
  its own node.
- Legacy anonymous agents are still accepted for backward compatibility.

**Security and operations**

- Mutual TLS from a private CA; per-role challenge tokens with single-use
  nonces.
- **Separated signers:** keep the root CA key offline; the relay holds only a
  path-length-0 intermediate CA (`viaduct ca ...`). Node certificates default
  to 30 days and renew automatically with the per-node token (ADR 0005).
- **Per-node E2E keys:** each node gets an HKDF-derived key and `key_id`; the
  relay never sees the key (ADR 0004).
- **Key rotation with overlap:** `viaduct enroll -rotate-node <id>` advances
  the node's key epoch; the old epoch stays accepted until the next rotation.
  Agents fetch the new key from `POST /node-key` and reconnect (ADR 0006).
- **Tamper-evident audit log:** append-only JSONL (0600, 8 MiB rotation) for
  auth, enrollment, renewal, rotation, failover, dashboard failures and every
  policy decision. Lines form a SHA-256 hash chain that
  `viaduct audit verify FILE` checks offline (ADR 0002, ADR 0008). The admin
  API can read/verify the active log and its one rotated predecessor for
  roles with `audit.read`.
- Per-IP failure limiting for auth, dashboard, admin login and break-glass
  attempts (ADR 0003, ADR 0011).
- Relay dashboard with bearer token, strict CSP and optional TLS; plain HTTP on
  a non-loopback address needs explicit `dashboard_allow_plain_http: true`.
- Geolocation lookup is off by default (`geo_lookup`).

---

## Security model

- **Relay confidentiality.** The relay can observe metadata (timing, sizes,
  channel counts) and deny service. It cannot decrypt payloads.
- **Least privilege.** Node credentials let a device be an egress node only.
  A compromised node learns only its own derived key.
- **Policy at the egress.** The relay maps client tokens to authenticated
  subjects and pushes digest-checked policy snapshots. The active agent
  evaluates each open against the resolved destination and reports every
  decision for audit. The relay stays ciphertext-only. A compromised agent is
  the enforcement point and can bypass policy or lie in its report.
- **No secret logging.** Audit, auth and status output never contain tokens,
  wizard links, keys or payloads.
- **Loopback defaults.** SOCKS5, HTTP proxy and client dashboard bind to
  `127.0.0.1`. The relay dashboard needs TLS or loopback; plain HTTP elsewhere
  is an explicit opt-in.
- **No third-party dependency by default.** Optional geolocation is off and
  uses plain HTTP when enabled; leave it off for private deployments.

Full threat register and failure modes:
[`docs/threat-model.md`](docs/threat-model.md),
[`docs/architecture.md`](docs/architecture.md), and the ADRs under
[`docs/adr/`](docs/adr/).

---

## Quick start

Requirements: Go `1.26.12` or later (see `go.mod`). The `docker/Dockerfile`
builds a test and demo image; there is no published production image.

```sh
git clone https://github.com/hassan200503/viaduct.git
cd viaduct
go build -o viaduct ./cmd/viaduct

# Generate a private CA, certificates, role tokens and the E2E key.
./viaduct init --out ./secrets --relay-host relay.example.com \
  --relay-addr relay.example.com:7443

# Relay host: copy relay.json, ca.pem, relay.pem, relay-key.pem
./viaduct relay -config ./secrets/relay.json

# Egress node: copy agent.json, ca.pem, agent.pem, agent-key.pem
./viaduct agent -config ./secrets/agent.json

# Client: copy client.json, ca.pem, client.pem, client-key.pem
./viaduct client -config ./secrets/client.json
```

Open `http://127.0.0.1:8787` for the client dashboard and use SOCKS5
`127.0.0.1:1080`. Keep `secrets/` out of version control; it is already in
`.gitignore`.

For production, put the root key offline and use an intermediate CA on the
relay. A minimal egress policy is deny-by-default: create `policy.json` with
an explicit allow rule before enabling enforcement, or all data-plane opens
are denied. Add `policy` and client identity entries to `relay.json`; the
relay and agents must both support `policy-v1`. The full procedure, systemd
units, policy rollout, key rotation, backup and troubleshooting are in the
[RUNBOOK](RUNBOOK.md).

### Dashboards

The client dashboard shows the live path, throughput, paired egress node and
recent events. Captured from a local loopback relay/agent/client topology with
host-identifying fields masked:

<img src="docs/screenshots/client-dashboard.png" alt="Client dashboard showing relay authenticated, egress agent paired, throughput chart, SOCKS5 endpoint and recent events" width="760">

The relay dashboard adds node inventory and link health (it requires its
bearer token):

<img src="docs/screenshots/relay-dashboard.png" alt="Relay dashboard showing relay online, active egress node and client connected, throughput chart and node inventory" width="760">

### Enrolling nodes with one link

On the machine that holds the relay state:

```sh
./viaduct enroll -config relay.json                 # one single-use link
./viaduct enroll -config relay.json -shared         # one shared link (25 devices)
./viaduct enroll -config relay.json -shared -uses 20
./viaduct enroll -config relay.json -list           # tokens and nodes
./viaduct enroll -config relay.json -revoke <token-or-node-id>
./viaduct enroll -config relay.json -rotate-node <node-id>
```

The relay needs an `enroll` section (HTTPS `base_url`, `relay_addr`,
`ca_cert`/`ca_key`, `e2e_key`, `state_file`, optional `bin_dir`) and the
downloadable node binaries in `bin_dir`. See the
[Node Wizard section of the RUNBOOK](RUNBOOK.md#6-node-wizard).

![Node Wizard enrollment page: platform detected, installer ready](docs/screenshots/wizard.png)

---

## Audit verification

```sh
./viaduct audit verify /var/lib/viaduct/audit.jsonl
./viaduct audit verify -json /var/lib/viaduct/audit.jsonl
```

It reports the first edited, missing, inserted or reordered line. A hash
chain proves the chained history is intact; signed checkpoints that also
prove completeness are planned for Phase 3.

---

## Key rotation

Each enrolled node has a key epoch. Rotation changes the node's key without
changing its node id or certificates.

```sh
./viaduct enroll -config relay.json -rotate-node node-2
# rotated node-2: current key id node-2@2
```

- The relay accepts the current and previous epoch while the agent catches up.
- The agent polls `POST /node-key` every 5 minutes (and at startup), updates
  its key in memory, and reconnects to present the new key id.
- The client derives the matching key from `PEER_READY`. Upgrade clients
  before rotating nodes to a new epoch.
- Rotate twice to retire an older epoch.

See [`docs/adr/0006-e2e-key-rotation-with-overlap.md`](docs/adr/0006-e2e-key-rotation-with-overlap.md).

---

## Verification

The repository ships several verification layers:

```sh
gofmt -l .
go vet ./...
go test ./...                   # unit + in-process end-to-end integration
go test -race ./...

# Deterministic seeded fault schedules:
VIADUCT_FAULT_SCHEDULES=12 VIADUCT_FAULT_STEPS=5 \
  go test ./integration -run TestSeededFaultSchedules

# Fuzzed parsers (fail closed, never panic):
go test ./internal/proto  -run '^$' -fuzz '^FuzzReadFrame$'   -fuzztime 10s
go test ./internal/client -run '^$' -fuzz '^FuzzSocksRequest$' -fuzztime 10s
```

- **Unit and integration tests** cover protocol framing, auth replay and role
  binding, per-node and rotated keys, certificate renewal, audit and rate
  limits, reconnect and failover.
- **Docker topologies** (`deploy/docker-compose.test.yml`, impaired variant
  with `tc netem`) run real binaries end to end in CI.
- **Virtual hardware** (`scripts/virtual-hardware.ps1`, design in
  [`docs/virtual-hardware.md`](docs/virtual-hardware.md)) runs a real
  `linux/arm64` agent under qemu behind a WAN emulator from one Windows host.
- **Soak** (`scripts/soak.ps1`) runs byte-exact probes for a set duration and
  writes a CSV and summary.
- **Security CI:** govulncheck, CodeQL, Dependabot, cross-compilation of four
  targets, and Docker end-to-end runs.

Local verification on 2026-12-24: `gofmt`, `go vet`, `go build` and full
`go test ./... -count=1` passed on the current tree. GitHub Actions runs the
race tests, `govulncheck`, cross-compilation for linux/amd64, linux/arm64,
android/arm64 and windows/amd64, and the Docker clean and impaired end-to-end
topologies; the latest `main` run passed. The 24-parallel-transfer check
allows transient retries under 1% impaired-network loss but still fails if the
path is unhealthy.

What is proven and what is not is listed in [`STATUS.md`](STATUS.md).

---

## Repository layout

```text
cmd/viaduct/           one binary: relay, agent, client, init, node-init,
                       enroll, ca, audit, admin, tun, version, dns
cmd/viaduct-origin/    deterministic HTTP origin for verification
cmd/viaduct-wan/       userspace WAN impairment proxy (test-only)
cmd/viaduct-shelf/     utility commands
viaduct-squeeze/       optional HTML weight reduction worker (Rust + Cloudflare)
internal/agent/        egress node: relay loop, tunnel, stats, renewal, key sync
internal/client/       SOCKS5/HTTP proxy, dashboard, system proxy, fallback
internal/relay/        pairing, node queue, failover, enrollment server
internal/enroll/       wizard links, node credentials, renewal, rotation
internal/policy/       deny-by-default policy engine and decision audit
internal/rbac/         fixed admin roles and permissions
internal/admin/        OIDC login, sessions, break-glass, audit and policy APIs, console
internal/nodewizard/   one-click wizard page and installers
internal/link/         mTLS link and challenge-response auth
internal/proto/        channel framing (fuzzed)
internal/secure/       AES-256-GCM session layer and HKDF per-node keys
internal/auth/         token envelopes and HMAC proofs
internal/certgen/      root/intermediate/leaf certificates, TLS configs
internal/config/       strict per-role JSON configuration
internal/audit/        append-only JSONL audit log
internal/wan/          latency/jitter/loss/bandwidth impairment
internal/backoff/      bounded retry policy
internal/status/       JSON status structures
internal/androiddns/   Android/Termux DNS setup (Tailscale, BSD-3)
internal/tunmode/      Windows TUN front end (Wintun + tun2socks)
internal/wizard/       setup generator (`viaduct init`)
integration/           in-process end-to-end harness and fault schedules
deploy/                systemd units, Docker test topologies
scripts/               build, node/zrok builds, virtual-hardware, soak, TUN
docs/                  architecture, threat model, ADRs, enterprise plan,
                       virtual-hardware design
```

---

## Limitations (stated plainly)

- **Bearer-token subjects, not data-plane user login.** OIDC login and RBAC
  protect the optional admin console and policy API. Client traffic still uses
  one client slot and one client config per relay pairing. Policy subjects
  come from bearer tokens (`client_token` or `client_identities`), not from an
  end-user IdP login or device attestation. Policy is enforced per connection
  by the active agent. Admin sessions stay in memory unless
  `admin.session_store` is set; durable sessions are local to one relay.
  Break-glass is a one-time local owner token minted on the relay host, not a
  replacement for OIDC. Node, enrollment and role admin APIs are not wired
  yet.
- **Single relay, one active node.** Standby nodes provide availability, not
  bandwidth aggregation. The relay host is a single point of failure.
- **No resumable streams.** A relay or agent restart drops in-flight streams;
  new streams work after reconnect.
- **Proxy-aware apps only, unless you use TUN.** SOCKS5 and HTTP proxying do
  not capture raw sockets. The Windows TUN front end covers UDP only.
- **Metadata is visible to the relay.** Timing, sizes and channel counts are
  not hidden. There is no traffic obfuscation or DPI evasion.
- **No external audit yet.** No SBOM, signed release or pentest is included.
  Do not claim enterprise readiness or compliance certification.
- **No master-key rotation automation.** Per-node epochs rotate derived keys.
  Changing the shared master key still requires re-enrolling nodes.

---

## Acceptable use

Use Viaduct only on networks and devices you are authorized to use. Follow
the acceptable-use policy of every network you join or egress through. This
software does not grant legal clearance.

## License

MIT. The Android DNS helper in `internal/androiddns` is adapted from Tailscale
(BSD-3-Clause). See `THIRD_PARTY_NOTICES.md`.
