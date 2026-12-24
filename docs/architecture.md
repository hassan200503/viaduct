# Phase 1 — Architecture

## 1. Components

```mermaid
flowchart LR
    subgraph ClientNet["Client network"]
        B["Client apps<br/>apps → SOCKS5"]
        C["viaduct client<br/>SOCKS5 + dashboard + E2E"]
        B -->|SOCKS5 127.0.0.1:1080| C
        D["Dashboard<br/>127.0.0.1:8787"]
        C -->|serves| D
    end

    subgraph RelayHost["Relay host"]
        R["viaduct relay<br/>mTLS listener + health"]
    end

    subgraph Egress["Egress network"]
        A["viaduct agent<br/>outbound TCP + E2E"]
        T["Internet targets<br/>TCP 80/443/…"]
        A -->|TCP| T
    end

    C <==>|"TLS 1.2+ mTLS<br/>token auth"| R
    A <==>|"TLS 1.2+ mTLS<br/>token auth"| R
    C -. "AES-256-GCM end-to-end<br/>through the relay" .-> A
```

The Relay pairs exactly one Agent with exactly one Client. The Agent is the
only node that opens connections to internet targets. The Client exposes a
SOCKS5 proxy to local apps. The dashboard is served locally by the Client.

## 2. Wire protocol (v1)

### 2.1 Framing

All messages are frames over the TLS connection:

| Field | Size | Notes |
| --- | --- | --- |
| length | 4 bytes, big-endian | payload length, excluding this 12-byte header |
| version | 1 byte | `1` in this release |
| type | 1 byte | see below |
| flags | 2 bytes, big-endian | bit 0 = AEAD-encrypted inner frame |
| channel | 4 bytes, big-endian | `0` for control; `1..2^32-1` for streams |
| payload | `length` bytes | encrypted payload starts with a 12-byte nonce |

Maximum frame length is 1 MiB. Data frames carry at most 32 KiB of plaintext.
Unknown versions are rejected; unknown frame types from a peer close the
session (fail closed). Read and write deadlines are always set.

### 2.2 Message types

| Type | Value | Direction | Purpose |
| --- | --- | --- | --- |
| `HELLO` | 1 | peer → relay | protocol version, role, 16-byte nonce |
| `AUTH_CHALLENGE` | 2 | relay → peer | 32-byte random challenge |
| `AUTH_RESPONSE` | 3 | peer → relay | HMAC-SHA256 token proof |
| `AUTH_OK` | 4 | relay → peer | authenticated |
| `AUTH_ERR` | 5 | relay → peer | authentication failed, then close |
| `PEER_READY` | 6 | relay → both | both roles present; start session |
| `PEER_LOST` | 7 | relay → peer | the other role disconnected |
| `STATUS` | 8 | relay → client | relay/agent status JSON (dashboard) |
| `PING` | 9 | both | keepalive |
| `PONG` | 10 | both | keepalive reply |
| `SESSION_INIT` | 11 | client → agent | random 16-byte session ID (plaintext metadata) |
| `OPEN` | 12 | client → agent | encrypted target request |
| `OPEN_OK` | 13 | agent → client | encrypted target connected |
| `OPEN_ERR` | 14 | agent → client | encrypted failure + code/message |
| `DATA` | 15 | both | encrypted stream bytes |
| `CLOSE` | 16 | both | sender finished writing this channel |
| `AGENT_STATS` | 17 | agent → relay | counters for the dashboard (no payload data) |
| `SHUTDOWN` | 18 | reserved | not used in v1 |
| `SESSION_ACK` | 19 | agent -> client | new session installed; client may switch keys |
| `CONTROL` | 20 | client -> relay | operator node switch request |
| `WINDOW_UPDATE` | 21 | both | encrypted per-channel credit |
| `POLICY` | 22 | relay -> agent | chunked policy snapshot with digest |
| `POLICY_DECISION` | 23 | agent -> relay | allow or deny report for one open |

### 2.3 Authentication handshake

1. Peer opens TLS with a client certificate signed by the project CA and
   verifies the Relay certificate against the same CA and expected server name.
   TLS 1.2 is the minimum; TLS 1.3 is preferred. The certificate CN must match
   the claimed role (`agent` or `client`).
2. Peer sends `HELLO{version, role, nonce}`.
3. Relay replies with `AUTH_CHALLENGE{challenge}` — 32 fresh random bytes.
4. Peer replies with
   `AUTH_RESPONSE{HMAC-SHA256(token, "viaduct-auth-v1\n" + role + "\n" + challenge + "\n" + nonce)}`.
5. Relay compares in constant time and sends `AUTH_OK` or `AUTH_ERR`.
6. A role slot is claimed only after successful authentication. A newer
   connection with a valid token and certificate replaces the previous peer for
   the same role (the stale connection is closed and the paired peer is told
   `PEER_LOST`); this is the automatic recovery path for half-open TCP after a
   Wi-Fi switch, NAT rebinding or a sleeping laptop. Keepalive detection frees
   slots within 60 s when no replacement arrives.

Replay is prevented by the fresh relay challenge and peer nonce; a recorded
response is useless on a new connection. Tokens and the E2E key are generated
by `viaduct init` and never committed.

### 2.4 End-to-end session and channels

After both peers are authenticated the Relay sends `PEER_READY` to each,
including the active `node_id`. Enrolled nodes hold their own key derived from
the client's master key (`HKDF-SHA256(master, salt="viaduct-node-key-v1",
info="viaduct-node-v1 <node-id>")`) and the client derives the same key for
the active node. Legacy nodes and relays use the shared key. The Client
generates a random 16-byte session ID and sends `SESSION_INIT` (plaintext
metadata with `key_id`; the Relay may see the random ID but cannot use it
without the key). Both endpoints derive:

```
key_c2a = HKDF-SHA256(ikm = e2e_key, salt = session_id, info = "viaduct-e2e-v1 c2a", 32)
key_a2c = HKDF-SHA256(ikm = e2e_key, salt = session_id, info = "viaduct-e2e-v1 a2c", 32)
```

Both directions use AES-256-GCM with independent sequence numbers. The 12-byte
nonce is 4 zero bytes followed by the 8-byte counter, transmitted explicitly.
The AAD is the 12-byte frame header plus the session ID; tampering with type,
channel or length breaks authentication. Receivers expect the exact next
sequence number; duplicates, reordering or gaps close the session. New session
IDs on every pairing prevent nonce reuse across reconnects.

The Agent installs the session when it receives `SESSION_INIT` and replies with
`SESSION_ACK` carrying the same session ID and its `key_id`. An agent with a
configured `key_id` rejects a missing or different one. If a legacy agent
returns an ACK without a `key_id`, the client retries once with the shared base
key so mixed versions still connect. The Client keeps its previous session
until that ACK arrives, then switches atomically. This ordering prevents
frames already in flight from the previous pairing from being decrypted with the
new key. The Relay forwards the ACK without interpreting it.

Channels:

1. A SOCKS5 `CONNECT` at the Client allocates a channel and sends an encrypted
   `OPEN{network:"tcp", host, port}`.
2. The Agent validates the request, dials the target with a 10 s timeout
   (resolving names at the egress) and replies `OPEN_OK` or `OPEN_ERR`.
3. Both directions exchange encrypted `DATA` frames (≤32 KiB plaintext).
4. `CLOSE` means "the sender has finished writing". The receiver half-closes
   the corresponding TCP write side and continues reading until its own EOF,
   then sends its own `CLOSE`. This preserves request/response half-close
   semantics.
5. When the tunnel or pairing is lost, every open channel is failed promptly;
   nothing is left hanging. Existing streams are not resumable in v1. After
   reconnect and a new `SESSION_INIT`, new channels work normally.

UDP uses the same framing with `OPEN{network:"udp"}`. The Agent dials a
connected `udp` socket to the target; each `DATA` frame is one datagram, and
`CLOSE` releases the association. Because UDP has no backpressure, a full
per-channel queue drops that datagram and keeps the association alive (the
opposite of TCP, where queue overflow closes the channel). The Client enforces
the 32 KiB plaintext bound per datagram; SOCKS5 fragments (`FRAG != 0`),
reserved-byte violations and port 0 are rejected.

### 2.5 Metadata and status

The Relay never decrypts inner frames. It counts forwarded bytes and observes
frame type/channel/volume. The Agent sends periodic `AGENT_STATS` (active
channels, byte counters, uptime, runtime heap/goroutines). The Relay combines
that with its own state and sends `STATUS` JSON to the Client every 2 s. The
Client merges its local state with the latest Relay status for the dashboard.
The Relay's health/status HTTP listener binds to loopback by default.

When egress policy is enforced (ADR 0010), the Relay maps each client token to
authenticated subjects and overwrites `SESSION_INIT.Subjects` before forwarding.
After `AUTH_OK` it streams the policy snapshot to agents in `POLICY` chunks.
The active agent resolves the target, evaluates every candidate address and
sends one `POLICY_DECISION` before dialing. The Relay writes a
`policy.decision` audit event and exposes `policy` in `STATUS` and `/status`.
The client keeps the latest `STATUS` snapshot and uses it to suppress direct
fallback while enforcement is fresh.

### 2.6 Optional TUN front end (Windows)

`viaduct tun` turns the SOCKS5 UDP path into an OS-wide route for apps that
cannot use SOCKS5 (browsers, WebRTC). It is a separate, elevated process so
the client keeps its least-privilege loopback posture:

1. Create (or reuse) a Wintun adapter named `Viaduct` inside a gVisor netstack
   (`xjasonlyu/tun2socks/v2`), assign `198.18.0.1/15` and MTU 1400, and install
   `0.0.0.0/1` + `128.0.0.0/1` via the adapter. These split defaults override
   the physical default route without replacing it.
2. The netstack dialer is split. Every captured UDP flow is carried by the
   client's SOCKS5 `UDP ASSOCIATE`; every captured TCP flow is dialed directly
   on the physical adapter with `IP_UNICAST_IF`, so relay TCP never
   hairpins through the node.
3. DNS is installed on the adapter (public resolvers) and therefore also
   travels the split path. IPv6 and link-local multicast are not captured in
   v1.
4. On exit the routes are deleted and the adapter's address/DNS are reset.
   Routes use `store=active` so a crash cannot survive a reboot; the next run
   deletes stale split routes before choosing the physical adapter.

An agent that shares the PC with the TUN must set `egress_interface`; its
target, DNS and probe dials are then bound to the physical adapter as well.
Without that, UDP target datagrams re-enter the TUN and loop through the
tunnel. Tests cover interface detection (`GetBestInterface`) and a bound dial;
end-to-end TUN validation still requires an elevated run.

## 3. State and failure modes

| Component / event | What happens | Recovery | State that survives |
| --- | --- | --- | --- |
| Relay process crash | Both peers lose TLS; in-flight channels fail | Agent and Client retry with exponential backoff + jitter (1 s → 30 s cap, infinite); Relay restarts from config/certs | Config, CA and certs on disk; nothing in memory needs to survive |
| Relay restart | Same as above; pairing is lost | Peers reconnect; Relay waits for both; `PEER_READY` starts a fresh session | — |
| Agent crash / Wi-Fi drop | Client receives `PEER_LOST` or times out; channels fail cleanly; dashboard turns degraded/red | Agent reconnects; Client keeps its Relay connection; new session starts when Agent returns | Agent config/certs; systemd restarts the unit |
| Client crash / home network change | Relay drops the Client; Agent remains connected | Client reconnects; if its IP changed, the outbound TLS connection is re-established; no inbound port needed | Client config/certs |
| Duplicate peer for a role | New authenticated connection takes over the role, the stale socket is closed and the paired peer gets `PEER_LOST`; a fresh session is negotiated with the survivor | The survivor keeps its relay connection and waits for `PEER_READY` | — |
| Bad token / replayed auth | `AUTH_ERR`, connection closed after a short delay; no role slot claimed | Peer retries; operator fixes the token | — |
| Lost TLS certificate validity | TLS handshake fails; peer retries and logs | Rotate certs with `viaduct init` (existing output directory) and restart | — |
| Stalled TCP target | The Agent dial times out; Client receives `OPEN_ERR`; SOCKS request fails cleanly | New request can retry | — |
| Slow channel | Per-connection write deadlines (30 s) bound the damage; slow streams can briefly apply head-of-line backpressure to the multiplexed tunnel | The stream errors and closes; the tunnel stays up | — |
| Dashboard HTTP crash | Not applicable: it is in the Client process; a Client crash restarts via the supervisor | Restart Client | — |

## 4. Security properties and explicit trust boundaries

- **Confidentiality/integrity of proxied traffic:** end-to-end AES-256-GCM
  between Agent and Client. The Relay sees ciphertext, frame timing, sizes and
  channel IDs — not hosts, ports or content.
- **Node authentication:** private-CA mTLS plus per-role tokens with a fresh
  challenge. A stolen certificate alone is insufficient; a stolen token alone
  is insufficient.
- **Replay:** fresh challenge per connection; fresh session ID and keys per
  pairing; strict sequence numbers inside a session.
- **Fail closed:** unknown protocol version/type, AEAD failure, sequence
  mismatch and TLS errors terminate the connection rather than downgrading.
- **Trusted but honest Relay assumption:** the operator runs the Relay. It is
  trusted for availability and metadata, not for plaintext. A compromised
  Relay can deny service, drop/reorder frames (which fails closed), or lie in
  `STATUS`; it cannot read or forge proxied payloads without the E2E key.
- **Endpoint trust:** a compromised client or node host can read traffic at the
  endpoint. This system does not defend against a compromised endpoint. The
  active agent is the policy enforcement point, so a compromised agent can
  ignore policy and send false decision reports.
- **Policy enforcement:** the Relay is the policy administrator (subjects,
  snapshots, audit) and the active agent is the enforcement point. Policy is
  evaluated per connection, not per packet. Enforcing Relays reject outdated
  agents and clients that do not advertise `policy-v1`.
- **No traffic obfuscation:** TLS is visible as TLS. This is not a censorship
  circumvention or DPI-evasion product.
- **Operational controls (0.2.0):** failed token proofs and failed relay
  dashboard tokens are limited per remote IP (default 10 per 300 seconds),
  and an optional append-only JSON Lines audit log records auth, pairing,
  node failover/switch/promotion/revocation and dashboard failures. The audit
  log never contains tokens, keys or payloads. Third-party node geolocation
  is off unless `geo_lookup` is enabled. See `docs/adr/0002-relay-audit-log.md`
  and `docs/adr/0003-auth-rate-limiting.md`.

## 5. Non-goals (v1)

- Not a general-purpose VPN or a replacement for WireGuard/Tailscale.
- Not multi-user or multi-tenant yet: the current build has one Relay role
  with one client slot and a queue of enrolled nodes, one shared E2E key per
  enrollment group and shared role tokens. OIDC login and RBAC exist for the
  optional admin plane (ADR 0009). Egress policy is enforced per connection by
  the active agent (ADR 0010); client policy subjects come from bearer tokens,
  not per-user OIDC login, and there is no device attestation. Remaining
  roadmap items are in [`docs/enterprise-plan.md`](enterprise-plan.md).
- SOCKS5 `CONNECT` and `UDP ASSOCIATE` are supported; `BIND` is rejected.
- The bundled TUN front end is Windows-only, IPv4-only and split: UDP goes
  through the node, TCP goes direct. It needs administrator rights and is not
  a full-device VPN.
- No resumable streams across reconnects; no transparent IP forwarding.
- The optional admin console (ADR 0009) runs on its own listener and needs an
  OIDC provider; the read-only dashboard has no remote exposure by default.
- No Windows service installer in v1 (documented start/stop scripts instead).
- Node certificates renew automatically for enrolled nodes; certificates from
  `viaduct init` must be rotated manually.
- No claim of legal permission for any specific network; see the README
  acceptable-use note.

## 6. Validation topology (virtual hardware)

When no hardware is available, the same roles are exercised on a single
machine so the shipped artifacts stay under test:

```mermaid
flowchart LR
    subgraph Win["Windows host"]
        B["curl / headless browser"] -->|"SOCKS5 127.0.0.1:11080"| C["viaduct client<br/>(windows-amd64)"]
    end
    subgraph WSL["WSL2 Ubuntu, systemd"]
        W["viaduct-vhw-wan :17444<br/>45 ms ± 10 ms, 1% loss, 4 MiB/s"] --> R["viaduct-vhw-relay :17443"]
        A["viaduct-agent.service<br/>real linux/arm64 ELF under<br/>qemu-user binfmt"] -->|"outbound mTLS"| W
        O["viaduct-vhw-origin :19000"] -->|"dialed by agent"| A
    end
    C <==>|mTLS| R
    C -. "AES-256-GCM end-to-end" .-> A
```

- **Production vs test.** In production the Agent runs on an egress host
  and dials the relay over its network. In the validation
  topology every server-side role runs in one WSL VM, and the WAN emulator
  sits between Agent and Relay purely to impose impairment. The agent binary,
  its systemd unit and the wire protocol are identical in both.
- The `viaduct-vhw-*` units, `cmd/viaduct-origin` and `cmd/viaduct-wan` exist
  only for validation; they are not part of a deployed system.
- See `docs/virtual-hardware.md` for the check list, evidence layout and the
  limits of this method.
