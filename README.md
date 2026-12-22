# Viaduct

> **Project status (2026-12-22): pre-1.0, not yet enterprise-ready.**
> The data plane is well tested. Identity, policy, per-device keys, TLS admin
> and an external security audit are still planned. Do not describe this
> project as enterprise-ready, ISO 27001 or SOC 2 certified. See
> [`docs/enterprise-plan.md`](docs/enterprise-plan.md),
> [`docs/threat-model.md`](docs/threat-model.md) and [`SECURITY.md`](SECURITY.md).

**A private, end-to-end encrypted tunnel that carries your home computer's
internet traffic through a device sitting on a campus network — joined by
friends with one click, and validated without owning a single piece of
hardware.**

Current deployment (2026-12-21): the relay now runs on the phone itself and
the phone hotspot is the real Wi-Fi link. The PC joins the Wi-Fi network
`Viaduct`, starts the client automatically, and reaches the phone relay on
the hotspot gateway. The old shellter.me relay account was suspended on
2026-12-20; its public relay and dashboard are offline and are kept only as
decommissioned history. Details:
[`docs/relay-hosting.md`](docs/relay-hosting.md) and [`STATUS.md`](STATUS.md).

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
- Enrolled nodes dial a relay address they can reach: the current
  phone-hosted relay at the hotspot gateway (`<gateway>:48450`), a private
  zrok share in the no-VPS topology, or a LAN candidate when both sides share
  a network. Contributors need no accounts, no port forwarding and no
  configuration.
- The public queue view (`/q`) exposes node ids and states only — never
  tokens.

**Operations**

- **Relay dashboard** at `http://<hotspot-gateway>:48451/` on the phone
  (bearer token required). It is served by the phone relay, not the PC, and
  shows real server-measured byte flow (1-second samples, 90-second chart,
  current and peak rates, totals), observed link-quality bars, phone/PC/relay
  state, enrolled nodes, and agent telemetry. The bars combine connection
  state, telemetry freshness, internet-probe results and browser round-trip
  time; they are not cellular radio bars. See
  [Relay dashboard (phone-hosted)](#relay-dashboard-phone-hosted).
- **PC auto-connect:** `scripts/install-autoconnect.ps1` installs two
  current-user scheduled tasks. One starts the client at logon and when
  Windows reports a network connection. The other restarts the client only if
  the system proxy still points at Viaduct while the client is dead. A clean
  `-Stop` restores the proxy, so the watchdog stays quiet. Auto-start is
  refused unless `connect_policy` is `tunnel_fallback`.
- **Proxy drift repair:** while running, the client re-checks the Windows
  system proxy and user proxy variables every 5 seconds and restores them if
  another program changes them.
- Local client dashboard (`http://127.0.0.1:8787`): connection state,
  session state, byte counters, reconnect attempts, the full node table with
  platform, addresses and queue positions, and one-click switching.
- JSON status endpoints on every role for scripted monitoring.
- Structured logging with in-memory ring buffers.
- Optional relay audit log (JSON Lines) and per-IP throttling of failed
  authentication and dashboard tokens; see [Security model](#security-model).

---

## Security model

- **Mutual TLS everywhere.** The relay runs its own private CA and requires
  client certificates from both agents and clients.
- **Challenge tokens.** After TLS, each peer proves knowledge of a per-role
  token with an HMAC over a fresh 32-byte challenge; challenges are
  single-use, blocking replay.
- **Failure throttling.** Failed token proofs on the data port and failed
  relay-dashboard tokens are limited per remote IP (default 10 failures per
  300 seconds). Successful auth clears the counter. Set `auth_max_failures`
  or `auth_failure_window_seconds` in `relay.json` to tune it; a negative
  `auth_max_failures` disables the limit.
- **Audit log.** Set `audit_log` in `relay.json` to write an append-only JSON
  Lines security event stream (0600 file, rotated at 8 MiB). Events cover
  auth success/failure/rate limits, peer replacement, node promotion,
  failover, operator switch and revocation, and dashboard token failures.
  Tokens, keys and payloads are never written. When `audit_log` is empty,
  auditing is off.
- **No third-party lookup by default.** The optional node city/country label
  is off unless `geo_lookup: true` is set. When on, it sends node public IPs
  to `ip-api.com` over plain HTTP; leave it off for private deployments.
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
  are bearer secrets — treat wizard links like passwords. The current build
  derives a separate `e2e_key` for each enrolled node from the client's
  master key, so a node holds only its own key. Nodes enrolled before this
  change keep the legacy shared-key fallback until they are re-enrolled. Key
  rotation, identity and policy are still roadmap items (see
  [`docs/enterprise-plan.md`](docs/enterprise-plan.md)).
- **Loopback defaults.** SOCKS5, the optional HTTP proxy and the PC client
dashboard bind to `127.0.0.1` by default. Keep them there; they have no
  authentication layer of their own. The relay dashboard on the phone hotspot
  (port 48451) is read-only and requires a bearer token. It serves plain HTTP
  on loopback, or on another address only when `dashboard_allow_plain_http:
  true` is set for a trusted hotspot. Set `dashboard_tls_cert` and
  `dashboard_tls_key` to serve it over HTTPS.
- **Signer separation and short-lived node certificates.** Create an offline
  root with `viaduct ca root`, a relay intermediate with `viaduct ca
  intermediate`, and configure the relay `enroll.ca_cert` / `enroll.ca_key`
  with the intermediate files. Enrolled node certificates default to 30 days
  (`enroll.cert_validity_days`) and renew through the token-authenticated
  `/node-renew` endpoint before expiry. See
  [`docs/adr/0005-separated-signer-short-lived-node-certs.md`](docs/adr/0005-separated-signer-short-lived-node-certs.md).
  The optional `audit_log` path writes a JSON Lines security audit trail.

Full protocol, threat discussion and failure-mode table:
[`docs/architecture.md`](docs/architecture.md).

---

## Quick start

### Current deployment: phone-hosted relay + Viaduct hotspot (2026-12-21)

The shellter.me account was suspended on 2026-12-20, so its public relay and
dashboard are offline. No third-party host is used now: the phone is the relay
host, and the phone hotspot is the real Wi-Fi link.

```
PC browser / CLI
  │ Windows system proxy 127.0.0.1:11091  (SOCKS5 127.0.0.1:1080)
  ▼
Viaduct client on PC ══ Wi-Fi "Viaduct" (phone hotspot) ══▶ Phone relay :48450
                                                              │ mTLS + E2E
                                                              ▼
                                                        Phone agent
                                                              ▼
                                                       phone internet
```

- **Phone hotspot:** set the Android portable hotspot name to `Viaduct`,
  security to `WPA2-Personal`, a password of 8-63 characters, and hotspot
  timeout to never/off. Turn the hotspot on. A Termux script cannot turn on
  Android hotspot without root; this is a phone setting.
- **Phone relay and agent:** one Termux command installs both under one
  supervisor. It restarts the relay or agent within about 2 seconds if either
  exits, writes a heartbeat every 2 seconds, renews the Termux wake lock,
  rotates large logs, and runs detached from the terminal so closing the
  terminal does not stop it. The built-in Termux boot hook (Google Play
  build) starts it after a reboot. A `--stop` leaves a user stop flag, so
  auto-start stays paused until you run `viaduct-phone` again.
- **Listeners on the phone:** mTLS relay `0.0.0.0:48450`, token-protected
  relay dashboard `0.0.0.0:48451`, health `127.0.0.1:8081`, agent stats
  `127.0.0.1:8082` (local only).
- **PC:** `scripts/install-viaduct-wifi.ps1` adds a Windows WLAN profile for
  `Viaduct` (auto-connect, current user, no admin). `install-autoconnect.ps1`
  installs the logon/network tasks. In `-Auto` mode `connect-pc.ps1` asks
  Windows to join `Viaduct` when it is in range, reads the current hotspot
  gateway IP, and rebuilds `client-tunnel.json` from
  `client-hotspot.template.json`. The TLS name stays `viaduct.hotspot`, so a
  changing Android hotspot subnet still works.
- **Secrets:** PKI is generated locally in `secrets/hotspot-pki` (gitignored;
  keep `ca-key.pem` off the phone). The phone package gets only relay/agent
  configs and certs. The relay dashboard token is in
  `secrets/hotspot-dashboard-token.txt` (gitignored, never print it).
- **Package:** `run/viaduct-phone.zip` (and `run/viaduct-phone/`) is the phone
  payload built from the current tree.

Hard limits of this zero-cost design:

- There is no free, no-card external host carrying traffic here. Free VPS
  hosts either need a Telegram/account sign-up or give no SLA and can ban
  tunnels. The phone is the host.
- No app can survive an Android force-stop or a dead battery. Process
  crashes, terminal close, and reboot are handled automatically. Keep the
  phone charging, set battery usage for Termux (and add-on apps on F-Droid)
  to Unrestricted, do not force-stop Termux, and leave the Viaduct notification
  visible. Android hotspot must be on; the phone is still a single point of
  failure.
- The hotspot link uses the phone's internet (mobile data or shared Wi-Fi).
  Viaduct cannot make that radio link faster than it is. Traffic is encrypted
  and routed, but throughput stays bounded by the phone's connection.
- The dashboard on port 48451 needs `dashboard_allow_plain_http: true` for
  plain HTTP on the local hotspot; the token
  and status are not encrypted in transit. It is read-only and exposes no
  keys or controls.

The old shellter.me relay files in `deploy/shellter/` are kept only as a
decommissioned reference; `docs/relay-hosting.md` records that history.

#### Phone setup (Termux)

Copy `run/viaduct-phone.zip` contents to `/sdcard/Download/viaduct-phone/` on
the phone (for example over USB), then in Termux run:

```sh
bash /sdcard/Download/viaduct-phone/install-phone.sh
```

The installer copies the phone payload to `~/.viaduct`, starts the supervised
relay and agent, installs `viaduct-phone`, writes the Termux:Boot hook
(`~/.termux/boot/viaduct.sh`), and creates Termux:Widget shortcuts under
`~/.shortcuts/`. It does not schedule a periodic Android job: on some Google
Play Termux builds that job briefly opens and closes the terminal UI, and the
supervisor, wake lock, battery exemption and boot hook already keep Viaduct
running. The installer cancels any old job id 4845. On the Google Play build,
boot and widget support are built into Termux; run `pkg install termux-api`
for the `termux-wake-lock` command wrapper. On the F-Droid build, also install
Termux:Boot, Termux:API and Termux:Widget and open Termux:Boot once. Set
battery usage for Termux (and add-on apps on F-Droid) to Unrestricted.

Daily control:

```sh
viaduct-phone                          # start; one command after any stop
bash ~/.viaduct/phone-up.sh --status   # supervisor, heartbeat, child PIDs
bash ~/.viaduct/phone-up.sh --restart  # stop and start fresh
bash ~/.viaduct/phone-up.sh --stop     # stop and stay stopped
```

`--stop` pauses auto-start (the boot hook skips while the stop flag exists).
`viaduct-phone` or `--start` clears the flag and starts again.
Home-screen shortcuts `Viaduct Start`, `Viaduct Status`, and `Viaduct Stop`
use the built-in Termux widget on Google Play (Termux:Widget app on F-Droid).
Keep mobile data (or shared Wi-Fi) and the hotspot on.

#### PC setup (Windows)

1. Add the `Viaduct` Wi-Fi profile once. It asks for the phone hotspot
   password without echo and does not need admin:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-viaduct-wifi.ps1
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-viaduct-wifi.ps1 -Status
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-viaduct-wifi.ps1 -Remove
   ```

2. Install the auto-connect tasks if they are not installed yet:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-autoconnect.ps1
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-autoconnect.ps1 -Status
   ```

3. Start, check, or stop the client by hand:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\connect-pc.ps1
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\connect-pc.ps1 -Status
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\connect-pc.ps1 -Stop
   ```

The production folder is `run/phone-test`: `viaduct-client.exe`,
`client-hotspot.template.json`, `client-tunnel.json`, and the CA/client
certs. The client uses `connect_policy=tunnel_fallback`, HTTP proxy
`127.0.0.1:11091`, SOCKS5 `127.0.0.1:1080`, local dashboard
`http://127.0.0.1:8787`. When the PC is on the `Viaduct` hotspot, the auto
task writes the current gateway into `client-tunnel.json` and restarts the
client if the gateway changed. While the client runs, Windows system proxy and
user proxy variables point at the local proxy; browsers and proxy-aware apps
use the tunnel when healthy, and direct fallback when the relay/phone is down.
Every app still has normal hotspot internet because the PC is joined to real
Wi-Fi. A clean `-Stop` restores the previous proxy settings; the watchdog
restarts the client if the proxy is left pointing at Viaduct while the client
is dead. `-Auto` and `-Watch` log to `run/phone-test/autoconnect.log` and
refuse to start unless policy is `tunnel_fallback`.

### Relay dashboard (phone-hosted)

The relay serves a read-only operations dashboard from the phone at
`http://<hotspot-gateway>:48451/`. On the current hotspot the PC gateway is
`10.13.190.60`, so open **http://10.13.190.60:48451/** while the PC is joined
to `Viaduct`. Run `bash ~/.viaduct/phone-up.sh --status` to print the phone
hotspot addresses; Android can choose a different subnet after a hotspot
restart.

The dashboard asks for the token stored in
`secrets/hotspot-dashboard-token.txt` (gitignored; never commit or paste it).
The API expects `Authorization: Bearer <token>`; `GET /api/status` returns
HTTP 401 without it, and `/healthz` stays open. The browser keeps the token
only in its own `localStorage`, and Sign out clears it. The page is read-only
and exposes no credentials, keys or control actions.

![Viaduct relay dashboard running on the phone: relay, phone egress node and PC client online, live traffic chart, link quality, node inventory and agent health](docs/screenshots/dashboard.png)

*The phone-hosted dashboard in use during a transfer: relay, phone egress node
and PC client online; live and 90-second traffic chart; observed link quality;
node inventory; phone agent health; relay transport details.*

What it shows:

- Real byte flow: `down_bps`/`up_bps`, peak rates, total forwarded frame bytes
  and a 90-second chart from one-second server-side samples. Counters reset
  when the relay process restarts.
- Signal strength: five-bar observed link quality for the phone link, the PC
  link and the browser-to-relay round trip. The phone/PC scores use
  connection state, telemetry freshness, internet-probe result and session
  state; the relay score uses measured browser round-trip time. These are not
  cellular radio bars.
- Relay, phone and PC status cards, enrolled node inventory, phone agent
  telemetry (bytes, channels, uptime, heap, goroutines, egress probe), and
  relay transport/sampling details.
- Logout, automatic refresh every 2 seconds, stale-data warning, responsive
  phone layout, and a strict Content-Security-Policy with no external assets.

The listener needs `dashboard_allow_plain_http: true` for plain HTTP on the
local hotspot (or configure dashboard TLS). Plain HTTP means the token and
status are not encrypted in transit. Keep port 48451 on the local hotspot and
do not forward it to the internet. The PC's own client dashboard stays at
`http://127.0.0.1:8787` with no token.

### Wi-Fi, speed and failure behavior: plain facts

- **The PC joins a real Wi-Fi network.** The SSID is the phone hotspot
  `Viaduct`. A remote relay cannot appear in a Wi-Fi list; a local access
  point can. Android cannot be told to enable hotspot by Termux without root,
  so turn it on in the phone settings. Windows can auto-join it once the WLAN
  profile is installed.
- **Every PC app has internet through the hotspot.** Apps that use the
  Windows system proxy or the proxy environment variables also go through the
  Viaduct tunnel. Apps that ignore proxies still use the hotspot directly.
- **Speed is bounded by the phone's link.** Viaduct encrypts and routes; it
  does not bond links or create capacity. One weak cellular link stays weak.
  A wired or better Wi-Fi uplink on the phone, or a second independent link
  with future bonding, is the only way to add speed. Earlier real phone
  mobile-data tests through a remote relay measured about 398 KB/s download
  and 303 KB/s upload; the phone-hosted path adds local Wi-Fi and phone CPU
  overhead on top of that.
- **What happens when the phone or relay goes offline:** the PC loses the
  Viaduct tunnel if the phone hotspot is gone, and Windows can join another
  known Wi-Fi. The client is restarted by the logon/network tasks and uses
  direct fallback through the local proxy. If the PC is still on the phone
  hotspot and the relay process dies, the hotspot itself still provides
  internet, so the PC stays online through direct fallback and returns to the
  tunnel when the relay/agent restart. If the phone has no internet at all,
  no software can provide internet; the PC must use another network.
- **Recommended future features (not yet claimed working):** full-device TUN
  mode so apps that ignore proxies use Viaduct; multi-node bonding across
  independent links for real aggregated speed; optional compression for slow
  browsing (see `viaduct-squeeze`); automatic link-quality steering; and a
  phone-side toggle service (root/Shizuku) to start the hotspot from Termux.

### Local PC-only topology (legacy, not current production)

Previously the whole stack ran on the Windows PC through zrok; that setup was
removed from the PC on 2026-12-19. The `production-up.ps1` script is kept for
a no-VPS local topology on a PC with zrok. It is not used by the current
phone-hosted relay + hotspot deployment. One command
brings up the relay, a zrok public share serving the wizard over the internet,
the reserved zrok private share that nodes dial account-free, your client with
SOCKS5 + HTTP proxy + local dashboard, and your first minted wizard links. On
Windows the HTTP proxy is also installed as the per-user system proxy
automatically. It is idempotent and safe to re-run.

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
| Local legacy dashboard | `http://127.0.0.1:18799` |
| Wizard + public queue | printed by the script (a `*.shares.zrok.io` HTTPS URL) |

For the current phone-hosted relay dashboard, use
`http://<hotspot-gateway>:48451/` (see [Relay dashboard (phone-hosted)](#relay-dashboard-phone-hosted)).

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
field to match the client's `socks_listen` (the legacy `production-up.ps1`
topology uses `127.0.0.1:11090`; the current remote-relay client uses
`127.0.0.1:1080`). TUN mode is optional and is not used by the current
production PC link. The config installs `198.18.0.1/15` on a Wintun adapter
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
                       relay-hosting (phone hotspot design, retired hosts) and plan-b notes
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
- **Throughput follows the path, and physics wins.** Earlier real phone mobile
  data through a remote relay measured about 398 KB/s download and 303 KB/s
  upload. The current phone-hosted path adds local Wi-Fi and phone CPU work,
  so its rate is no higher and may be lower. Viaduct multiplexes streams over
  one phone link; it cannot add capacity that the phone's radio link does not
  have. The old zrok overlay measured far below direct (1 MB: ~0.25 Mbps vs
  ~5 Mbps direct) and remains only a legacy local option. Direct fallback and
  LAN candidates avoid extra hops when available, but Viaduct is not a
  bandwidth accelerator.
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
- **PC client listeners are loopback-only.** SOCKS5, the HTTP proxy and the
  PC client dashboard bind to `127.0.0.1`; do not expose them. The relay
  dashboard on port 48451 listens on the phone hotspot, is read-only and
  protected by a bearer token; it uses plain HTTP only with explicit
  `dashboard_allow_plain_http: true` (or TLS when configured) and is not a
  control surface.
- **The relay runs on the phone and is a single point of failure.** It needs
  the phone to stay awake, Termux to keep running, and the hotspot to stay on.
  Android can stop background apps or sleep the hotspot; battery, heat and OS
  policy can end the relay. No free, no-card external host carries traffic in
  this design; the old shellter.me account was suspended on 2026-12-20. If
  the phone relay is down, the tunnel is down, but the PC keeps internet
  through direct fallback or another Wi-Fi network
  ([`docs/relay-hosting.md`](docs/relay-hosting.md)).
- **Physical claims are bounded.** The local hotspot relay path was tested end
  to end on one PC with the same configs and certificates, but the real phone
  hotspot, Android background survival, a real campus Wi-Fi node, a 2–5 km
  WAN-loss drill, a physical Raspberry Pi, an uninterrupted 24-hour soak and
  Windows TUN/UDP end to end remain unproven. [`STATUS.md`](STATUS.md) says
  exactly which is which. Emulation and local tests prove the software path,
  not radio physics or thermal survival.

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
