# Viaduct Runbook — Real-Hardware Validation

This runbook is the procedure that proves Viaduct works on the real path:
home laptop → public relay VPS → Raspberry Pi on campus Wi-Fi → internet.

Nothing in `STATUS.md` claims these steps have been done. Automation proves the
code paths and the failure handling under simulation; only you can prove the
real network, the real Pi and the real campus policy.

Read section 0 first. Do not skip it.

---

## 0. Policy gate (do this first)

University Wi-Fi acceptable-use policies often restrict always-on devices,
traffic relaying and VPN-like use. Before attaching the Agent:

1. Email `ict@tmu.ac.ke` describing the project in one paragraph: a single
   personal Raspberry Pi that maintains one outbound TLS connection to your own
   VPS so that you can reach your home laptop, for personal study use, with
   your own credentials, no third-party traffic.
2. Keep the reply. Record the date/contact in the evidence table at the end.
3. If permission is refused or limited, stop. Do not deploy.
4. Even with permission, keep the Agent on your own device, on your own
   account, and keep volume low. Stop if asked.

This project does not claim legal clearance.

---

## 0b. No-hardware validation (virtual hardware)

If you have no Pi, VPS or campus access yet, the deployment path can still be
validated on a single machine: WSL2 with systemd runs the real `linux/arm64`
agent binary under qemu-user binfmt using the shipped unit, a userspace WAN
emulator imposes 45 ms ± 10 ms latency, 1% loss and a 4 MiB/s cap, and a
deterministic local origin makes every transfer hash-verifiable.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\virtual-hardware.ps1
```

Notes:

- Keep a WSL session alive while tests or soaks run, otherwise WSL shuts the
  VM down when the last session ends:
  `Start-Process wsl.exe "-d Ubuntu -u root -e sleep 2147483647"`.
- A check that cannot be exercised in the VM (public-internet HTTPS when WSL
  egress is blocked) is reported as `SKIP` and never counted as a pass.
- `scripts/soak.ps1 -Hours 24 -IntervalSec 60` runs the endurance sampler
  into `run\soak\<stamp>\` and writes a summary at completion.
- This validates code paths, recovery behaviour and the shipped artifacts on
  emulated hardware. The physical steps in the rest of this runbook (Pi, VPS,
  campus Wi-Fi, policy approval) remain required and unproven until performed.

---

## 0b. Hardened PKI: offline root, relay intermediate, short-lived node certs

On a new deployment, keep the root key offline and give the relay only an
intermediate CA (ADR 0005):

```powershell
.\viaduct.exe ca root --out root-ca.pem --key-out root-ca-key.pem
# move root-ca-key.pem offline after this step
.\viaduct.exe ca intermediate --root root-ca.pem --root-key root-ca-key.pem `
  --out intermediate-ca.pem --key-out intermediate-ca-key.pem
.\viaduct.exe ca leaf --ca intermediate-ca.pem --ca-key intermediate-ca-key.pem `
  --cn relay.example --dns relay.example --server `
  --out relay.pem --key-out relay-key.pem
```

In `relay.json`: set `tls.ca` to `root-ca.pem`, `tls.cert` to `relay.pem`,
`tls.key` to `relay-key.pem`, `enroll.ca_cert` to `intermediate-ca.pem`, and
`enroll.ca_key` to `intermediate-ca-key.pem`. Set `enroll.cert_validity_days`
if 30 days is not wanted. Existing single-CA deployments continue to work.

Enrolled agents renew their own certificate through `POST /node-renew` when
less than one third of the lifetime remains. The agent needs `ping_url` in its
config (the wizard installer sets it). Review `enroll.cert_renewed` and
`enroll.renew_denied` in the audit log.

On redeploy of the existing phone relay: its dashboard listens on
`0.0.0.0:48451` without TLS, so add `"dashboard_allow_plain_http": true` to
`relay.json` for the trusted hotspot (or configure `dashboard_tls_cert` and
`dashboard_tls_key`).

## 0c. Node Wizard (one-click enrolled egress nodes)

The node wizard turns any spare Android phone (Termux), Linux shell or Windows
PC into an egress node, enrolled by tapping a single link. Nodes queue: only
the head of the queue is active; when the active node dies, the next standby
is promoted automatically and the client is notified. This is the deployment
path that needs no hardware purchase — friends' devices on any network can
serve as nodes, each revocable individually.

### Relay setup (once)

Add an `enroll` section to the relay's `relay.json`:

```json
{
  "enroll": {
    "base_url": "https://relay.example.example",
    "relay_addr": "relay-host:17443",
    "server_name": "relay-host",
    "e2e_key": "<32-byte E2E key envelope, same scheme as the client's>",
    "state_file": "run/enroll/state.json",
    "max_nodes": 16
  }
}
```

`base_url` must be HTTPS (strictly enforced) and must be reachable from the
friends' devices — e.g. a zrok share or any free tunnel in front of the relay's
health listener. Build the downloadable node binaries into the default
`bin_dir` (the wizard's installers fetch them from `/bin/`):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-node-bins.ps1
# -> run\enroll\bin\viaduct-{android-arm64,linux-amd64,linux-arm,windows-amd64.exe}
```

Restart the relay: the wizard UI is served on the health listener at `/wizard`
(with a live queue view at `/q`). Then mint links — the running relay picks up
new tokens automatically:

```powershell
.\viaduct.exe enroll -config relay.json              # mint 1 single-use link, print it
.\viaduct.exe enroll -config relay.json -n 5         # mint 5
.\viaduct.exe enroll -config relay.json -shared      # mint ONE shared link (default 25 devices)
.\viaduct.exe enroll -config relay.json -shared -uses 20
.\viaduct.exe enroll -config relay.json -list        # tokens + node ids; shared links show "shared X/Y devices"
.\viaduct.exe enroll -config relay.json -revoke <token-or-node-id>
```

### Shared links: one link, many devices

A shared link is minted once and can be sent to any number of friends — every
device that opens it becomes its own node with its own certificate and token,
and the link's usage counter (`X/Y devices` on the wizard page and in
`-list`) increments per device until exhausted. Per-device credentials mean
revoking one node id removes only that device; the link keeps working for
everyone else, and revoking the link token cuts the link and every node it
enrolled. Device slots are still bounded by the relay's `max_nodes`. The
wizard page detects the platform from the user agent (Windows opens with an
automatic `w.bat` download; Android shows one copy-paste Termux command;
Linux shows one shell line) and only the detected platform is shown as the
primary action, so the same link works on every device with a single tap.
`/q` (the public queue view) never exposes tokens — only node ids, states
and positions.

### What a friend's one tap does

Opening `https://<base>/wizard?t=<token>` shows a single page with one button
that detects the platform (Android/Termux, Linux, Windows) and runs a rendered
per-token installer which: downloads the correct binary from `/bin/`, enrolls
the device at `/enroll` (single-use tokens burn on first use with a 10-minute
idempotence window against retries and double taps; shared links mint a fresh
per-device node on every use until exhausted), writes the node config via
`viaduct node-init`, installs an autostart loop (Termux boot note on Android,
scheduled task on Windows) and starts the node. The node then dials the relay
forever with backoff; unpaired nodes wait in the queue until a slot opens.

### Queue and failover semantics

- Enrolled agents register with a per-node token and node id; a node that
  reconnects reclaims its own active slot and never double-books it.
- A new node never preempts an active one: it joins the FIFO standby queue
  (`/q` shows positions).
- When the active node disconnects, the first standby is promoted immediately
  and connected clients are told to re-pair with the promoted node.
- The relay also supervises node health (`node_health` in `relay.json`). Each
  agent probes direct internet every 5s (`egress_probe`, default public DNS
  endpoints) and reports it with its stats. If the active node reports egress
  down for 6s, or stops sending stats for `stats_timeout_seconds` (default
  30), the relay moves the client to a standby that has fresh stats and is
  not known to be offline. A known-offline standby is never promoted. Switch
  cooldown defaults to 15s; `auto_failover: false` disables the supervisor.
- Agents try their relay address, then `relay_candidates` (the enrollment
  service appends the relay's private LAN addresses automatically). A node on
  the same Wi-Fi can therefore reconnect over the LAN when the public path is
  down. Candidates are snapshotted at enrollment: after the relay's LAN
  address changes (a hotspot renumbering 10.72.229.x -> 192.168.180.x did
  exactly this on 2026-12-16), mint fresh links or patch `agent.json`, or the
  stale entries are dead 6s dials. Expect the zrok overlay to be slower than
  direct; LAN candidates bypass it for nodes on the relay's LAN.
- Anonymous (legacy, non-enrolled) agents keep the previous behaviour: newest
  connection wins.
- Client configs with a node id are rejected: nodes are never clients.

### Wizard integrity and the zrok interstitial (read before supporting friends)

Three zrok/platform facts shape the friend experience on the free hosted
service; the wizard is built around all three:

- **The wizard URL is pinned by name.** zrok2 has no reserved share token, but
  it does have reserved public names. The production bring-up/watchdog release
  and re-reserve the name `do591xskc0aa` and republish the share as
  `public:do591xskc0aa`, so `https://do591xskc0aa.shares.zrok.io` survives
  relay restarts and reboots and links minted against it keep resolving. If
  the name is ever released, re-create it (`zrok2 create name do591xskc0aa`)
  and republish. The dashboard (`http://127.0.0.1:18799`) always shows the
  live address (`wizard_base_url` from the relay's `/status`), and the
  `viaduct-production.cmd` file in the user's Startup folder re-runs
  `production-up.ps1` at every logon (single-instance guarded), so the whole
  stack self-restores after a reboot.
- **zrok shows a one-time interstitial** ("You are about to visit a zrok
  share… Visit Share") to browser visitors; removing it on the hosted service
  requires a paid account. Visitors click through once per share. Non-
  interactive clients bypass it with the `skip_zrok_interstitial` header —
  the wizard page's auto-download uses `fetch()` with that header, and every
  `curl` in the install scripts sends it, so nobody downloads the warning
  page by mistake.
- **Downloads are integrity-checked.** The wizard renders the SHA-256 of each
  binary in `bin_dir` into the install scripts: `w.bat` verifies with
  `certutil -hashfile … | find` and falls back to the direct relay address if
  the zrok leg is corrupt; `a.sh` uses `sha256sum -c`. Truncated or
  substituted downloads fail loudly instead of installing a broken node.
  Script responses carry explicit `Content-Length` and
  `Content-Disposition: attachment`, so truncation is detectable by the
  browser itself. If a friend reports a corrupted download, have them rerun
  the installer — repeated failures mean the relay's upload link is unstable.
- **Downloads are resumable and enroll-first (2026-12-12).** Two hardening
  rounds came out of a real failed install on a slow link: (1) the relay's
  wizard listener no longer sets a `WriteTimeout` — the old 10 s cap severed
  any download slower than 10 s mid-body (curl error 18, megabytes missing);
  (2) every installer download runs in a resume-retry loop (`curl -C -`, up
  to 12 attempts) gated by the SHA-256 check, and the rendered scripts carry
  the expected file size so a complete-but-corrupt file is deleted and
  re-downloaded instead of looping on HTTP 416. (3) Enrollment moved to step
  1 of 5: it is a 2 KB request, so even a 40-minute download on a slow link
  can never push it outside the 10-minute retry window, and an invalid or
  revoked link fails in seconds instead of after the download. Re-running the
  installer skips any binary whose hash already verifies.
- **Android Go DNS is preflighted (2026-12-15).** Pure-Go binaries on Android
  have no `/etc/resolv.conf`, so both `viaduct` and `zrok2` install a
  `dnsproxyd` resolver at startup. The installer runs
  `./viaduct dns api-v2.zrok.io` before the large zrok2 download and stops
  with an actionable error if the resolver still cannot reach the zrok API
  (old binaries report "skipped" instead). The same probe is available
  manually: `viaduct dns api-v2.zrok.io`.

### Verified live (2026-12-11, run/wizard-smoke + production)

Two enrolled nodes: node-2 active, node-3 standby at position 1; killing the
node-2 agent promoted node-3 to active within seconds. Enrollment, retry
idempotence, CLI-minted tokens picked up by the running relay, and
`node-init -stats <addr>` (port-override for co-located nodes) all verified on
the real binaries. Go integration tests cover the queue, promotion and legacy
compatibility (`internal/relay/relay_test.go`).

Shared links verified live on the production relay through the public zrok
URL (2026-12-11): one shared link minted with `-shared -uses 20`; two
successive `/enroll` calls from the same link produced node-3 and node-4 with
distinct certificates/tokens and the counter advanced to `shared 2/20
devices`; `/q` served through the public URL contains no tokens; a device
enrolled from the shared link connected via the zrok private share and joined
as standby; killing the active node promoted the shared-link node to active
automatically with the client staying paired. Full Go suite green after the
change (`internal/enroll/enroll_test.go` covers multi-device enrollment,
exhaustion, per-node revocation and node-cap interaction).

### Security properties

- Wizard links are bearer tokens (single-use, or shared with a device cap);
  the rendered install scripts embed them and must be sent over trusted
  channels (they are secrets).
- Each node gets its own leaf certificate and token; revoking a link or node
  id cuts only that node.
- Node configs never contain client credentials. The E2E session key in a
  node payload is the relay's configured key (shared with the client by
  design — E2E is client↔agent); per-node identity comes from the node's own
  leaf certificate and per-node token, so a compromised node cannot impersonate
  another node or the client.
- `max_nodes` bounds enrollment; the store is a local JSON file with
  atomic-replace writes and mtime-based hot reload.

---

## 0d. Production deployment on zrok (one command, no VPS)

`scripts\production-up.ps1` brings up the full production topology on the
laptop with zero paid infrastructure. It is idempotent, soak-safe (its ports
7443/18083/17445/11090/11091/18799 are disjoint from the soak and smoke rigs),
and never touches WSL.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\production-up.ps1
# fast rerun with existing binaries:
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\production-up.ps1 -SkipBuild
```

Topology it wires:

```text
friend devices  --zrok public HTTPS-->  wizard page (enroll, scripts, bins)
friend nodes    --local zrok2 access--> zrok private share "viaduct-relay"
                                            | (account-free on the node side)
                                            v
                relay data 0.0.0.0:7443    <- your client dials 127.0.0.1:7443
                relay health/wizard 127.0.0.1:18083 (zrok public share target)
                LAN nodes  <-- 192.168.x.x:7443 fallback when zrok is down
                node zrok dial 127.0.0.1:17445
                client socks 11090 / http proxy 11091 / dashboard 18799
                Windows proxy + HTTP_PROXY -> 127.0.0.1:11091 (current user)
```

What one run does: builds dist + wizard binaries (including the static
`zrok2` builds in `run\zrok-build`, copied into the wizard `bin_dir`);
generates `run\production` (PKI, relay/client configs); starts the zrok
public share for the wizard and saves its URL in
`run\production\zrok-public.json` (reused while `…/healthz` answers `ok`);
writes the `enroll` section (base_url, relay_addr, zrok_share, zrok_dial,
CA, E2E key, state file, max_nodes); starts the relay and resumes the
reserved private share `viaduct-relay` (with retries — the zrok controller
occasionally times out on first auth); gates on local and public health;
mints wizard links and prints them. The public-share publish is retried too
(the controller occasionally EOFs the first ziti auth), and the bring-up
holds the shares-watchdog's pass mutex so the scheduled pass cannot race a
restart and start duplicate shares or relays.

Operations:

- Client: `dist\viaduct-windows-amd64.exe client -config run\production\client.json`
  (SOCKS5 127.0.0.1:11090, HTTP proxy 127.0.0.1:11091, dashboard
  http://127.0.0.1:18799 with the node switch button and the live nodes
  table). `production-up.ps1` writes `http_proxy_listen`, `system_proxy`,
  `system_env_proxy: true` and `connect_policy: tunnel_fallback` into the
  client config. The script also binds the relay data port on
  `0.0.0.0:7443` and adds the firewall rule `Viaduct relay 7443` (TCP 7443,
  remote `LocalSubnet`, all profiles - home Wi-Fi often reports Public, so a
  Private-only rule would silently not apply). Run it elevated once to create
  the rule; non-elevated runs still work through zrok but LAN fallback stays
  closed.
- Queue: `https://<public-url>/q`; relay: `curl http://127.0.0.1:18083/status`.
- Links: `dist\viaduct-windows-amd64.exe enroll -config run\production\relay.json -list | -revoke <id>`.
- Stop everything: close the client and kill the `viaduct`/`zrok2` processes
  whose command lines contain `run\production` or `viaduct-relay` (the
  script's step 0 does exactly this on the next run).

### Windows system proxy (automatic)

When `system_proxy` is true and `http_proxy_listen` is a loopback address, the
client sets `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
to use its HTTP proxy, records the previous values under
`HKCU\Software\Viaduct\ProxyBackup`, and asks WinINET to refresh. On clean
shutdown it restores the previous settings. A forcibly killed client leaves a
`Pending` backup with its `OwnerPID`; a later client start restores it only if
that process is gone. While the client runs, it checks every 5s that
`ProxyEnable`, `ProxyServer`, `ProxyOverride` and the absence of
`AutoConfigURL` still match its own proxy. If another program or the user
changes them, the client restores them and logs a warning event. The user
environment proxy is checked the same way.

Check the live state and end-to-end path:

```powershell
Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' |
  Select-Object ProxyEnable,ProxyServer,ProxyOverride,AutoConfigURL
curl.exe -sS --noproxy "none.invalid" --proxy http://127.0.0.1:11091 `
  -o NUL -w "%{http_code}`n" http://example.com/
curl.exe -sS --noproxy "none.invalid" --proxy http://127.0.0.1:11091 `
  -o NUL -w "%{http_code}`n" https://example.com/
# System-proxy-aware Windows app (PowerShell 5.1 / .NET):
(Invoke-WebRequest http://example.com/ -UseBasicParsing).StatusCode
```

This covers proxy-aware apps only. There is no transparent TUN here, so
non-proxy-aware programs still use the local network; the machine also needs a
working underlay to reach the relay at all.

### Client path policy and direct fallback

`connect_policy` in `client.json` picks the data path for every proxied
connection:

- `tunnel_fallback` (default): prefer the node tunnel, wait up to 4s for a
  reconnecting tunnel, and if the node path still cannot open the stream,
  dial the target directly with the PC's own internet. When the relay reports
  that the active node is offline or has `egress_ok=false`, the client skips
  the tunnel wait and uses direct internet immediately. After a stalled
  tunnel open it keeps new connections on the direct path for 8s, then tries
  the tunnel again. The dashboard shows `active_path`, `direct_fallbacks`
  and active direct streams; the event log records path changes.
- `tunnel`: never bypass the nodes; a failed tunnel open fails the SOCKS
  request.
- `direct`: always use the PC's own internet (bypass the fleet).

Fallback is what keeps the PC online when the active node or relay leg is
down; it does not help when the PC's own WAN is down (only a LAN candidate to
a live node/relay can).

On builds before the 2026-12-16 per-channel queue fix, a single slow
destination could stall the whole tunnel: bursts of
`Direct fallback ... (node path unavailable)`, a dashboard switch failing
with `write tcp 127.0.0.1:...->127.0.0.1:7443: i/o timeout`, and the relay
dropping the client link with `read tunnel: i/o timeout`. Upgrade both the
client and the agents; the fix gives each channel its own bounded write
queue so a stuck stream fails alone instead of starving control frames.

### Windows environment proxy (HTTP_PROXY/HTTPS_PROXY)

When `system_env_proxy` is true, the client also sets `HTTP_PROXY`,
`HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` under `HKCU\Environment`
(`NO_PROXY=localhost,127.0.0.1,::1`), updates its own process environment,
and broadcasts `WM_SETTINGCHANGE` so newly started shells and package
managers inherit the proxy. The previous values are saved under
`HKCU\Software\Viaduct\EnvProxyBackup` and restored on clean shutdown; a
stale backup is restored on the next start only if its `OwnerPID` is gone.
Already-running programs keep their old environment; the WinINET system proxy
above remains the browser path.

```powershell
# New shell required for the user environment to be inherited:
Get-ItemProperty HKCU:\Environment | Select-Object HTTP_PROXY,HTTPS_PROXY,ALL_PROXY,NO_PROXY
curl.exe -sS -o NUL -w "%{http_code}`n" http://example.com/
``` On 2026-12-15 the production client
was verified live: HTTP and HTTPS returned 200 through 11091, PowerShell/.NET
and headless Chrome both returned the page through the system proxy, and
dashboard byte counters advanced through the tunnel. The active node was
`node-1` (the phone `node-22` was offline), so this proves proxy routing, not
phone egress.

Honest limits of this deployment: the public wizard URL changes when the
public share is recreated (links minted before that stop resolving; mint
links right after `production-up`); the relay and shares live on your laptop,
so the tunnel is up only while it is; `/status` on the health listener is
reachable through the public URL — acceptable for personal use (random
subdomain, no secrets beyond node hostnames), revisit before sharing widely.
The zrok private share token is baked into install scripts only when the
request carries a known wizard token (anonymous fetches get a zrok-free
fallback script).

Verified end-to-end on 2026-12-11 with simulated friend nodes
(`run\production\node-sim*`): enroll over the real public URL, node
connection through the private share, HTTPS 200 through
client -> relay -> zrok -> node, one-click switch (active_before=node-1 ->
active=node-2), and auto-failover on killing the active node (client
reconnects: 0, traffic restored).

Verified again on 2026-12-15 (build `cbb242a-dirty`): enrollment over the
public URL returned three LAN `relay_candidates`; relay `/status` exposed
`egress_ok`; environment proxy variables were set; and a synthetic egress
outage on active node-2 produced
`automatic node failover from=node-2 to=node-1 reason="egress down"` with the
client re-paired and SOCKS/HTTP 200 after the move. The firewall rule
`Viaduct relay 7443` was created elevated (TCP 7443, remote `LocalSubnet`,
Domain/Private/Public); a TCP connect to the LAN address succeeded from the
host and from WSL across the NAT/firewall boundary. A connect from a second
physical device is still the final LAN check.

---

## 0e. Current production deployment: phone-hosted relay + Viaduct hotspot (2026-12-21)

The shellter.me account was suspended on 2026-12-20; its relay and dashboard
are offline and retired. The live setup now uses no third-party host.

- Topology: phone hotspot `Viaduct` (real Wi-Fi) <-> PC Wi-Fi; phone runs the
  relay (`0.0.0.0:48450`, dashboard `0.0.0.0:48451`, health `127.0.0.1:8081`)
  and the agent (`stats 127.0.0.1:8082`). PC runs the Viaduct client.
- Phone: copy `run/viaduct-phone.zip` contents to
  `/sdcard/Download/viaduct-phone/`, then in Termux run
  `bash /sdcard/Download/viaduct-phone/install-phone.sh` once. The installer
  starts one detached supervisor for relay + agent, installs `viaduct-phone`,
  writes the Termux:Boot hook and creates Termux:Widget shortcuts. No
  periodic Android job is scheduled; the installer cancels old job id 4845.
- Phone daily control: `viaduct-phone` starts (even after a stop);
  `bash ~/.viaduct/phone-up.sh --status` shows supervisor, heartbeat and
  child PIDs; `--restart` replaces both; `--stop` stops both and leaves
  `~/.viaduct/stopped.flag`, so the boot hook does not auto-start until the
  user runs `viaduct-phone` or `--start` again. The supervisor restarts
  either child within about 2 seconds, renews the wake lock every 60 seconds,
  and rotates logs over 1 MB.
- Phone settings: portable hotspot name `Viaduct`, WPA2-Personal, strong
  password, timeout never/off; keep mobile data or shared Wi-Fi on; run
  `pkg install termux-api`. On the F-Droid build also install Termux:Boot,
  Termux:API and Termux:Widget and open Termux:Boot once. Set battery usage
  for Termux (and add-on apps on F-Droid) to Unrestricted. No app can survive
  an Android force-stop or a
  dead battery; keep the phone charged and do not force-stop Termux.
- PC Wi-Fi profile: run `scripts/install-viaduct-wifi.ps1` once (asks for the
  hotspot password without echo, no admin needed); check with `-Status`.
- PC client: `run/phone-test` holds the new binary, certs, template and
  config. `connect-pc.ps1 -Auto` joins `Viaduct` when in range, writes the
  hotspot gateway into `client-tunnel.json`, and restarts the client if the
  gateway changed. Policy is `tunnel_fallback`; HTTP proxy
  `127.0.0.1:11091`, SOCKS5 `127.0.0.1:1080`, local dashboard
  `http://127.0.0.1:8787`.
- Relay dashboard: `http://<hotspot-gateway>:48451/` with the token in
  `secrets/hotspot-dashboard-token.txt` (never commit or print it). It shows
  real forwarded-byte rates/history, observed link-quality bars, nodes, and
  phone telemetry. The bars come from relay evidence, not radio strength.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-viaduct-wifi.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-viaduct-wifi.ps1 -Status
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\connect-pc.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\connect-pc.ps1 -Status
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\connect-pc.ps1 -Stop
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-autoconnect.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-autoconnect.ps1 -Status
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-autoconnect.ps1 -Remove
```

Auto-connect installs `ViaductAutoConnect` (logon + NetworkProfile event
10000) and `ViaductProxyWatchdog` (every minute; restarts the client only when
the system proxy still points at Viaduct while the client is dead). Both use
`-Auto`/`-Watch`, log to `run/phone-test/autoconnect.log`, and refuse to start
unless policy is `tunnel_fallback`. A clean `-Stop` restores the proxy. If
relay/phone fails while the PC is still on the hotspot, direct fallback keeps
proxy-aware apps online and the hotspot gives all apps internet. If the
hotspot disappears, Windows can join another known Wi-Fi and the network task
starts the client there with direct fallback.

Hard limits to state to users:

- The old remote relay cannot appear in the PC's Wi-Fi list. The current
  `Viaduct` SSID is the phone hotspot, so the PC joins real Wi-Fi; the relay
  is reached at the hotspot gateway. Android hotspot cannot be enabled from
  Termux without root.
- No free, no-card external host carries traffic here; the phone is the host.
  This is not enterprise-grade uptime: Android may stop Termux, battery/heat
  can end it, and the phone is a single point of failure.
- One weak cellular link cannot be made faster than its radio capacity.
  Viaduct multiplexes streams over that link but does not bond links; the
  phone-hosted path adds local Wi-Fi and phone CPU overhead. Earlier real
  phone mobile data through a remote relay measured about 398 KB/s down and
  303 KB/s up. More speed needs more link capacity or future bonding.
- The dashboard on port 48451 is plain HTTP on the local hotspot; token and
  status are not encrypted in transit. It is read-only and exposes no keys or
  controls.

---

## 1. What automation already proves (and what it cannot)

Proven in this repository by automated tests (CI and local, `go test -race`):

- Full tunnel correctness through real SOCKS5 with remote DNS, byte-exact
  transfers up and down, 24+ concurrent channels.
- mTLS + HMAC token auth on every hop; bad token/cert/version are rejected and
  the reason is reported; replayed challenges fail.
- AES-256-GCM end-to-end payload protection; the Relay status carries no key
  material.
- Recovery: Relay restart, Agent Wi-Fi drop, Client network change
  (role takeover), half-close semantics with no channel leaks (soak).
- Impairment: bandwidth caps, added latency/jitter and 1% loss (simulated in
  both the Go proxy harness and the Docker `tc netem` topology) preserve
  correctness at reduced throughput.
- Cross-compilation of the Agent binary for `linux/arm64`.

**Not provable without your hardware:**

- That campus Wi-Fi permits the outbound TLS session and sustained traffic.
- Real uplink throughput/latency from the Pi's location to your VPS.
- That the Pi survives reboots, power cuts and day-long runs under systemd.
- Real browser behaviour through the SOCKS proxy (HTTP proxy/system proxy was
  verified with headless Chrome on this host; other browsers/apps and the
  phone-node egress path remain to be checked).
- Anything about policy compliance.

---

## 2. Hardware and accounts

| Item | Notes |
| --- | --- |
| VPS | Oracle Cloud Always Free (ARM Ampere or x86 micro) or any small VPS. Public IPv4, ability to accept inbound TCP 7443. |
| Raspberry Pi | Pi Zero 2 W, Pi 3B+, Pi 4 or Pi 5, with Raspberry Pi OS Lite (64-bit). Stable power supply. |
| Home laptop | Windows, macOS or Linux. This is the Client. |
| Network | Campus Wi-Fi credentials for the Pi; home internet for the laptop. |

Keep a note of: VPS public IP, chosen DNS name for the VPS (e.g.
`relay.example.com`), Pi hostname/IP on your LAN (for SSH from your phone or
laptop while on campus).

> Oracle free-tier instances can be reclaimed if idle. A tiny tunnel is very
> low traffic; if the instance is important, check the console occasionally.

---

## 3. Build and collect binaries

On any machine with Go 1.24+:

```sh
git clone https://github.com/hassan200503/viaduct.git
cd viaduct
./scripts/build.sh            # or: pwsh scripts/build.ps1 on Windows
ls dist/
```

You need:

- `viaduct-linux-amd64` → VPS (or `arm64` if your VPS is Ampere)
- `viaduct-linux-arm64` → Raspberry Pi
- `viaduct-windows-amd64.exe` / matching binary → home laptop

Record SHA256 checksums and transfer with `scp`. Do not use untrusted builds.

---

## 4. Generate credentials (once, offline)

Run on the laptop, writing into a private directory that never enters git:

```sh
./viaduct init --out ./secrets \
  --relay-host relay.example.com \
  --relay-addr relay.example.com:7443 \
  --relay-ip 203.0.113.10        # optional, pins the VPS IP in configs
```

`./secrets/` now contains a private CA, three leaf certificates, three JSON
configs, per-role tokens and the end-to-end key. Treat `ca-key.pem` as the
crown jewels: after copying the node files, move it to offline storage (USB
stick in a drawer) and remove it from the laptop. Anyone with the CA key can
mint a node certificate.

File sets to copy (never copy all three to any one host):

| Host | Files |
| --- | --- |
| VPS | `relay.json`, `ca.pem`, `relay.pem`, `relay-key.pem` |
| Pi | `agent.json`, `ca.pem`, `agent.pem`, `agent-key.pem` |
| Laptop | `client.json`, `ca.pem`, `client.pem`, `client-key.pem` |

```sh
scp secrets/{relay.json,ca.pem,relay.pem,relay-key.pem} user@VPS:/tmp/
scp secrets/{agent.json,ca.pem,agent.pem,agent-key.pem} pi@PI:/tmp/
```

---

## 5. VPS (Relay)

```sh
# as root or with sudo
useradd --system --home /var/lib/viaduct --shell /usr/sbin/nologin viaduct
install -d -o viaduct -g viaduct -m 0750 /etc/viaduct /var/lib/viaduct
install -o viaduct -g viaduct -m 0640 /tmp/{relay.json,ca.pem,relay.pem,relay-key.pem} /etc/viaduct/
install -m 0755 /tmp/viaduct-linux-amd64 /usr/local/bin/viaduct
rm /tmp/{relay.json,ca.pem,relay.pem,relay-key.pem} /tmp/viaduct-linux-amd64

# firewall: the tunnel port only (health port stays on loopback by config)
ufw allow 7443/tcp     # or equivalent nftables/security-list rule
# For Oracle Cloud also open 7443/TCP in the VCN security list.

# systemd
install -m 0644 deploy/systemd/viaduct-relay.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now viaduct-relay
journalctl -u viaduct-relay -f
```

Expect: `relay listening` and a `peer authenticated` line for the Agent once
the Pi is up. The Relay never needs to reach the internet; only the Pi and the
laptop connect to it.

Verify from your laptop before leaving home:

```sh
openssl s_client -connect relay.example.com:7443 -CAfile secrets/ca.pem \
  -cert secrets/client.pem -key secrets/client-key.pem -servername relay.example.com
```

The handshake should complete (then closes or waits for protocol bytes).

---

## 6. Raspberry Pi (Agent)

Use Raspberry Pi OS Lite. Connect the Pi to the campus Wi-Fi. Give it a
reserved DHCP lease if possible.

```sh
sudo useradd --system --home /var/lib/viaduct --shell /usr/sbin/nologin viaduct
sudo install -d -o viaduct -g viaduct -m 0750 /etc/viaduct /var/lib/viaduct
sudo install -o viaduct -g viaduct -m 0640 /tmp/{agent.json,ca.pem,agent.pem,agent-key.pem} /etc/viaduct/
sudo install -m 0755 /tmp/viaduct-linux-arm64 /usr/local/bin/viaduct
sudo rm /tmp/{agent.json,ca.pem,agent.pem,agent-key.pem} /tmp/viaduct-linux-arm64

sudo install -m 0644 deploy/systemd/viaduct-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now viaduct-agent
journalctl -u viaduct-agent -f
```

Expect `relay connected`, `pairing ready`, then `end-to-end session
established` when the laptop Client is running.

If the campus Wi-Fi uses a captive portal, log the Pi in over SSH first; the
tunnel only works after the portal has authorised the device.

Test the Pi's own uplink directly (no tunnel) to record a baseline later:

```sh
curl -o /dev/null -w '%{speed_download} B/s\n' https://speed.cloudflare.com/__down?bytes=10000000
```

---

## 7. Laptop (Client)

```sh
./viaduct client -config ./secrets/client.json      # Windows: viaduct.exe
```

Open <http://127.0.0.1:8787>. The dashboard shows session state, live
throughput and error history. Point the browser at SOCKS5 `127.0.0.1:1080`
with **remote DNS** enabled (Firefox: "Proxy DNS when using SOCKS v5"). The
dashboard and SOCKS listener are loopback-only on purpose.

---

## 8. Validation protocol (record every number)

Run these in order. Fill the evidence table. Use `curl` through the proxy to
make every measurement cross the real path: laptop → relay → Pi → internet.

### 8.1 Tunneled correctness and small latency

```sh
# Byte-exact check through the tunnel
curl -fsS --socks5-hostname 127.0.0.1:1080 \
  'https://speed.cloudflare.com/__down?bytes=1000000' -o /tmp/one.bin
sha256sum /tmp/one.bin        # compare with a direct download on the Pi

# Timing sample (30 requests, report time_total percentiles)
for i in $(seq 30); do
  curl -so /dev/null -w '%{time_total}\n' --socks5-hostname 127.0.0.1:1080 \
    https://www.example.com/
done | sort -n | awk '{a[NR]=$1} END{print "min",a[1],"median",a[int(NR/2)],"max",a[NR]}'
```

### 8.2 Throughput through the tunnel

Any large HTTPS file will do; Cloudflare's endpoint is convenient:

```sh
curl -o /dev/null -w 'tunneled: %{speed_download} B/s in %{time_total}s\n' \
  --socks5-hostname 127.0.0.1:1080 \
  'https://speed.cloudflare.com/__down?bytes=100000000'
```

Compare with the Pi's direct baseline (section 6) and with the laptop's
home-direct download. Egress shows the **campus** public IP, because the Pi
opens the internet connections; check `curl --socks5-hostname ... https://ifconfig.me`.

### 8.3 Real browser session

- Browse a news site, a video at 720p, and a WebRTC-free site.
- Check `https://browserleaks.com/ip` shows the campus egress IP.
- Check `https://dnsleaktest.com` shows the campus/ISP DNS.
- Leave the browser open for 30 minutes of mixed use.

### 8.4 Wi-Fi drop and takeover

1. With the tunnel up, power off the Pi's Wi-Fi:
   `sudo nmcli radio wifi off; sleep 30; sudo nmcli radio wifi on`
   (or move the Pi out of range).
2. Watch the dashboard: streams in flight fail; the tunnel reconnects within
   the 1–30 s backoff (plus jitter) and new requests succeed.
3. Repeat once with the Pi abruptly rebooted (`sudo reboot`).

### 8.5 Relay restart

```sh
sudo systemctl restart viaduct-relay    # on the VPS
```

Expect both Agent and Client to reconnect by themselves; the dashboard shows
`connected` again. In-flight streams fail cleanly (documented limitation).

### 8.6 24-hour soak (overnight)

On the laptop, run in `tmux`/`screen`:

```sh
while true; do
  curl -fsS -m 60 --socks5-hostname 127.0.0.1:1080 \
    'https://speed.cloudflare.com/__down?bytes=1048576' -o /dev/null \
    && date +%s >> /tmp/soak-ok || date +%s >> /tmp/soak-fail
  sleep 30
done
```

Next day: count failures, inspect the dashboard totals/errors, and record
RSS of the three processes (`ps -o rss= -p $(pidof viaduct)` on Pi/VPS;
Task Manager on Windows). A healthy run: zero/marginal failures, flat memory.

### 8.7 Kill switch (recommended for daily use)

The SOCKS proxy only carries proxy-aware traffic. To prevent leaks:

- **Windows:** the client can set the per-user system proxy automatically to
  its HTTP listener (`127.0.0.1:11091` in production) when `system_proxy` is
  enabled; otherwise configure the browser/system proxy manually. Add a
  per-app firewall (e.g. outbound rules for `firefox.exe`) to stop
  non-proxy-aware leaks.
- **macOS/Linux:** use an application-level firewall (Little Snitch, pf,
  nftables rules) allowing only `viaduct` → relay IP:7443 and blocking direct
  browser egress.
- Always keep remote DNS on in the browser so names resolve on the Pi.

Record whichever you chose in the evidence table.

---

## 9. Evidence table (fill in)

| Check | Command/source | Result | Date |
| --- | --- | --- | --- |
| Policy reply from ICT | email | pending | |
| VPS relay up | `journalctl -u viaduct-relay` | | |
| Pi agent up | `journalctl -u viaduct-agent` | | |
| Pairing + E2E session | dashboard | | |
| 1 MB byte-exact | curl + sha256sum | | |
| Latency min/median/max | 30 curls | | |
| Tunneled throughput | curl 100 MB | | |
| Pi direct baseline | curl 10 MB | | |
| Egress IP/DNS location | browserleaks | | |
| Wi-Fi drop recovery time | dashboard | | |
| Relay restart recovery | dashboard | | |
| 24 h soak failures | soak loop | | |
| RSS after soak (3 hosts) | ps/Task Manager | | |

---

## 10. Troubleshooting

| Symptom | Likely cause | Action |
| --- | --- | --- |
| Client stuck in `connecting` | Relay unreachable / firewall | `nc -vz relay.example.com 7443`; check VPS firewall + cloud security list |
| `auth failed: bad_token` | Wrong token or stale config | Re-copy the role's JSON; tokens are per role |
| `cert_role_mismatch` | Copied the wrong PEM pair | Files are role-named; copy the exact set for that host |
| TLS handshake error | Clock skew or wrong CA | `timedatectl` on both sides; re-copy `ca.pem` |
| `version mismatch` | Mixed binaries | Deploy binaries built from the same commit |
| Agent reconnects constantly | Campus Wi-Fi roaming / portal | Check SSID stability, portal session, Pi power |
| Dashboard shows agent lost | Pi off-network | Log into the Pi; check `nmcli` and systemd status |
| Slow but correct | Campus uplink | Compare with direct baseline; this may be the real ceiling |
| Android/Termux: `lookup … on [::1]:53: connection refused` | Old pure-Go binaries with no Android resolver | Rerun the installer from a fresh link; the new binaries install `dnsproxyd` and preflight. Diagnose with `./viaduct dns api-v2.zrok.io`; the relay records the preflight in `run\production\install-diag.log` |

Logs never contain tokens, certificate private keys or E2E keys; config files
do. Keep `/etc/viaduct` at `0640 viaduct:viaduct` and never commit `secrets/`
(the repo already ignores it).

---

## 11. Rotation and retirement

- **Rotate tokens:** rerun `viaduct init` into a fresh directory (new CA and
  tokens), redeploy all three file sets, then retire the old directory.
- **Retire:** `systemctl disable --now viaduct-agent` on the Pi; delete
  `/etc/viaduct`; remove the Relay security-list rule; destroy the VPS or the
  relay service. Shred the old `ca-key.pem` storage if decommissioning fully.

---

## 12. Path 1 — borrowed Android phone (no VPS, no money)

The chosen rendezvous is zrok (decision D13 in `HANDOFF.md`): a free zrok.io
account, one reserved private `tcpTunnel` share, and the relay running on the
home laptop bound to loopback. No VPS, no firewall changes, no DNS name; the
phone needs only Termux and the zrok binary.

Laptop (home side):

```powershell
# one time: install zrok (v2 ships as zrok2), create the free account, then:
#   zrok2 enable <account-token>
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\plan-a-phone.ps1
```

The script creates the share reservation (`viaduct-relay` via
`zrok2 create share --backend-mode tcpTunnel --open`), reuses the stored
token on reruns, generates the PKI with the
synthetic TLS name `relay.viaduct.internal` (never resolved, only verified),
starts zrok share + relay + client, and assembles
`run\plan-a-phone\phone-package\` with `PHONE-STEPS.txt` inside. The share is
in open-permission mode: possession of the private share token grants access;
the token lives in `run\plan-a-phone\share-token.txt` (git-ignored). Copy the
package folder to the phone and follow it.

Phone (campus side): Termux, `zrok enable`, then the installer script — it
registers a `zrok-access` service plus the agent service. Keep
`termux-wake-lock` on, Termux battery unrestricted, and apply the Android 12+
phantom-process fix recorded in `PHONE-STEPS.txt`. Both binaries now ship the
Android resolver fix; if a phone still reports `connection refused` on
`[::1]:53`, run `./viaduct dns api-v2.zrok.io` in the install directory and
check the installer diagnostics.

Then on the laptop, browse through SOCKS5 `127.0.0.1:11081` with remote DNS
and watch `http://127.0.0.1:18788` for `paired: true`.

Real-world failure modes (fixable, not fatal): campus portal re-login on the
phone, Android background-process kills, phone charging, and zrok free-tier
quotas (~5 GB/day through the rendezvous). Re-running `viaduct init`
invalidates the phone package — re-copy it after any regeneration. The
section 8 verification checklist applies unchanged (pairing, byte-exact
transfer, egress IP, recovery after a phone reboot).
