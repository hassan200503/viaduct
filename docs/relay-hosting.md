# Relay hosting and the Viaduct phone hotspot

Status: **phone-hosted relay + phone hotspot** (2026-12-21). The earlier
shellter.me relay account was suspended on 2026-12-20; its public relay and
dashboard are offline. No third-party host or paid VPS is used now.

## Target topology

```text
home PC (client, on when needed)
  │  Windows system proxy 127.0.0.1:11091 / SOCKS5 127.0.0.1:1080
  │
  │  Wi-Fi "Viaduct" (real Android phone hotspot, WPA2-Personal)
  ▼
phone hotspot gateway (for example 192.168.43.1)
  │  mTLS relay :48450 · dashboard :48451 (bearer token) · health 127.0.0.1:8081
  │
  └── same phone: Viaduct relay + agent (Termux supervisor + wake lock)
          │  mTLS over loopback 127.0.0.1:48450
          ▼
      phone internet (mobile data or shared Wi-Fi) ──▶ internet targets
```

- The phone is both the Wi-Fi access point and the relay host. The PC joins a
  real Wi-Fi network named `Viaduct`; the relay is reached at the hotspot
  gateway address.
- The relay forwards ciphertext only. It holds `relay.json`, `ca.pem`,
  `relay.pem`, `relay-key.pem`; it never holds the E2E key or `ca-key.pem`.
- The phone package holds the Android binary, relay/agent configs and certs,
  `install-phone.sh`, and `phone-up.sh`. It is built locally at
  `run/viaduct-phone/` and zipped at `run/viaduct-phone.zip` (gitignored).
- The PC client config is `run/phone-test/client-hotspot.template.json`. When
  the PC is joined to `Viaduct`, `connect-pc.ps1 -Auto` writes the current
  gateway into `client-tunnel.json`, keeps TLS name `viaduct.hotspot`, and
  restarts the client if the gateway changed.

## Why no external free host in this design

The old shellter.me free shell account was suspended (its banner bans tunnels,
proxies and exit nodes). Free hosts that can carry a raw TCP/TLS relay fall
into these groups:

- **Telegram/account-gated free VPS** (for example Woiden.id, Hax.co.id): no
  card, but registration needs Telegram and slots renew manually; still no
  protection from a suspension or a ban on proxy/tunnel traffic.
- **Card-required clouds** (Oracle, Google, Fly, Koyeb, Northflank): rejected
  because the owner has no card.
- **HTTP-only platforms** (Render, Back4App, Cloudflare, Neon, Vercel):
  cannot carry this raw TCP mTLS relay without a rewrite and still need
  accounts.
- **Paid VPS**: out of scope; no money to spend.

The phone is already online when the hotspot is on, so it is the only free,
no-card host that needs no third-party account. The price is that uptime
depends on the phone, Android, the battery and the hotspot.

## Phone setup

1. In Android settings, set Portable hotspot:
   - Network name: `Viaduct`
   - Security: `WPA2-Personal`
   - Password: 8-63 characters, not reused elsewhere
   - Hotspot timeout: never / off
2. Turn the hotspot on. A Termux script cannot enable Android hotspot without
   root; this step is manual. Some phones turn the hotspot off after reboot.
3. Copy `run/viaduct-phone.zip` contents to
   `/sdcard/Download/viaduct-phone/` on the phone (USB or file transfer).
4. Open Termux and run once:

   ```sh
   bash /sdcard/Download/viaduct-phone/install-phone.sh
   ```

   The installer copies files to `~/.viaduct`, starts one detached relay +
   agent supervisor, installs `viaduct-phone`, writes
   `~/.termux/boot/viaduct.sh`, creates `~/.shortcuts/Viaduct Start|Status|Stop.sh`
   for Termux:Widget, and writes `phone-auto.sh`. It does not schedule a
   periodic Android job; it cancels old job id 4845 because that job can
   flash the terminal UI on some Google Play Termux builds.
5. On Google Play Termux, boot and widget support are built in; run
   `pkg install termux-api` for the wake lock command wrapper. On F-Droid,
   also install Termux:Boot, Termux:API and Termux:Widget and open
   Termux:Boot once. Set battery usage for Termux (and add-on apps on F-Droid)
   to Unrestricted. Keep mobile data (or shared Wi-Fi) on, keep the phone charged,
   and leave the Viaduct notification visible.

Daily control:

```sh
viaduct-phone                          # start; works after any stop
bash ~/.viaduct/phone-up.sh --status   # supervisor, heartbeat, child PIDs
bash ~/.viaduct/phone-up.sh --restart  # stop and start fresh
bash ~/.viaduct/phone-up.sh --stop     # stop and stay stopped
```

Supervision behaviour:

- One supervisor PID (`~/.viaduct/supervisor.pid`) owns both relay and agent.
  It checks them every 2 seconds, reaps dead children, and restarts either
  within about 2 seconds. Closing the terminal does not stop it (detached with
  `nohup` and `setsid` when available).
- `~/.viaduct/heartbeat` is rewritten every 2 seconds with the supervisor
  timestamp and child PIDs. `--status` shows it, the supervisor PID, child
  PIDs, local health/stats and hotspot addresses.
- The wake lock is renewed every 60 seconds. Logs `relay.log`, `agent.log`
  and `supervisor.log` rotate to `.1` when over 1 MB.
- `--stop` sets `~/.viaduct/stopped.flag`. The boot hook calls
  `phone-auto.sh`, which calls `phone-up.sh --auto` and does nothing while
  that flag exists. `viaduct-phone` or `--start` removes the flag and starts
  again; `--restart` also removes it.
- A stopped state therefore survives reboot until the user starts Viaduct
  again by hand or by home-screen shortcut.

## PC setup

Add the Wi-Fi profile once:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-viaduct-wifi.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-viaduct-wifi.ps1 -Status
```

The script asks for the hotspot password without echo, creates a current-user
WLAN profile (`WPA2PSK`, AES, auto-connect) and needs no administrator rights.
`-Remove` deletes the profile. Windows can join `Viaduct` automatically when
the phone hotspot is in range.

Install or refresh the PC auto-start tasks:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-autoconnect.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-autoconnect.ps1 -Status
```

- `ViaductAutoConnect` runs at logon and on every Windows network-connected
  event (NetworkProfile event 10000). In `-Auto` mode it requests a join to
  `Viaduct` if the profile exists and the SSID is in range, resolves the
  hotspot gateway, rewrites `client-tunnel.json` from the template, restarts
  the client if the gateway changed, and starts the client if it is not
  running.
- `ViaductProxyWatchdog` runs every minute. It starts the client only when the
  Windows proxy still points at `127.0.0.1:11091` while the client is dead.
  A clean `-Stop` restores the proxy, so the watchdog stays quiet.
- Both modes refuse to start unless `connect_policy` is `tunnel_fallback`.
  They log to `run/phone-test/autoconnect.log`.

Manual control and status:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\connect-pc.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\connect-pc.ps1 -Status
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\connect-pc.ps1 -Stop
```

The client exposes SOCKS5 `127.0.0.1:1080`, HTTP proxy `127.0.0.1:11091`, and
local dashboard `http://127.0.0.1:8787`. While running it sets the Windows
system proxy and the user proxy variables (`HTTP_PROXY`, `HTTPS_PROXY`,
`ALL_PROXY`) and repairs them every 5 seconds if another program changes them.
A clean `-Stop` restores the previous settings.

## Relay dashboard

From the PC joined to the phone hotspot open:

`http://<hotspot-gateway>:48451/` (for example `http://192.168.43.1:48451/`)

Use the token in `secrets/hotspot-dashboard-token.txt` (gitignored; never copy
it into docs, chat or git). The same value is `dashboard_token` in the
phone's `relay.json`. `/healthz` is open; `/api/status` returns HTTP 401
without the token and HTTP 200 with it.

What it shows:

- Real forwarded-byte rates (`down_bps`, `up_bps`), peaks, totals and a
  90-second chart from one-second relay samples. Counters reset when the relay
  restarts.
- Five-bar observed link quality for phone, PC and browser-to-relay RTT,
  derived from connection, telemetry freshness, `egress_ok`, pairing and
  measured round-trip time. These are not cellular radio bars.
- Relay, phone and PC status cards, enrolled node inventory, phone agent
  telemetry, and relay sampling details.
- Read-only page, sign-out, 2-second refresh, stale-data warning, strict CSP,
  no external assets, responsive phone layout.

The listener is plain HTTP on the local hotspot. The token and status are not
encrypted in transit. It is read-only and exposes no tokens, keys or controls.
Anyone on the hotspot who has the token can read it.

## Failure and safety behavior

| Event | What happens |
| --- | --- |
| Phone online, hotspot on, relay + agent running | PC joins `Viaduct`; client config uses hotspot gateway; proxy apps go through tunnel; all apps have internet. |
| Phone hotspot on, relay process dies | Hotspot still gives the PC direct internet; `connect-pc.ps1` fallback uses direct; the supervisor restarts relay within about 2 seconds; new streams return to tunnel. |
| Phone agent crashes or has no data | Relay stays up; client sees node unavailable and uses direct fallback through local proxy; the supervisor restarts agent within about 2 seconds. |
| Termux terminal is closed or swiped from recents | Detached supervisor keeps running; `--status` still shows the heartbeat and child PIDs. |
| Supervisor itself dies or is killed | The next boot hook calls `phone-auto.sh` and starts it again unless the user stop flag is set. Android should not kill it while the wake lock, battery exemption and charging are active; for recovery without a reboot, open Termux and run `viaduct-phone`. |
| Phone reboots | Termux:Boot runs `~/.termux/boot/viaduct.sh` -> `phone-auto.sh`; it starts the supervisor unless the user stopped Viaduct. Android hotspot must still be turned on in settings. |
| User runs `phone-up.sh --stop` | Supervisor and children stop; `stopped.flag` stays set; the boot hook skips; only `viaduct-phone` / `--start` clears it. |
| Android force-stops Termux or battery dies | No app can restart itself until Android lets Termux run again; wake lock, disabled battery optimization and charging improve recovery. |
| Phone hotspot turns off or phone sleeps | PC Wi-Fi disconnects; Windows can join another known network; network task starts client with direct fallback. When `Viaduct` returns, auto task joins it and restarts the client with the new gateway. |
| PC starts or logs in away from the phone | Auto task starts client with existing config; proxy is set; direct fallback keeps internet working. |
| Client crashes while proxy still points at Viaduct | `ViaductProxyWatchdog` restarts it within a minute; proxy drift repair covers changes while it runs. |
| User runs `connect-pc.ps1 -Stop` | Client stops cleanly and restores previous Windows proxy and user proxy variables; watchdog stays idle. |
| Hotspot subnet changes (Android 11+ random subnet) | Next network event rewrites `client-tunnel.json` with the new gateway and restarts the client; TLS name stays `viaduct.hotspot`. |
| Phone has no internet at all | No software can create internet; PC must use another network or the phone must regain data. |
| Windows profile not installed yet | Auto task skips the join request; PC still works on other networks; install profile with `install-viaduct-wifi.ps1`. |

## Hard limits

- **Real Wi-Fi needs a local access point.** The current SSID is the Android
  hotspot `Viaduct`. A remote relay cannot show up in a Wi-Fi list.
- **Hotspot control is manual.** Termux cannot turn on Android hotspot without
  root or Shizuku; the user turns it on in phone settings.
- **Android still has the final say.** Process crashes, terminal close and
  reboot are handled by the supervisor and hooks, and a wake lock plus
  battery-optimization exemption make background survival likely. Android can
  still force-stop Termux or kill it under extreme battery/heat policy, and
  the hotspot itself can sleep or be turned off. No app can guarantee 100%
  uptime on a phone; keep it charging and leave the Viaduct notification on.
- **Speed is bounded by the phone link.** Viaduct encrypts and multiplexes; it
  does not bond links or create capacity. The phone-hosted path adds local
  Wi-Fi and phone CPU overhead. Earlier real mobile-data tests through a
  remote relay measured about 398 KB/s down and 303 KB/s up; do not expect
  more here.
- **Proxy-aware apps only for the tunnel path.** Apps that ignore the Windows
  proxy still use the hotspot directly. Full-device TUN mode is an optional
  future step.
- **No external relay for off-hotspot use.** This design covers the PC when
  it can join the phone hotspot. Using Viaduct from a different network would
  need a reachable public relay (paid or a new free host) or another tunnel.

## Regenerating the phone-hosted PKI and configs

Only needed if the PKI or tokens are lost or rotated. Run from the repo root;
`secrets/` is gitignored.

```sh
go run ./cmd/viaduct init --out ./secrets/hotspot-pki \
  --relay-host viaduct.hotspot \
  --relay-ip 127.0.0.1 --relay-ip 192.168.43.1 \
  --relay-ip 192.168.49.1 --relay-ip 192.168.87.1 \
  --relay-addr 127.0.0.1:48450 --relay-listen 0.0.0.0:48450 \
  --relay-health-listen 127.0.0.1:8081 \
  --socks-listen 127.0.0.1:1080 --http-proxy-listen 127.0.0.1:11091 \
  --dashboard-listen 127.0.0.1:8787 --system-proxy \
  --agent-stats-listen 127.0.0.1:8082
```

Then:

1. Add `dashboard_listen: "0.0.0.0:48451"` and a random `dashboard_token` of at
   least 24 characters to `secrets/hotspot-pki/relay.json`; save the token in
   `secrets/hotspot-dashboard-token.txt` (do not print it).
2. Make `client-hotspot.template.json` from `client.json`: set
   `relay` to `__RELAY_HOST__:48450`, `server_name` to `viaduct.hotspot`,
   `connect_policy` to `tunnel_fallback`, `system_env_proxy` to `true`.
3. Build `android/arm64` and `windows/amd64` binaries; copy phone files to
   `run/viaduct-phone/` and zip; copy PC files to `run/phone-test/`.
4. Reinstall the phone package and restart the PC client. Rotating the PKI
   requires restarting all three roles.

## History: retired shellter.me relay (2026-12-19 to 2026-12-20)

The earlier design ran the relay on a free shellter.me FreeBSD shared shell
account (`193.200.238.186:48450`; dashboard on `:48451`). It had no root, no
systemd, a tmux restart loop, a crontab keeper and a per-minute watchdog. The
FreeBSD binary and scripts were deployed and tested, including a temporary
phone agent. That account was suspended on 2026-12-20, and public checks from
the owner PC now time out on ports 48450/48451 and SSH closes after auth.

- Scripts remain in `deploy/shellter/` only as a reference; do not deploy
  them again unless a new host explicitly permits a TCP relay.
- The old dashboard URL is offline and must not be referenced as live.
- `docs/relay-hosting.md` no longer claims an always-on public dashboard; the
  active dashboard is the phone-hosted one at `<hotspot-gateway>:48451`.
- Old local files on the owner PC are in `run/phone-test-shellter-backup/`
  (gitignored) and `secrets/relay-pki/` (gitignored).
