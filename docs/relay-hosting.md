# Always-on relay hosting (no card, instant setup)

Status: **deployed on shellter.me** (2026-12-19). See "Live deployment"
below.

The production relay used to run on the owner's Windows PC through a zrok
overlay. That PC deployment has been removed completely, and all further work
is done from this repository. The relay must now run on a public host that
stays on when the PC is off.

## Target topology

```text
home PC (client only, on when needed)
   |
   | mTLS to the relay's public port
   v
relay on an always-on public host  <-- mTLS --  campus device (agent/egress node)
```

- The relay forwards ciphertext only. It holds `relay.json`, `ca.pem`,
  `relay.pem`, `relay-key.pem` and never holds the E2E key or `ca-key.pem`.
- The PC runs the client only when the tunnel is needed. Do not enable the
  Windows system proxy, the TUN front end, or autostart on the PC.
- The agent needs a device on the campus network. If no campus device is
  available, the agent can run on the relay host, but that gives the relay
  host's network location as the egress, not the campus.
- A relay host failure stops the tunnel. This is a single point of failure.

## Local state at 2026-12-19

The owner's PC is clean again:

- Removed: scheduled task `ViaductWatchdog`, Startup entry
  `viaduct-production.cmd`, `%LOCALAPPDATA%\ViaductNode`, `%USERPROFILE%\.zrok2`,
  9 firewall rules, `HKCU\Software\Viaduct`, proxy environment variables,
  WinHTTP proxy, temp artifacts, worktrees and Recycle Bin entries.
- Verified: no `viaduct`/`zrok` processes, scheduled tasks, firewall rules,
  Startup entries or listening ports remain.
- Left in place: `wintun.sys` / `oem73.inf` (Windows driver store entries).
- PC network: public IPv4 `154.159.254.105`; IPv6 does not work
  (`curl -6` cannot resolve a host), so IPv6-only hosts need a public IPv4
  front (see Hax below).
- Temp files still to delete after deployment: SSH key pair
  `%TEMP%\viaduct-oracle-key` and `%TEMP%\viaduct-oracle-key.pub`, and the
  FreeBSD build `/tmp/viaduct-relay-freebsd-amd64` (not usable on Linux). Build
  a `linux/amd64` relay binary for the new host.

Repository head when this note was written: `45b621a` (`main`). No repo files
changed by the cleanup itself.

## Hosting options evaluated (no card, no approval wait)

| Option | Result |
| --- | --- |
| Woiden.id | **Primary pick.** Free NAT VPS, automatic provisioning after Telegram registration, shared public IPv4 + dedicated IPv6, full root SSH, unlimited bandwidth. |
| Hax.co.id | **Backup.** Same team and Telegram flow. IPv6-only with a public IPv4→IPv6 port gateway. Limited slots (some nodes show "Full"). |
| Oracle Cloud Always Free | Abandoned: card verification failed. |
| Google Cloud free VM | Rejected: US-only, card required, IPv4 billed (~$3.60/month), 90-day trial. |
| Fly.io | Rejected: card required. |
| Northflank, Koyeb | Rejected: card required / closed to new free users. |
| Render, Back4App | Rejected: HTTP-only or sleep after idle; cannot carry a raw TCP/TLS relay. |
| Serv00 | Rejected: terms ban proxy/VPN use. |
| GratisVPS | Rejected: scam/high-risk reports despite appearing in search. |
| Cloudflare, Neon | Rejected: cannot run a raw TCP relay. |
| shellter.me, EFN shells | Rejected: manual approval wait. |
| zrok (hosted free) | Not chosen for the relay: public shares are HTTP(S) only with an interstitial, private TCP/UDP shares are limited and need the zrok client on the host; the repo already uses zrok only as the no-VPS PC overlay. Free plan: 5 GB/day, 25 environments, 50 shares. |

## Primary path: Woiden.id

Observed pages on 2026-12-19:

- Register at `https://woiden.id/register`: send `/getid` to `@HaxTG_bot` on
  Telegram, paste the Telegram ID, submit, then enter the code from the bot.
- Create VPS form: data center, OS (Ubuntu 22/24, Debian 12, AlmaLinux 9),
  root password (letters and numbers only), purpose (includes **VPN Server**),
  CAPTCHA, ToS checkbox. Provisioning is automatic, usually within minutes.
- VPS Info page has a port request form (`/vps-nat`): type the port to expose
  on the shared public IPv4 (beta, IPTables forwarding). Request the relay
  port (TCP 7443) first, and later the wizard/health port (TCP 18083) if the
  enrollment wizard is needed.
- Renewal: the panel says you can renew your VPS at least 3 days before it
  expires. Expiry and manual renewal are the main availability risks.
- Not confirmed yet: whether the VPS is KVM or a container. Check for
  `systemctl` after first SSH login. If systemd is unavailable, run the relay
  under `tmux`/`screen` with a restart loop, or use the shipped
  `deploy/systemd/viaduct-relay.service` if it is.

## Backup path: Hax.co.id

- Same Telegram registration and create form.
- IPv6-only outbound on the host. Public IPv4 ingress uses the
  `/ipv6-to-ipv4` gateway: a gateway address in `94.23.116.181`–`94.23.116.185`
  maps a public port in `1000`–`10000` to an IPv6 destination port. Clients and
  nodes dial `<gateway IPv4>:<public port>`.
- Check available nodes first (some are "Full", e.g. US-OpenVZ-2/3, EU-1).

## Live deployment (2026-12-19)

- Host: shellter.me FreeBSD 15.1 shared shell, user `hassan03`
  (`ssh hassan03@s.shellter.me -p 2222`), relay directory
  `/home/hassan03/viaduct`.
- Public endpoint: `193.200.238.186:48450` (TCP, from the account's IPv4 port
  slot `193.200.238.186` ports 48450–48499). IPv6 addresses
  `2a03:94e0:257e:172::1`–`::3` are available but the PC has no IPv6.
- Binary: `dist/viaduct-freebsd-amd64` (FreeBSD x86-64, static), built from
  commit `4141fae`.
- Files on host: `viaduct-freebsd-amd64`, `relay.json`, `ca.pem`,
  `relay.pem`, `relay-key.pem`, `start.sh`, `relay.log`. `ca-key.pem` stays
  only on the PC (`secrets/relay-pki`).
- Process control: no systemd and no root. The relay runs in a detached `tmux`
  session `viaduct` inside a restart loop; `start.sh` recreates the session
  if it is absent. Crontab runs `start.sh` at `@reboot` and every 5 minutes.
- PKI was generated fresh on the PC with
  `viaduct init --relay-host 193.200.238.186 --relay-ip 193.200.238.186 --relay-addr 193.200.238.186:48450 --relay-listen 0.0.0.0:48450`.
- Verified from the PC: `openssl s_client` to `193.200.238.186:48450` with
  the client cert returned `CONNECTION ESTABLISHED`, TLSv1.3, peer
  `O=Viaduct, CN=193.200.238.186`, `Verification: OK`.
- Verified end to end through the remote relay: a temporary agent and client
  on the PC paired via the relay
  (`agent_connected: true, client_connected: true, paired: true,
  session_active: true`) and a SOCKS5 fetch of `http://example.com/` returned
  HTTP 200. Both were stopped after the test; the PC stays clean.
- Verified recovery: `~/viaduct/start.sh` brought the tmux session back after
  a stop and the relay logged `relay listening` again.
- Limits: the relay is a single point of failure; shellter.me has no SLA, no
  root, and a shared host. The site banner states "no tunnels / proxies / exit
  nodes" — the relay is a traffic forwarder, so an admin could suspend the
  account. The account is archived after 90 days without a login. The relay
  dies with the host until cron/`start.sh` restarts it.

## Deployment checklist (state)

Done on 2026-12-19 (shellter.me path; the Woiden/Hax steps below were not
used):

- [x] Account created, SSH key added, key login works
  (`ssh hassan03@s.shellter.me -p 2222`). No root; FreeBSD 15.1 shared host.
- [x] Port slot read from the login banner: `193.200.238.186` TCP
  48450–48499; relay uses 48450.
- [x] FreeBSD relay built: `dist/viaduct-freebsd-amd64`.
- [x] Fresh PKI generated on the PC in `secrets/relay-pki`; `ca-key.pem`
  kept on the PC only.
- [x] Files copied to `~/viaduct`; relay started in tmux with a restart loop,
  `start.sh` and crontab (`@reboot`, `*/5`).
- [x] Verified: TLS 1.3 with client cert from the PC, and a temporary
  agent+client pair through the relay with a SOCKS5 HTTP 200 fetch.
- [x] Live details recorded in this file and `STATUS.md` (no keys or
  passwords in the repo).

Still to do:

- [ ] Put a real campus agent on the new relay (use `agent.json` or enroll a
  node). Until then, egress is unproven beyond the PC test.
- [ ] Run the PC client with `client.json` only when needed. Do not enable
  the Windows system proxy, TUN or autostart on the PC.
- [ ] Delete the old temp files outside the repo: `%TEMP%\viaduct-oracle-key`
  (`.pub`) and the old FreeBSD build in `/tmp`.
- [ ] Confirm the host policy with `#shellter @ IRCnet`; if the relay is not
  allowed, move to Woiden.id / Hax.co.id / a small paid VPS using the same
  config shape (a `linux/amd64` build is enough there).
- [ ] Keep the shellter.me account active (login at least once every 90 days).

Original reference steps (generic VPS, kept for a future move):

1. Create the VPS and open the relay TCP port (7443 or the host's port slot).
2. SSH in. Confirm OS, architecture and init system. Use key login and turn
   off password SSH where root is available.
3. Build the relay: `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o viaduct-linux-amd64 ./cmd/viaduct`.
4. Generate fresh PKI on the PC with `viaduct init` (`--relay-host`,
   `--relay-ip`, `--relay-addr`). Keep `ca-key.pem` off the host.
5. Install binary, `relay.json`, `ca.pem`, `relay.pem`, `relay-key.pem`.
   Start under systemd, or tmux + restart loop when there is no root.
6. Verify TCP/TLS from the PC, relay `/status`, and an agent–client pair.
7. Enable `/status` checks and record the result here.

## Fallbacks

- If the user has no Telegram account, Woiden and Hax are both unavailable;
  an email-only instant host has not been found yet.
- If Woiden is full or unavailable, use Hax with the IPv4→IPv6 gateway above.
- If free hosting fails long-term, the same `relay.json` works on any small
  VPS with a public IPv4. The repo's zrok private shares remain a fallback
  only if the relay host can run the zrok client and accept a local TCP dial.

## Open application work (unchanged, see [STATUS.md](../STATUS.md))

- Privileged Windows TUN run and browser WebRTC validation.
- Remote 2–5 km node / WAN-loss drill.
- Real phone Termux install with a fresh wizard link.
- Uninterrupted 24-hour soak on the real path.
- Real Raspberry Pi and campus Wi-Fi validation (needs ICT permission).
