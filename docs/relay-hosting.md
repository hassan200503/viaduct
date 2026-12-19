# Always-on relay hosting (no card, instant setup)

Status: **planned — no relay host exists yet** (2026-12-19).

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

## Deployment checklist (remaining work)

1. Owner creates the Telegram ID and Woiden account, creates the VPS, requests
   the public IPv4 port, and sends: public IPv4, SSH port, exposed port
   range, IPv6 address and root password.
2. From the PC, SSH in over the public IPv4. Confirm OS, architecture and
   init system. Add the deploy public key to root's `authorized_keys`, verify
   key login, then disable password SSH.
3. Build the relay for Linux:
   `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o viaduct-linux-amd64 ./cmd/viaduct`.
4. Generate fresh PKI on the PC:
   `viaduct init --relay-host <public IPv4> --relay-ip <public IPv4> --relay-addr <public IPv4>:<relayPort> --out <dir>`.
   Keep `ca-key.pem` offline on the PC. Never copy it to the host.
5. Install on the host: binary, `relay.json`, `ca.pem`, `relay.pem`,
   `relay-key.pem`. Start the relay under systemd (or tmux + restart loop).
6. Verify from the PC: TCP/TLS to the public IPv4 port answers, relay
   `/status` is healthy, and the agent and client pair through the relay.
7. Configure the PC client and the campus agent to dial the remote relay.
   Do not enable the Windows system proxy, TUN or autostart on the PC.
8. Delete the Temp SSH keys, the FreeBSD binary and any build leftovers.
9. Record the live host details and results here (no private keys, no
   passwords in the repo).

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
