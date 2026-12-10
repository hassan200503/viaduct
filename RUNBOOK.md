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
- Real browser behaviour through the SOCKS proxy.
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

- **Windows:** set the browser/system proxy to `127.0.0.1:1080` and add
  firewall rules blocking browser processes from any other egress; or use a
  per-app firewall (e.g. Windows Firewall outbound rules for `firefox.exe`).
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
phantom-process fix recorded in `PHONE-STEPS.txt`.

Then on the laptop, browse through SOCKS5 `127.0.0.1:11081` with remote DNS
and watch `http://127.0.0.1:18788` for `paired: true`.

Real-world failure modes (fixable, not fatal): campus portal re-login on the
phone, Android background-process kills, phone charging, and zrok free-tier
quotas (~5 GB/day through the rendezvous). Re-running `viaduct init`
invalidates the phone package — re-copy it after any regeneration. The
section 8 verification checklist applies unchanged (pairing, byte-exact
transfer, egress IP, recovery after a phone reboot).
