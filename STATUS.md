# Status

Updated: 2026-12-22

## State as of 2026-12-22: Phase 1 signer separation and short-lived node certs

- Dependency and CI fix: Go floor raised to 1.26.12, `golang.org/x/net` to
  v0.65.0 (plus x/crypto, x/sys, x/time), and the Docker build image to
  `golang:1.26.12-alpine`. Local `govulncheck ./...` now reports no issues.
- Separated signer (ADR 0005): `certgen` supports an offline root with a
  path-length-0 intermediate CA, trust-bundle extraction and certificate
  chains in leaf files. New CLI: `viaduct ca root`, `viaduct ca intermediate`,
  `viaduct ca leaf`. Existing single-CA files load unchanged.
- Short-lived node certificates: `enroll.cert_validity_days` (default 30,
  max 3650) caps enrolled leaf lifetime. `POST /node-renew` on the relay
  health/wizard listener returns a fresh certificate bundle only after a
  constant-time per-node token check. Events `enroll.cert_renewed` and
  `enroll.renew_denied` are audited without tokens.
- Agent auto-renewal: the agent checks twice a day, renews when less than one
  third of certificate lifetime remains, retries every 15 minutes, writes
  files atomically, and reloads the client certificate on later handshakes.
- Plain-HTTP dashboard hardening: a non-loopback dashboard listener without
  TLS now fails config validation unless `dashboard_allow_plain_http: true`
  is set. Loopback listeners still work without TLS.
- Tests added for the intermediate chain, renewal authorization and audit,
  the relay renewal handler, agent renewal/reload, config validation and
  cert validity bounds. Verified locally: gofmt, vet, build and full
  `go test ./... -count=1`. Remote CI on commit 4549fa9 passed all jobs
  (gofmt, vet, build, race tests, govulncheck, cross-compiles, CodeQL and
  Docker clean + impaired e2e). The Docker impaired-netem 24-channel check
  failed once as a timing flake and passed on rerun.
- The live phone/PC deployment was not changed. Its dashboard listens on
  `0.0.0.0:48451` without TLS, so the next redeploy needs
  `dashboard_allow_plain_http: true` or dashboard TLS. Existing long-lived
  node certificates keep working; new enrollments get 30-day certificates.

## State as of 2026-12-22: Phase 1 security slice

- Per-node end-to-end keys (ADR 0004): the enrollment service derives each
  node's `e2e_key` from the master key and issues `key_id`. The client derives
  the active node's key from `PEER_READY.node_id`. Legacy agents and relays
  keep the shared-key fallback. Tests cover key isolation, key-id mismatch and
  the legacy fallback.
- Enrollment audit: `enroll.minted`, `enroll.node_enrolled`, `enroll.denied`
  and `enroll.revoked` are written to the audit log from both the relay and
  the `viaduct enroll` CLI. Tests assert no wizard token appears in the log.
- Listener hardening: 16 KiB header limit on health and dashboard servers,
  GET/HEAD guards on `/healthz`, `/status`, `/wizard` and `/enroll`, and
  conservative security headers on the health/wizard listener.
- Optional dashboard TLS: `dashboard_tls_cert` and `dashboard_tls_key` serve
  the dashboard over HTTPS with TLS 1.2 minimum and HSTS. Plain HTTP is still
  the default.
- Verified locally: full `go test ./... -count=1` passed. Live phone/PC
  deployment was not changed; next deploy should upgrade the relay before
  enrolling new nodes.

## State as of 2026-12-22: enterprise foundation

- Added `internal/audit`: append-only JSON Lines audit log (0600, rotates at
  8 MiB, sanitizes control characters, omits empty fields). Relay config
  option `audit_log`; empty disables auditing. Events: `auth.success`,
  `auth.failed`, `auth.rate_limited`, `peer.replaced`, `dashboard.auth_failed`,
  `dashboard.rate_limited`, `node.promoted`, `node.failover`, `node.switch`,
  `node.revoked`. Tests assert no token appears in the log.
- Added per-IP failure limiting for relay authentication and relay dashboard
  tokens (default 10 failures / 300 s). Dashboard API returns HTTP 429 with
  `Retry-After` while blocked. Config: `auth_max_failures` (negative disables)
  and `auth_failure_window_seconds`. Successful auth resets the counter.
- Geolocation lookup is now opt-in (`geo_lookup`, default false), so no node
  public IP is sent to `ip-api.com` unless the operator enables it.
- Added governance docs: `docs/enterprise-plan.md` (final researched plan),
  `docs/threat-model.md`, `SECURITY.md`, `CONTRIBUTING.md`,
  `.github/CODEOWNERS` and ADRs 0001-0003 under `docs/adr/`.
- Added CI security checks: `govulncheck` job, CodeQL workflow and Dependabot.
  Version bumped to `0.2.0-dev`.
- The live phone-hosted deployment was not changed. Its existing config does
  not set `audit_log` or `geo_lookup`, so after a future redeploy the
  dashboard location labels will be blank until the operator opts in.
- Verified locally: see the branch commit message and CI results for gofmt,
  vet, build, tests and govulncheck.

## State as of 2026-12-21: phone-hosted relay + Viaduct hotspot

## State as of 2026-12-21: phone-hosted relay + Viaduct hotspot

- The shellter.me account was suspended on 2026-12-20. Its relay
  (`193.200.238.186:48450`) and dashboard (`:48451`) are offline. That
  deployment is retired and its scripts in `deploy/shellter/` are kept only as
  history.
- New design: the phone is the relay host behind a real Android hotspot named
  `Viaduct`. One Termux installer starts the relay (`0.0.0.0:48450`, dashboard
  `0.0.0.0:48451`, health `127.0.0.1:8081`) and the agent (`stats
  127.0.0.1:8082`) under one detached supervisor. No third-party host or
  account is needed.
- Termux supervision (2026-12-21): the supervisor restarts either process
  within about 2 seconds after it exits, writes `heartbeat` every 2 seconds,
  renews `termux-wake-lock` every 60 seconds, rotates logs over 1 MB, reaps
  children cleanly, and exits on `--stop`. `--stop` sets a persistent
  `stopped.flag`: the boot hook calls `phone-auto.sh`, which does nothing
  while that flag exists. `viaduct-phone` or `--start` clears the flag and
  starts again. Installer also writes Termux:Widget shortcuts (`Viaduct
  Start`, `Status`, `Stop`). No periodic Android job is scheduled; the
  installer cancels old job id 4845 because it can flash the terminal UI.
- New PKI/configs in gitignored `secrets/hotspot-pki`: TLS name
  `viaduct.hotspot`, SANs `viaduct.hotspot`, `127.0.0.1`, `192.168.43.1`,
  `192.168.49.1`, `192.168.87.1`. `client-hotspot.template.json` holds
  `__RELAY_HOST__:48450`; `connect-pc.ps1` fills it with the current hotspot
  gateway when the PC is joined to `Viaduct`. Relay dashboard token is in
  `secrets/hotspot-dashboard-token.txt` (gitignored; never printed).
- Phone payload: `run/viaduct-phone/` and `run/viaduct-phone.zip` contain the
  Android binary, relay/agent configs and certs, `install-phone.sh`, and
  `phone-up.sh` (start/restart/status/stop, supervisor, boot hook). The
  Android binary was cross-compiled for `android/arm64` from this tree.
- PC side: `scripts/install-viaduct-wifi.ps1` adds a current-user WLAN
  profile for `Viaduct` (WPA2-Personal/AES, auto-connect) and asks for the
  password without echo. `connect-pc.ps1 -Auto` now requests Windows to join
  `Viaduct` when it is in range, resolves the hotspot gateway, rewrites
  `client-tunnel.json`, and restarts the client if the gateway changed. The
  production `run/phone-test` folder was switched to the new binary, certs,
  template and config; old shellter files are in
  `run/phone-test-shellter-backup` (local, gitignored).
- Verified here: focused Go tests (`internal/client`, `internal/relay`,
  `internal/config`) pass; Termux scripts pass `bash -n`; PowerShell scripts
  parse; WLAN profile XML validates; SSID regex and gateway lookup worked
  against the PC Wi-Fi adapter; local relay + agent + client test with the new
  PKI (`127.0.0.1:48450`, TLS name `viaduct.hotspot`) reached
  `active_path=tunnel` and HTTPS 200; relay dashboard returned `/` 200 (~78
  KB), `/api/status` 401 without token and 200 with token. The production
  client started by the scheduled task, set the Windows proxy, and returned
  HTTPS 200 through direct fallback while the phone relay is absent.
- Supervisor self-test with a fake `viaduct` binary in `run/termux-selftest`:
  start wrote supervisor/heartbeat and both children; killing the agent with
  `kill -9` respawned it (PID 2051 -> 2179) within one heartbeat cycle;
  `--auto` said already running; `--stop` stopped both children and set
  `stopped.flag`; `--auto` then refused to start; `--start` and `--restart`
  both started fresh; `--stop` left no fake processes.
- Real phone setup completed 2026-12-21 on Samsung Galaxy A05 (Android 15,
  Google Play Termux `googleplay.2026.10.09`): installer exited 0; relay and
  agent run under the supervisor with agent `egress_ok=true`; `pkg install
  termux-api` succeeded; wake lock, boot hook and widget shortcuts installed;
  old 15-minute job removed after it flashed the terminal UI on the phone;
  `com.termux` in
  Android Doze whitelist. Hotspot `Viaduct` (WPA2-Personal, timeout `Never
  timeout`) is on and shares mobile data (interface `swlan0`, upstream
  `rmnet0`, gateway `10.13.190.60`).
  PC joined `Viaduct`; gateway rewrite wrote `10.13.190.60:48450`;
  `ViaductAutoConnect` started the client; status showed `connected=True`,
  `session_active=True`, `traffic_path=tunnel`, relay `agent_connected=True`,
  `client_connected=True`, `paired=True`, node `egress_ok=True`; HTTPS through
  `127.0.0.1:11091` returned 200.
- Not verified yet: Android reboot running the boot hook, widget shortcut
  tap, long-duration soak, and survival against Android force-stop or a dead
  battery (not guaranteed).
- Hard limits: there is no free, no-card external host carrying traffic; the
  phone is the host. Process crash, terminal close and reboot are handled by
  the supervisor and hooks, but no app can survive an Android force-stop or a
  dead battery. Android hotspot cannot be enabled from Termux without root.
  Speed stays bounded by the phone's link; the phone-hosted path adds local
  Wi-Fi and CPU overhead and is not a speed boost. Port 48451 is plain HTTP on
  the local hotspot, read-only and token-protected.
- Evidence: `run/evidence/phase8-phone-hotspot.md` (local, gitignored).

## History: 2026-12-20 upgraded relay dashboard, PC auto-connect, hard limits

These changes shipped before the shellter.me account was suspended; the
public URLs listed in this section are no longer live.

- Relay dashboard upgraded and deployed on shellter.me
  (`http://193.200.238.186:48451/`). It now shows server-measured byte flow
  (1-second samples, 90-second history, current/peak rates and totals),
  observed five-bar link quality for phone, PC and browser-to-relay RTT,
  status cards, enrolled node inventory, and phone agent telemetry. The bars
  use real connection, telemetry freshness, egress probe, pairing and RTT
  evidence; they are explicitly not cellular radio bars.
- Backend: relay samples its forwarded-byte counters every second; the
  authenticated `/api/status` adds a `traffic` object (`down_bps`, `up_bps`,
  `peak_down_bps`, `peak_up_bps`, `down_total`, `up_total`, `samples`,
  `window_seconds`, `interval_seconds`, `history`). `/api/status` still returns
  401 without the token; `/healthz` stays open. Page has a strict CSP, no
  external assets, `no-store`, clickjacking/sniffing headers, Cross-Origin-
  Opener-Policy and Permissions-Policy. Public listener remains plain HTTP and
  read-only; treat the token as low-value and rotate it if it leaks.
- Verified: focused Go tests (`internal/relay`, `internal/config`,
  `internal/client`) pass; gofmt clean; page JS passes `node --check`.
  Deployed FreeBSD relay restarted; `/healthz` 200, `/` 200 (~78 KB),
  `/api/status` 401 without token and 200 with token; `traffic.history` filled
  at one-second intervals. Headless Chrome checks passed login, wrong-password
  rejection, sign-out/token clear, 390 px mobile layout with no horizontal
  overflow, and chart hover tooltip. Live browser check against the public
  relay passed login and responsive layout; the phone agent was offline at
  check time, so live rates were zero and the page showed the offline/idle
  state. Populated charts and three-node states were visually verified with a
  local mock of the API response.
- PC auto-connect: added `scripts/install-autoconnect.ps1` and `-Auto`/`-Watch`
  modes in `scripts/connect-pc.ps1`. Installed two current-user tasks on the
  PC: `ViaductAutoConnect` (logon + NetworkProfile event 10000, connected
  network) and `ViaductProxyWatchdog` (every minute; starts the client only if
  the system proxy still points at Viaduct while the client is dead). Both
  refuse to start unless `connect_policy=tunnel_fallback`, so strict tunnel
  mode can never cut the PC off. Verified live: clean `-Stop` restored
  `ProxyEnable=0` and direct HTTPS 200; `Start-ScheduledTask
  ViaductAutoConnect` started the client, restored the system proxy and wrote
  `started client`/`ready` lines to `run/phone-test/autoconnect.log` with task
  result 0; status showed `connected=True`, `policy=tunnel_fallback`,
  `traffic_path=pc_direct` because the phone node is offline.
- Stale-proxy hardening: if the live Windows proxy already points at Viaduct
  with no valid backup, the client now restores it to disabled on stop instead
  of saving its own dead endpoint as the "previous" setting. Added a Windows
  unit test; client tests pass.
- Termux helper: added `deploy/termux/phone-up.sh` (reconnect/restart helper
  with wake lock and loop); the updated phone payload installer copies it to
  `~/.viaduct/phone-up.sh` and links `viaduct-phone`. The phone still needs
  its agent started in Termux; it was offline at the last relay check.
- Hard limits (documented in README and `docs/relay-hosting.md`): a remote
  relay on shellter.me cannot appear as a Wi-Fi network on the PC because
  Wi-Fi association is local radio; Viaduct's PC link is a local proxy plus
  Windows system proxy and user proxy variables. One weak cellular link
  cannot be made faster than its radio capacity; Viaduct multiplexes over that
  link but does not bond links. Real phone mobile data through this relay
  measured about 398 KB/s down and 303 KB/s up. Recommended future features
  (not claimed working): validated full-device TUN/VPN mode, a local
  access-point image for a real "Viaduct" SSID, multi-node bonding for real
  aggregated speed, optional compression proxy, and automatic link-quality
  steering.
- Evidence: `run/evidence/phase6-dashboard-upgrade.md` and
  `run/evidence/phase7-autoconnect.md` (local, gitignored). Live preview images
  are in `run/preview/` (local, gitignored; populated states use sample data).

## State as of 2026-12-20: always-on relay dashboard deployed

- Public read-only dashboard on the shellter.me relay:
  `http://193.200.238.186:48451/`. It stays online when the PC client is not
  running or the PC is off.
- The relay now has optional `dashboard_listen` and `dashboard_token` config.
  The status API requires the bearer token; `/api/status` returns HTTP 401
  without it. The token is stored on the PC in `secrets/dashboard-token.txt`
  (gitignored) and in the remote `relay.json` only.
- Verified live from the PC: `/healthz` HTTP 200, `/` HTTP 200, `/api/status`
  HTTP 401 without token and HTTP 200 with token. With the PC client stopped,
  the page and health endpoint stayed HTTP 200 and the API showed
  `client_connected=false`. Restarting the client reconnected automatically.
- FreeBSD relay rebuilt from this tree and deployed; old binary and config
  kept as `viaduct-freebsd-amd64.prev` and `relay.json.bak` on the host.
  `watchdog.sh` now checks both `127.0.0.1:8081/status` and the dashboard
  `/healthz` each minute. Evidence in
  `run/evidence/phase5-relay-dashboard.md` (local, gitignored).
- Limit: the public listener is plain HTTP on the shellter port slot, so the
  password and status are not encrypted in transit. The dashboard is
  read-only and exposes no tokens, keys or control actions. It depends on the
  shellter.me host staying up; that host has no SLA.

## State as of 2026-12-20: PC stays online when phone data is depleted

- The production PC client config now uses `connect_policy=tunnel_fallback`.
  It still prefers the phone tunnel, but uses the PC's own Wi-Fi/hotspot
  internet whenever the phone node is offline, unpaired, has
  `egress_ok=false`, or fails to open a tunnel stream. It returns to the phone
  tunnel automatically when the phone is healthy again.
- Fast path selection uses fresh relay status: when the relay reports the
  active node offline or `egress_ok=false`, new connections skip the tunnel
  wait and go direct immediately. After a stalled tunnel open, new
  connections use direct for 8s before retrying the tunnel.
- The dashboard and `/api/status` report `active_path` and `path_reason`.
  Path changes add a visible warning event; strict `connect_policy=tunnel`
  still refuses all direct traffic when privacy is more important than
  availability.
- The client re-checks the Windows system proxy and user proxy variables
  every 5s while it runs. If the proxy is turned off or changed externally,
  the client restores it until a clean `-Stop` (which restores the original
  settings). This fixed a real incident where the Windows proxy was off while
  `HTTP_PROXY` still forced CLIs to a dead local proxy.
- Live verification with the phone offline: system proxy, PowerShell and
  proxy-aware CLI requests returned HTTP 200 through the local proxy using
  the PC's direct IP `102.0.4.68`; fallback counters advanced. A temporary
  local agent then proved automatic return to the tunnel (`active_path=tunnel`,
  `session_active=true`); stopping it returned the PC to direct within 4s.
  External proxy disable and deleted `HTTP_PROXY` were restored within 8s,
  and clean stop restored `ProxyEnable=0` and removed the proxy variables.
  Evidence in `run/evidence/phase4-fallback.md` (local, gitignored).
- Limit: direct fallback uses the PC's own working Wi-Fi or hotspot. If that
  network also has no internet (for example the dead phone's own hotspot),
  no software can supply internet.

## State as of 2026-12-20: real phone node carries PC internet

- Old zrok-era node on the phone (`~/.viaduct-node`) was stopped and its
directory renamed to `.viaduct-node.disabled-20261220-093358`. Its autostart
  files were already empty or disabled. One new agent runs from `~/.viaduct`.
- Phone SIM 26 (Airtel) redirected all traffic to a carrier page (no data).
  The phone now uses Safaricom (SIM 25) as the default data SIM. The phone
  agent connects to shellter.me over mobile data.
- Real end-to-end test with the phone as the exit node passed:
  - Phone agent connected to the relay; PC client paired in `tunnel` mode.
  - Egress IP through SOCKS5 and HTTP proxy: `105.164.70.123` (phone mobile
    data); PC direct IP at the same time: `102.0.4.68`.
  - 4 MiB download: HTTP 200, 398 KB/s. 4 MiB upload: HTTP 200, 303 KB/s.
    8 parallel HTTPS requests: all 200. Client counters matched. Zero direct
    fallbacks, zero direct streams.
  - Phone locked with Termux in the background: same agent PID, SOCKS5 and
    HTTP proxy requests returned HTTP 200, zero direct fallbacks.
  - PC connected to the phone hotspot as a test; then the PC was put back on
    its own Wi-Fi because the PC must use Viaduct, not the phone hotspot.
- PC daily use now sets the Windows system proxy and user proxy variables
  (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) to `127.0.0.1:11091` while the
  client runs. PowerShell and headless Chrome both returned the phone egress
  IP. A clean `-Stop` stopped the client with Ctrl+Break and restored the
  previous proxy state (`ProxyEnable=0`, no proxy variables, direct IP back to
  `102.0.4.68`). Apps that ignore proxies still use the normal network; TUN is
  not used. See `run/evidence/phase3-real-phone.md` (local, gitignored).

## State as of 2026-12-20: relay live on shellter.me

- Phase 1 end-to-end test through the real Android phone passed in strict
  tunnel mode: HTTPS 200, 8 MiB download and upload, 16 parallel requests,
  negative test with zero direct fallbacks, restart recovery, and a 10-minute
  probe (21/21 OK). See `run/evidence/phase1-e2e.md` (local, gitignored).
- Relay kept on shellter.me and hardened: rebuilt from `e8ca679` with version
  metadata, log rotation at 5 MB, and a per-minute cron watchdog that
  restarted the relay ~30 s after a killed session. Scripts in
  `deploy/shellter/`. See `run/evidence/phase2-relay.md`.

## State as of 2026-12-19: relay live on shellter.me

Remote relay deployed and verified (see `docs/relay-hosting.md` → "Live
deployment"):

- Host: shellter.me FreeBSD 15.1 shell, user `hassan03`, relay dir
  `/home/hassan03/viaduct`.
- Public endpoint: `193.200.238.186:48450` (TCP, from the account's IPv4 port
  slot). Health port `127.0.0.1:8081` is host-local only.
- Binary `dist/viaduct-freebsd-amd64` rebuilt 2026-12-20 from `e8ca679` with
  version metadata; fresh PKI in
  `secrets/relay-pki` on the PC (`ca-key.pem` stays on the PC only).
- Runs in a detached tmux session with a restart loop; `start.sh` + crontab
  (`@reboot`, every 5 min) recreate it. No systemd, no root on the host.
- Verified from the PC: TLS 1.3 handshake with client cert to the public
  port, and a temporary agent + client paired through the relay with a SOCKS5
  fetch returning HTTP 200 (both stopped afterwards; PC stays clean).
- Host choice: shellter.me (FreeBSD shared shell) was picked instead of
  Woiden.id. The site banner states "no tunnels / proxies / exit nodes"; an
  admin can suspend the account. There is no SLA, no root, no systemd, and
  the account is archived after 90 days without a login.

### What remains

Deployment:

- Keep a real phone/campus agent connected to the relay (the phone agent was
  offline at the last check). The PC client now intentionally uses the Windows
  system proxy, user proxy variables, fallback policy and auto-connect tasks;
  see the top section for the current setup.
- Prove traffic through a real campus agent (the only e2e test so far used a
  temporary PC agent as egress).
- Delete old temp files outside the repo: `%TEMP%\viaduct-oracle-key(.pub)`
  and the old FreeBSD build in `/tmp`.
- Ask in `#shellter @ IRCnet` if the relay is allowed, or plan a move to a
  host that permits a TCP relay (Woiden.id / Hax.co.id / small paid VPS).
- Log in to shellter.me at least once every 90 days so the account is not
  archived, and keep a copy of `secrets/relay-pki` (only on the PC, never in
  git).

Application work: privileged TUN run and WebRTC validation, remote 2–5 km
node / WAN-loss drill, uninterrupted 24-hour soak on the real path, real Pi /
campus Wi-Fi validation, and the future features listed in the top section.

## Earlier state as of 2026-12-19: PC cleaned; relay moving to an always-on host

Note: this section is history. The relay was live on shellter.me until that
account was suspended on 2026-12-20; see the 2026-12-21 section at the top.
top of this file); the Woiden/Hax plan below was not used.

All local viaduct configuration and network changes were removed from the
owner's Windows PC so it is back to its pre-viaduct state. Future work is
kept in this repository only.

Removed and verified gone: scheduled task `ViaductWatchdog`, Startup entry
`viaduct-production.cmd`, `%LOCALAPPDATA%\ViaductNode`, `%USERPROFILE%\.zrok2`,
9 firewall rules, `HKCU\Software\Viaduct`, proxy environment variables,
WinHTTP proxy, temp artifacts, worktrees and Recycle Bin entries. No
`viaduct`/`zrok` processes, tasks, firewall rules, Startup entries or
listening ports remain. `wintun.sys` / `oem73.inf` were left alone.

New direction:

- The relay moves off the PC to an always-on public host. The PC runs the
  client only when needed, with no Windows system proxy, no TUN and no
  autostart.
- A device on the campus network still supplies the egress. If none is
  available, the agent can run on the relay host, but the egress is then the
  relay host's network, not the campus.
- No account or host exists yet. No repo code changed for this move.
- Findings, host options, setup steps and the remaining checklist are in
  [`docs/relay-hosting.md`](docs/relay-hosting.md). Short form:
  - Oracle Cloud Always Free was abandoned (card verification failed);
    Google Cloud, Fly.io, Northflank/Koyeb need a card; Render/Back4App are
    HTTP-only or sleep; Serv00 bans proxy/VPN; GratisVPS has scam reports;
    Cloudflare/Neon cannot run a raw TCP relay; shellter.me and EFN shells
    need manual approval.
  - **Woiden.id** is the primary pick: free NAT VPS, automatic provisioning
    after Telegram registration, shared public IPv4 + dedicated IPv6, full
    root SSH, purpose "VPN Server" allowed, public IPv4 port requests on
    `/vps-nat`. No SLA; renewal until 3 days before expiry, then manual.
  - **Hax.co.id** is the backup (same team, IPv6-only outbound, slots
    limited, IPv4 ingress through the `/ipv6-to-ipv4` gateway on
    `94.23.116.181`–`94.23.116.185`).
  - The PC has a public IPv4 (`154.159.254.105`) but no working IPv6, so an
    IPv6-only host needs the Hax gateway or Woiden's shared IPv4.
- Temp files still to delete after deployment: the SSH key pair
  `%TEMP%\viaduct-oracle-key(.pub)` and the FreeBSD relay build
  `/tmp/viaduct-relay-freebsd-amd64`. A `linux/amd64` build is needed for
  Woiden/Hax.

The old Woiden/Hax plan (owner creates Telegram ID, account and VPS) is no
longer active. See "What remains" at the top for the current list.

## Current state

| Area | State | Evidence |
| --- | --- | --- |
| Repository scaffold | complete | this repo, pushed to GitHub |
| Phase 0 research | complete | `docs/research.md` |
| Phase 1 architecture | complete | `docs/architecture.md` |
| Protocol + auth + E2E crypto | implemented | `internal/proto`, `internal/auth`, `internal/secure`; unit tests green |
| Relay / Agent / Client | implemented | `internal/relay`, `internal/agent`, `internal/client`; integration suite green |
| Dashboard | implemented | `internal/client/dashboard`; state/counters asserted in tests |
| HTTP proxy + automatic Windows system proxy | **implemented & live-verified 2026-12-15** | `internal/client/httpproxy.go`, `sysproxy_windows.go`; unit/integration/race suites and live proxy checks below |
| Automated tests | green locally | `go test -race ./...` passes; see below |
| Docker + netem harness | green locally | clean and impaired topologies both pass end-to-end |
| CI on default branch | configured | `.github/workflows/ci.yml` (test, cross-compile, docker e2e) |
| Real hardware validation | **partial (2026-12-16)** — a same-LAN phone node carried client traffic; a remote-node WAN-loss drill still needs independent egress | `RUNBOOK.md`; LAN drill below; no-link case is physically impossible |
| Virtual-hardware validation (qemu ARM64, WSL systemd) | complete | `scripts/virtual-hardware.ps1`; `evidence/VIRTUAL_HARDWARE-20261210-230608.md` |
| Production deployment on zrok (no VPS) | **was deployed & verified live; removed from the PC 2026-12-19** | `scripts/production-up.ps1`; RUNBOOK §0d; 2026-12-11 E2E log; cleanup notes above |
| Phone-hosted relay + Viaduct hotspot | **built & local-tested 2026-12-21** | `docs/relay-hosting.md`; phone package `run/viaduct-phone.zip`; real phone hotspot join still needs the phone |
| Remote relay on shellter.me | **retired 2026-12-20 (account suspended)** | Endpoint `193.200.238.186:48450` and dashboard `:48451` offline; scripts kept in `deploy/shellter/` |
| Android/Termux installs | **fixed & deployed** | `internal/androiddns` (Tailscale dnsproxyd, BSD-3-Clause); `viaduct dns`; installer DNS preflight; 14/14 WSL tests; served manifest hashes updated |
| Node wizard + dashboard node switching | complete | RUNBOOK §0c; `internal/nodewizard`; switch UI in `internal/client/dashboard` |
| 24 h virtual soak | **interrupted — no continuous-24 h claim** | 648 samples, 647 ok over ~21 h wall-clock; host sleep (2 large gaps) + app restart killed it at 17:24:52Z; details below |

### Automatic Windows proxy (2026-12-15)

The production client now listens on `127.0.0.1:11091` and enables the
per-user Windows system proxy while it runs. The previous
`Internet Settings` values are saved under `HKCU\Software\Viaduct\ProxyBackup`
with a `Pending` flag and owner PID; a clean shutdown restores them, and a
later client restores a stale backup only if its owner process is gone.

Live verification on this host:

- Client dashboard: connected, session active, relay agent connected, paired,
  `http_proxy_listen=127.0.0.1:11091`, `system_proxy=true`,
  `system_proxy_active=true`.
- Registry: `ProxyEnable=1`, `ProxyServer=127.0.0.1:11091`,
  `ProxyOverride=<local>;127.0.0.1;localhost;[::1]`, `AutoConfigURL` cleared;
  backup records the prior disabled state and the live client PID.
- `http://example.com/` and `https://example.com/` through the HTTP proxy
  returned HTTP 200 (577-byte page); dashboard counters advanced.
- PowerShell 5.1/.NET (system proxy) returned 200, and headless Chrome using
  the system proxy rendered "Example Domain"; counters advanced.
- The active egress node during this check was local `node-1`; phone `node-22`
  was offline. This proves browser/system-proxy routing, **not** phone-node
  egress. Non-proxy-aware apps still use the underlay, and a machine with no
  underlay cannot reach any node.

`go vet ./...`, `go test -race ./...` and a Linux cross-build pass with these
changes. Graceful live registry restoration was covered by injectable-store
unit tests; a real clean-shutdown restore on production was not exercised
during this check.

## What automation proves (local runs, 2026-12-09)

All commands below were executed on this machine; GitHub Actions status is
separate and visible on the repository.

- `go vet ./...`, `go build ./...`, `gofmt -l .` clean.
- `go test -race ./...` — pass.
  - End-to-end HTTP through SOCKS5 with remote DNS, 1 MiB byte-exact both
    directions, 48 concurrent channels without cross-talk.
  - Auth: wrong token, wrong cert role, missing credentials and challenge
    replay are all rejected; reasons surface (e.g. `cert_role_mismatch`).
  - Faults: Relay restart auto-reconnect; Agent connectivity drop fails
    cleanly then recovers; Client network change triggers role takeover;
    wrong protocol version fails closed; unsupported SOCKS commands rejected.
  - Relay status contains no E2E key material; pairing reflects real state.
  - Channel lifecycle: half-close races fixed; 15 s soak at ~250 req/s
    (≈3.8k requests, ≈126 MB) leaves zero channels and the tunnel fully usable
    afterwards.
  - Impairment (Go proxy harness): 35 ms ± 8 ms latency, 0.5% loss and a
    4 MiB/s/direction bandwidth cap preserve byte-exact correctness with
    graceful throughput degradation.
- Docker topology (`deploy/docker-compose.test.yml`) with fresh PKI generated
  in-container: all end-to-end checks pass (8 MiB download and 4 MiB upload
  byte-exact, 24 parallel channels, relay/dashboard state, no key material in
  status).
- Docker impaired topology (`deploy/docker-compose.impaired.yml`, `tc netem`
  45 ms ± 10 ms one-way and 1% loss on both agent and client): all correctness
  checks still pass; 16 MiB transfer took ≈52.7 s, consistent with the
  impairment.
- `linux/arm64` cross-compilation of the Agent binary exercised via the build
  script and CI job definition.

### Local real-binary smoke test (public internet, not campus)

Using the built `windows-amd64` artifact and `viaduct init` on one machine
(relay, agent and client as separate processes, custom ports):

- Dashboard showed `connected`, `paired` and `session_active` end to end.
- `curl --socks5-hostname 127.0.0.1:11080 https://example.com` returned the
  real page ("Example Domain", 577 bytes) with remote DNS.
- `https://api.ipify.org` through the tunnel returned the machine's public
  egress IP, as expected.
- An 8 MiB HTTPS download through the tunnel completed byte-count-identical
  to a direct download (8,415,594 bytes); that endpoint throttled both direct
  and tunneled transfers to the same ≈278 KB/s in this environment.
- Client dashboard counters exactly matched Agent `/stats`
  (`bytes_down`/`bytes_in` = 8,415,594), and both channel counters returned to
  zero after the transfer.

This exercises the shipped binary, config files and real TLS/DNS against the
public internet, but not campus Wi-Fi, the Pi, or the VPS.

## Virtual-hardware validation (2026-12-10)

With no hardware, VPS or campus access available, the deployment path is
validated on a single machine: WSL2 (Ubuntu, systemd) runs the real
`linux/arm64` agent binary under qemu-user binfmt with the shipped systemd
unit, a userspace WAN emulator imposes 45 ms ± 10 ms latency, 1% loss and a
4 MiB/s cap, and a deterministic local origin makes every transfer
SHA-256-verifiable. See `docs/virtual-hardware.md` for the design and limits.

- One-command reproduction:
  `powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\virtual-hardware.ps1`
- Verified by the harness: agent provenance (real ARM64 ELF, shipped unit
  byte-identical), Windows→WSL reachability, pairing, 8 MiB byte-exact under
  impairment, remote DNS at egress, 4 MiB echo, 24 parallel channels,
  headless-browser rendering, and SIGKILL / WAN outage / relay restart /
  client restart / full WSL reboot recovery.
- Honest count of the latest report: **14 passed, 0 skipped, 0 failed** in
  `evidence/VIRTUAL_HARDWARE-20261210-230608.md` (the public-HTTPS assertion
  passes through the harness's explicit SKIP path when WSL egress is
  unavailable; the summary prints passed/skipped/failed separately).
- 12 seeded fault schedules × 5 steps pass (2026-12-11, 147 s); fuzz smokes
  (`FuzzReadFrame`, `FuzzSocksRequest`) pass.
- Production on zrok (2026-12-11, `run/production`): relay + public wizard
  share + reserved private share live; simulated friend nodes enrolled over
  the real public URL; HTTPS 200 through client → relay → zrok → node;
  one-click node switch verified; killing the active node auto-failed-over
  with zero client reconnects.
- 24 h virtual soak: **interrupted before completion; no continuous-24 h
  claim is made** (`run/soak/20261210-232003/`). The probe — a 256 KiB
  SHA-256-checked fetch through the full tunnel every 60 s — ran 648 times:
  647 ok, 1 failure (a curl=28 timeout at 2026-12-10T22:30:57Z). Three
  environment events broke continuity, none of them tunnel defects: host
  sleep (263 min and 116 min gaps) and the desktop app restart at
  ~17:25Z on 2026-12-11 that killed the soak client ~4 h before the window
  ended. Memory stayed healthy across the sampled period (first-30 vs
  last-30 samples: client RSS 14.3 MB → 13.1 MB avg; agent memory
  42.4 MB → 43.3 MB avg — sub-MB drift, overlapping bands, no unbounded
  growth). Every sample that ran was byte-exact and fully paired; latency
  ranged roughly 40–160 ms through the 45 ms/10 ms/1 %/4 MiB-s impaired
  path. A clean, uninterrupted 24 h run remains available: keep the host
  awake and rerun `scripts\soak.ps1 -Hours 24 -IntervalSec 60`.

## What only the owner can prove

The virtual-hardware harness replaces the *execution* of several deployment
steps on emulated hardware; it does not replace the *physical* proof below.

- The Agent runs on the real Raspberry Pi and survives reboots via systemd.
- Campus Wi-Fi actually permits the outbound TLS connection and sustained
  traffic (and the ICT policy check).
- Real uplink throughput/latency from the Pi to the chosen VPS.
- A 24-hour unattended soak on the real path.
- Real browser rendering through the SOCKS5 proxy.

## Current confidence

Simulation confidence is high for protocol correctness, security properties
and recovery behaviour. The virtual-hardware harness extends that to the
deployment path (real ARM64 agent binary, shipped systemd unit, impairment,
recovery) on emulated hardware. Real-world confidence remains **unproven**
until the RUNBOOK protocol is executed on the actual VPS, Pi, campus Wi-Fi and
home network. This file will be updated with those measurements when they
exist.

## Production deployment status (2026-12-13)

The zrok-backed production stack runs on the owner's Windows PC: relay
(127.0.0.1:7443, wizard on 18083), Windows client (SOCKS5 11090, dashboard
18799), local node, a private data-path zrok share (token `viaduct-relay`)
and a public wizard share pinned to the name behind
`https://do591xskc0aa.shares.zrok.io`. Friend devices enroll through that one
link and queue; the active node serves while standbys wait.

Self-healing in place:

- A watchdog pass every 10 s revives the private share, the public share
  (re-published under its pinned name, so the URL never changes), the relay,
  the client and the local node if any of them dies.
- Bring-up retries the public-share publish (the controller occasionally EOFs
  the first ziti auth) and holds the watchdog's pass mutex, so the scheduled
  pass cannot race a restart and start duplicate shares or relays.
- The zrok access forwarder has its own watchdog; the stack restarts at
  every logon (`viaduct-production.cmd` in the Startup folder); PC sleep and
  hibernate are disabled on AC power.
- The relay records when each node last disconnected; the dashboard shows
  "last seen <ago>" for offline devices instead of a bare "offline".

Known ceilings, stated honestly:

- **zrok free tier is 5 GB/day (rolling 24 h) per account.** All tunnel
  traffic between the client and remote nodes crosses zrok's cloud. Exceeding
  the quota disables the running shares until the window drains — light
  browsing, AI tools and chat fit comfortably; sustained video streaming does
  not. The relay byte counters on the dashboard measure what is consumed.
- Everything still runs on one physical machine: a power cut or OS-level
  failure of that PC takes the whole tunnel down until it returns.
- A node only shows online while its device is powered, unlocked enough for
  background execution and permitted by its OS to keep the process alive;
  the per-node last-seen time is the diagnostic for the rest.

## Android node self-recovery after a Wi-Fi drop (2026-12-15)

A phone node (`node-22`) stayed `offline — last seen 11m ago` after its Wi-Fi
returned. Relay/dashboard logic was correct: local nodes reconnected on their
own, while `node-22` never re-registered (and sent no reachability reports),
so its agent/supervisor was no longer running on the phone. The phone-side
supervision was hardened in `internal/nodewizard/wizard.go`:

- **Reopening Termux revives the node:** the installer writes an idempotent,
  interactive-only hook to `$PREFIX/etc/profile.d/viaduct-node.sh`,
  `~/.profile`, `~/.bashrc` (and `~/.bash_profile` if present) that calls
  `start-node.sh`. `start-node.sh` gained a pidfile fallback when `pgrep` is
  unavailable and detaches stdin.
- **Wedged access legs self-heal:** `run-node.sh` polls the agent stats
  endpoint (`127.0.0.1:18082/stats`); after ~90 s without `"connected":true` it
  recycles `zrok2 access private` (the access supervisor respawns it), and
  after ~5 min it recycles the agent process. `run-zrok.sh` treats signal
  exits (`RC >= 128`) as deliberate and excludes them from the
  wipe-and-re-enable threshold.
- **Verified:** `TestAndroidInstallerSurvivesTermuxKill` passes; full
  `go test -race ./...`, `go vet ./...`, `gofmt` clean; the generated
  `run-node.sh`, `run-zrok.sh`, `start-node.sh` and hook all pass `bash -n`.
- **Deployed live:** production rebuilt (`fd34c64-dirty`) and verified — public
  URL unchanged (`https://do591xskc0aa.shares.zrok.io`), live `/a.sh` carries
  the watchdog/hook, manifest serves the new `viaduct-android-arm64` hash
  `28c3f121…` (zrok2 unchanged, so no 106 MB re-download), HTTPS 200 through
  SOCKS, `node-1` active / `node-16` standby.
- **Owner action:** on the phone, re-run the same install command from the
  wizard link. Identity reuse keeps `node-22`; only the ~9 MB viaduct binary
  is re-downloaded because its hash changed. No new link is needed.

## Android/Termux DNS fix (2026-12-15)

Android has no `/etc/resolv.conf`, and Go's cgo resolver is unavailable in a
`CGO_ENABLED=0` build, so both `viaduct` and `zrok2` fell back to a loopback
nameserver and every pure-Go lookup failed with `connection refused` (curl
still worked via Bionic). Both binaries now install `internal/androiddns`
before any network use: Android's `dnsproxyd` resolver when available, with a
Termux `$PREFIX/etc/resolv.conf` fallback. `viaduct dns api-v2.zrok.io` makes
the resolver state diagnosable, and the installer runs that check as a
preflight before enrolling.

Verified on this machine: all 14 resolver tests pass under WSL Linux, the full
Go suite/vet/gofmt are green, the cross-compiled `viaduct-android-arm64` and
`zrok2-linux-arm64` are PIE AArch64 and contain `dnsproxyd`, and the public
manifest/installer now serve the new hashes and the DNS preflight. The
remaining step is an install on a real phone with a fresh wizard link.

## Continuous availability: egress failover, path fallback, LAN candidates (2026-12-15)

Implements the owner's requirement that the PC stay online whenever any node
has internet. The honest physics boundary is documented: failover moves the
client to a node with internet, but the PC still needs a reachable relay
(its own WAN, or the LAN path when both are on the same network).

Implemented:

- **Agent egress probe:** every 5s each agent dials public targets directly
  (`egress_probe`, default 1.1.1.1:443 / 8.8.8.8:53 / 9.9.9.9:443) and reports
  `egress_ok`, `egress_checked_at`, `egress_error` with its stats. Parallel
  probes, any success wins, cancelled probes never report an outage.
- **Relay health supervisor:** for the active node, 6s of confirmed egress
  down or stale stats promotes the best standby (fresh stats + egress up,
  else fresh stats + unknown; never a known-down standby). 15s cooldown;
  demoted nodes reconnect into the queue. Config: `node_health` in
  `relay.json`; `auto_failover: false` disables it. Automated per-node egress
  state is exposed on `/status`.
- **Client path policy:** `connect_policy` = `tunnel_fallback` (default),
  `tunnel`, or `direct`. Tunnel-first waits up to 4s for a reconnecting
  tunnel, then falls back to the PC's own internet; the dashboard reports
  fallback counts and active direct streams. `tunnel` keeps the old strict
  behaviour.
- **Enrollment LAN candidates:** enrolled nodes get `relay_candidates`
  (`enroll.relay_candidates` plus the relay's private IPv4s on the data
  port). Agents try last-good, primary, then candidates with a 6s budget per
  address. Node-init, the Android shell installer and the Windows installer
  reuse path all carry the array. The production script binds the relay to
  `0.0.0.0:7443` and adds the LocalSubnet-scoped firewall rule
  `Viaduct relay 7443` on every profile (home Wi-Fi often reports Public, so
  a Private-only rule would silently not apply).
- **Windows environment proxy:** `system_env_proxy` sets
  `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` in `HKCU\Environment`
  (with backup/restore and stale-owner recovery) and broadcasts
  `WM_SETTINGCHANGE`, so newly started command-line tools use the tunnel too.

Verification: full `go test -race ./...`, `go vet ./...` and `gofmt` are
green, including new tests for egress probing, relay auto-failover (egress
loss, known-down standby rejection, stale stats), SOCKS direct fallback and
tunnel-only refusal, config policy/health parsing, enrollment candidates,
and Windows env-proxy backup/restore.

Deployed live on 2026-12-15 (build `cbb242a-dirty`) and verified:

- Relay `/status` now carries per-node `egress_ok` / `egress_checked_at` /
  `last_stats`; node-1 reported egress true. Relay listens on
  `0.0.0.0:7443`. The firewall rule `Viaduct relay 7443` was created elevated
  (TCP 7443, remote LocalSubnet, Domain/Private/Public), and a TCP connect to
  `10.72.229.205:7443` succeeded from the host and from WSL across the
  NAT/firewall boundary. A second physical device has not been tested yet.
- Fresh enrollment over the public URL returned
  `relay_candidates: ["192.168.56.1:7443","10.72.229.205:7443","172.25.0.1:7443"]`
  (test node `node-23` was then revoked). The live `/a.sh` contains `jlist`
  and writes the array into `agent.json`. A rejected node-3 retry also
  proved candidate dialing: the relay logged auth attempts from both LAN
  addresses.
- Client dashboard shows `connect_policy: tunnel_fallback`,
  `system_env_proxy: true/active`, and direct-fallback events. `HKCU`
  environment holds HTTP_PROXY/HTTPS_PROXY/ALL_PROXY =
  `http://127.0.0.1:11091` and the loopback NO_PROXY list; HTTPS through
  SOCKS and HTTP through 11091 both returned 200.
- **Live egress drill:** node-2 was given a synthetic egress target (a local
  listener) and switched active; killing that listener made it report
  `egress_ok=false`. The relay logged
  `automatic node failover from=node-2 to=node-1 reason="egress down"` within
  ~11s, re-paired the client to node-1, and SOCKS/HTTP traffic returned 200
  after the move. Node-2 was then stopped and its config restored. When
  node-1's connection later timed out during cleanup, the relay promoted the
  first standby (node-16, legacy binary) by FIFO and logged
  "active node unhealthy but no usable standby" while stats were briefly
  stale; node-1 was switched back with `/api/switch`.
- **Legacy node upgraded in place:** node-16 ran `f9c325b` with no egress
  reporting and no candidates. Its installed `viaduct.exe` was replaced with
  `cbb242a`, `relay_candidates` was added to its `agent.json` (identity kept),
  and its restart loop brought it back; it now reports `egress_ok=true` and
  connects through its primary. When the shared zrok access leg was wedged
  (listener alive, ziti session dead) it connected over the LAN candidate
  `192.168.56.1:7443`, a real installed-node test of candidate fallback.
- **Availability during the wedge:** while that access leg was down for
  several hours, node-1 was offline and the client recorded ~5,400 direct
  fallbacks to real destinations (`Direct fallback for ... (node path
  unavailable)`), keeping this PC online. Restarting
  `run\production\run-access.bat` re-paired both nodes and the fallbacks
  stopped. Tunnel throughput is much lower than direct through the zrok
  overlay (1 MB measured ~0.25 Mbps vs ~5 Mbps direct); LAN candidates and
  direct fallback bypass it where available.

### Same-LAN phone egress proven; tunnel head-of-line stall fixed (2026-12-16)

Real-device drill (phone `node-22`, build `24a36d1`):

- The phone connected to the relay over the LAN candidate, not zrok: agent log
  `relay connected relay=192.168.180.24:7443`; relay log
  `peer authenticated ... remote=192.168.180.107` (the phone's hotspot IP).
  A browser TLS warning at `https://192.168.180.24:7443` proved the same
  TCP/TLS path from the phone before enrollment.
- With `node-22` switched active, the relay paired the client over that LAN
  path (`pairing established agent=192.168.180.107:60196
  client=127.0.0.1:58570`), SOCKS HTTPS returned 200, and
  `direct_fallbacks` did not advance. The strict test then restarted the
  client with `connect_policy: tunnel` (direct disabled) while `node-22` was
  already active: `pairing established agent=192.168.180.107:36550`, HTTPS
  200, `direct_fallbacks=0`. Production was restored to `node-1` /
  `tunnel_fallback`.
- The phone is only stable while Termux stays awake; Android kills it when
  backgrounded. A rescue node people rely on should be always-on hardware.

The drill exposed a real availability bug: a switch request under
`connect_policy: tunnel` under live tunneled load timed out writing to the
relay (`write tcp ... i/o timeout`), the relay dropped the client link at its
read deadline, and with direct disabled the PC lost all proxied traffic until
reconnect (~4s). Under the default fallback policy the same stall showed as
bursts of `Direct fallback for ... (node path unavailable)`.

Root cause: the agent and client performed blocking target/app socket writes
on the link-reader goroutine (`internal/agent/tunnel.go` `onData`,
`internal/client/tunnel.go` `onData`). One slow destination or app socket
stalled the whole multiplexed reader; the relay then blocked writing to that
peer, stopped reading the other side, heartbeats/control replies starved, and
the link died at the read deadline.

Fix: bounded per-channel write queues (16 frames) and per-channel writer
goroutines on both ends. `CLOSE` half-close is queued behind the data so it
cannot truncate; queue overflow or a socket write error closes that channel
only. Regression tests use a `net.Pipe` target/app that never reads and prove
the tunnel reader still answers `PING` in under 2s. `go vet ./...`,
`go build ./...` and full `go test ./...` are green.

Deployed build: the 2026-12-16 fix commit. Remaining limits are unchanged:
the PC needs a reachable path to the relay; with no network link at all no
software can provide connectivity, and a node 2-5 km away still needs a
physical transport (Ethernet, point-to-point wireless, or an off-PC relay
reachable over the internet). The **deployed** production build still carries
TCP only. The repository now also contains the SOCKS5 UDP data plane and an
optional Windows TUN front end (`viaduct tun`), but neither is deployed or
end-to-end validated yet; UDP/QUIC and browser WebRTC still fail against the
running TCP-only node.
