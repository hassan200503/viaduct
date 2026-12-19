# Viaduct - Engineering Handoff and Completion Template

> Handoff version: 1.1
> Date: 2026-12-12 (local, UTC+03:00)
> Repository: `C:\Users\kkc36\viaduct`
> Module: `github.com/hassan200503/viaduct`
> Current head: `1e17a13` (main, pushed)
> Current verdict: **production stack (zrok topology) UP and boot-verified**;
> virtual-hardware 14/14 PASS (historical); full Go suite PASS; 12x5 seeded
> fault schedules PASS; **24 h soak INCOMPLETE** (648/1440 samples, host-sleep
> gaps - no continuous-24h claim; see section 13).

## 0. State as of 2026-12-19 (latest — read first)

- The owner's Windows PC was cleaned: all viaduct tasks, Startup entry,
  directories, firewall rules, registry keys, proxy environment variables,
  WinHTTP proxy, temp artifacts, worktrees and Recycle Bin entries were
  removed and verified gone. `wintun.sys` / `oem73.inf` were left alone.
- The owner wants all viaduct work in this repository and the relay on an
  always-on public host. New direction: relay on a public host, agent on a
  campus device (or on the relay host if none), PC runs the client only when
  needed with no system proxy, TUN or autostart.
- No relay host exists yet and no code changed for this move. Hosting
  findings (Woiden.id primary, Hax.co.id backup, rejected options), setup
  steps and the remaining checklist are in
  [`docs/relay-hosting.md`](docs/relay-hosting.md); the summary is at the top
  of `STATUS.md`.
- Temp cleanup still owed after deployment: `%TEMP%\viaduct-oracle-key(.pub)`
  and `/tmp/viaduct-relay-freebsd-amd64` (FreeBSD build; a `linux/amd64`
  build is needed for Woiden/Hax).
- Repository state documented here is as of head `45b621a` on `main`.

## 0a. State as of 2026-12-15 (read alongside section 4)

- **Continuous-availability work is implemented, redeployed and drilled
  (2026-12-15, build `cbb242a-dirty`)**: agents report a direct-internet
  verdict, the relay auto-fails over an active node that loses egress or stops
  sending stats, the client defaults to `tunnel_fallback` (direct fallback
  when the node path cannot open a stream), enrollment hands nodes the relay's
  LAN addresses as `relay_candidates`, and `system_env_proxy` publishes
  HTTP_PROXY/HTTPS_PROXY for new programs. Live evidence: relay `/status`
  shows `egress_ok`; LAN TCP to `10.72.229.205:7443` works; a fresh enrollment
  returned three LAN candidates; env vars are set; and a synthetic egress
  failure on active node-2 produced
  `automatic node failover from=node-2 to=node-1 reason="egress down"` with the
  client re-paired and traffic returning 200. Full `go test -race ./...`,
  `go vet ./...` and `gofmt` are green. The `Viaduct relay 7443` firewall rule
  now exists (TCP 7443, remote LocalSubnet, all profiles) and a TCP connect
  from WSL across the NAT/firewall boundary succeeded. node-16 was upgraded in
  place to the same build, kept its identity, and now reports egress; while the
  shared zrok access leg was wedged it reconnected over a LAN candidate, and
  ~5,400 client direct fallbacks kept the PC online until the access supervisor
  was restarted. Tunnel throughput through the zrok overlay measured much lower
  than direct (~0.25 vs ~5 Mbps for 1 MB). Remaining: a real remote-node
  WAN-loss drill.
- **UDP data plane + Windows TUN implemented in the working tree
  (2026-12-16, uncommitted)**: the client and agent now carry SOCKS5 UDP
  `ASSOCIATE` over per-datagram tunnel channels (drop-on-full instead of
  teardown), and `viaduct tun` embeds tun2socks/gVisor behind a Wintun adapter
  with split defaults (`0.0.0.0/1`, `128.0.0.0/1`), UDP through the tunnel and
  TCP direct on the physical adapter; the local agent can set
  `egress_interface` to avoid a UDP loop. Unit and integration tests pass
  (`go test ./...`, `go vet ./...`), including a live UDP echo through the
  tunnel and bound-dial/interface-detection checks. **Not deployed and not
  end-to-end validated**: the privileged TUN run, WebRTC on the A05 hotspot
  and the remote 2-5 km node remain open.
- **2026-12-16 — same-LAN phone egress proven; tunnel head-of-line stall
  fixed**: phone `node-22` on build `24a36d1` connected via the LAN candidate
  (`relay connected relay=192.168.180.24:7443`; relay saw
  `remote=192.168.180.107`) and, switched active, carried client traffic
  (`pairing established agent=192.168.180.107:60196`; SOCKS HTTPS 200 with
  `direct_fallbacks` unchanged). The strict `connect_policy: tunnel` test
  (direct disabled) also passed with `agent=192.168.180.107:36550` and
  `direct_fallbacks=0`; production was restored to node-1/fallback. The same
  drill found head-of-line blocking: agent and client wrote to slow sockets on
  the link-reader goroutine, so one stuck stream starved PINGs/switch replies
  and the relay dropped the link at the read deadline (`i/o timeout`, switch
  502, bursts of `node path unavailable`). Bounded per-channel queues (16) +
  writer goroutines now isolate a slow stream; regression tests prove PING is
  answered while a target/app write is blocked. `go vet`/build/full tests
  green. Phone caveat: Termux must stay awake; a phone is not a reliable
  always-on rescue node. A no-network PC still cannot be helped by any node;
  a 2-5 km node needs a physical transport. The deployed build at that time
  had no UDP/TUN datapath; the working tree now does (see the first bullet in
  this section), pending a privileged end-to-end run.
- **Windows automatic proxy is live (committed in `24a36d1`)**: the client
  listens on HTTP proxy `127.0.0.1:11091` and sets the current-user Windows
  system proxy while it runs, with a registry backup/restore and owner-PID
  stale recovery. Live checks on 2026-12-15: HTTP + HTTPS via 11091 returned
  200, PowerShell/.NET and headless Chrome used the system proxy, and tunnel
  counters advanced. Active node was local `node-1`; phone-node egress was
  later re-proven on 2026-12-16 (above). Non-proxy-aware apps bypass this
  (the optional TUN closes the UDP/WebRTC gap; see the working-tree bullet
  above), and an underlay is still required. Committed in `24a36d1`; full
  `go test -race ./...` and `go vet ./...` pass.
- **Production topology is live on this laptop**: relay + zrok public wizard
  share + zrok private share (`viaduct-relay`) + zrok local access (17445) +
  client (SOCKS5 11090, HTTP proxy 11091, dashboard 18799) + local node-1.
  Current wizard URL is
  in `run\production\zrok-public.json`; it is PINNED to
  `public:do591xskc0aa` and the script/watchdog republish under that same name,
  so previously minted links keep resolving. The dashboard and relay `/status`
  (`wizard_base_url`) always show the live one.
- **Android/Termux installs are fixed (2026-12-15):** both `viaduct` and
  `zrok2` install a `dnsproxyd` resolver before any network use, and the
  installer preflights it with `viaduct dns api-v2.zrok.io`; see the
  2026-12-15 snapshot entry. The only remaining step is an install on a real
  phone with a fresh wizard link.
- **Boot after reboot is wired and VERIFIED**: the Startup-folder
  `viaduct-production.cmd` runs `scripts\production-autostart.ps1` at logon
  (retry x12 / 30 s, `-SkipBuild`, mutex-guarded), which runs
  `scripts\production-up.ps1`. Verified by killing the entire stack and firing
  the cmd exactly as logon would: full stack back in ~52 s, tunnel data
  flowing end to end, installers served byte-perfect from the new URL.
- **README now carries real screenshots** (`docs/screenshots/`): the operator
  dashboard and the one-click wizard page (captured through the zrok
  interstitial by setting the same cookie the "Visit Share" button sets).
- The w.bat/a.sh "missing bytes" failure mode was root-caused (zrok
  interstitial) and fixed (header bypass + SHA-256 self-check in installers);
  see RUNBOOK section 0c.
- **Installer hardened after a real failed install on a slow link
  (2026-12-12)**: removed the wizard listener's 10 s WriteTimeout (it severed
  slow downloads mid-body), made every download a resumable SHA-gated retry
  loop with a size check (complete-but-corrupt files self-heal), and moved
  enrollment to step 1/5 so slow links can't fall outside the retry window.
  The full w.bat flow was executed end-to-end on this machine against a
  ~48 KB/s zrok drip: both binaries (12 MB + 104 MB) downloaded byte-exact
  with resumes, the node enrolled, started and joined the standby queue, and
  was then revoked and cleaned up. go vet + full go test pass.

---

## 0. If you are the incoming agent, read this first

You are inheriting a working system, not a blank repository. A 24-hour
endurance run may be in progress on this machine. Before anything else:

1. Read this entire document.
2. Check whether the soak is running:
   `Get-Content run\soak\20261210-232003\soak.pid; Get-Content run\soak\20261210-232003\soak.log -Tail 10`
3. If it is running, **do not** run `scripts\virtual-hardware.ps1`, do not
   rebuild, do not restart WSL, and do not stop the client or the systemd
   units. Those actions destroy the soak window.
4. Work read-only (monitor, analyze, write documentation) until the soak ends
   or the owner explicitly authorizes a reset.

Treat this document as the contract. Where it conflicts with assumption,
this document wins. Where reality conflicts with this document, reality wins:
re-verify, correct the document, and never fabricate a result.

### Copy-paste directive for the next agent

```text
You are the principal engineer taking over Viaduct at C:\Users\kkc36\viaduct.
Read HANDOFF.md in full before acting. Your mission: finish and defend the
hardware-free validation of Viaduct under the constraints no money, no
hardware, no VPS, no campus access. Preserve the real Linux/arm64 agent path
(qemu-user binfmt + systemd), never replace it with a mock, and never claim a
result you did not reproduce. A 24-hour soak may be running: do not disturb
the stack until it completes. Your definition of done is in HANDOFF.md section
3: green virtual-hardware evidence, green Go tests, a clean 24h soak with
byte-exact probes, honest documentation of limits, and no overclaiming.
Operate with extreme rigor, verify every assertion, and keep all evidence
reproducible by one command.
```

---

## 1. Mission

Viaduct is a personal, censorship-resistant tunnel:

```text
browser / curl
   -> SOCKS5 (Windows client)
   -> mTLS relay
   -> end-to-end encrypted session
   -> agent (Linux/arm64, systemd-managed, on the egress side)
   -> target (the "internet", represented here by a deterministic origin)
```

The owner has **no money, no hardware, no VPS, no Raspberry Pi, and no campus
network access**. The objective is to prove the deployment works anyway, using
emulation and algorithmic verification, and to leave a reproducible evidence
trail that a skeptical reviewer can rerun.

The goal is not a demo. The goal is operational proof:

- The agent is the real `linux/arm64` binary, not a stub.
- It runs under the shipped systemd unit and survives kill, outage, and reboot.
- Traffic survives latency, jitter, loss, and a bandwidth cap intact.
- A real browser renders through SOCKS5.
- The link stays healthy for 24 hours with byte-exact probes.
- The project's automated tests cover the failure modes that emulation cannot
  reproduce deterministically.

---

## 2. Prime directives

1. **No spending, no hardware, no external dependency.** No VPS, no Pi, no
   campus Wi-Fi, no paid CI, no cloud account, no new physical device.
2. **Truth over green checkmarks.** A skipped assertion is a skip, not a pass.
   Evidence must state what was and was not proven.
3. **The real artifact stays real.** The agent under test must remain the
   cross-compiled `linux/arm64` binary executed via qemu-user binfmt and
   supervised by `deploy/systemd/viaduct-agent.service`. Do not swap in an
   amd64 binary and call it ARM64.
4. **One-command reproducibility.** `scripts\virtual-hardware.ps1` must remain
   the single entry point that rebuilds, provisions, exercises, and writes the
   evidence report.
5. **Preserve working state.** Do not restart or rebuild while endurance
   evidence is being collected.
6. **Maximum reasoning, minimum moving parts.** Prefer the standard library,
   built-in Windows tools, WSL, and shell probes. Every added dependency is a
   new failure mode.
7. **Security hygiene.** Generated keys, tokens, and client configs live under
   `run/`. Never commit them, print them, or paste them into evidence.
8. **No commits unless the owner asks.** Make changes, verify, and report; only
   commit on explicit instruction.

---

## 3. Definition of Done

| # | Criterion | Required evidence | Status |
| --- | --- | --- | --- |
| 1 | Shipped agent unit unchanged and used | unit SHA-256 host == guest; MainPID runs through qemu | PASS 2026-12-10 |
| 2 | Real `linux/arm64` provenance | `file` says ARM aarch64; ELF `e_machine=0xb7`; qemu binfmt enabled | PASS |
| 3 | Systemd supervision and reboot survival | SIGKILL -> new PID; full `wsl --terminate` -> all units active, new PID, tunnel restored | PASS |
| 4 | Windows -> WSL relay reachable | HTTP 200 on relay health + TCP 17443 from Windows | PASS |
| 5 | Pairing and SOCKS5 bring-up | relay `paired=true`, agent `session_active=true`, dashboard up | PASS |
| 6 | Byte-exact bulk transfer under impairment | 8 MiB SHA-256 match through WAN (45 ms / 10 ms jitter / 1% loss / 4 MiB/s) | PASS |
| 7 | Remote DNS at egress | SOCKS5 hostname request for `origin.test` resolves and returns `origin ok` | PASS |
| 8 | Upload round trip | 4 MiB echo SHA-256 match | PASS |
| 9 | Concurrency | 24 x 256 KiB channels byte-exact | PASS |
| 10 | Browser rendering | headless Edge DOM contains `VIADUCT ORIGIN`; screenshot > 8 KiB | PASS |
| 11 | WAN outage recovery | stop/start WAN unit; tunnel recovers; 1 MiB byte-exact | PASS |
| 12 | Relay restart recovery | relay uptime resets; tunnel recovers; 1 MiB byte-exact | PASS |
| 13 | Client restart recovery | new client reconnects with no manual state; 1 MiB byte-exact | PASS |
| 14 | Full WSL reboot | all four units enabled/active, keeper restarted, 1 MiB byte-exact | PASS |
| 15 | Go correctness | `go vet ./...` clean; `go test ./...` pass | PASS |
| 16 | Algorithmic fault coverage | 12 schedules x 5 steps seeded fault run pass | PASS |
| 17 | 24 h endurance | ~1440 one-minute probes, every probe byte-exact and fully paired | IN PROGRESS |
| 18 | Honest documentation | STATUS/README/RUNBOOK + this file updated; public-internet skip explicit | PENDING |
| 19 | Fast path sanity | core data path is `io.Copy`; optional direct-path throughput measurement | PENDING (optional) |
| 20 | Clean tree | no stray artifacts; `/evidence/` ignored; no secrets staged | PARTIAL (`/evidence/` added) |

**The project is complete only when items 17 and 18 are true.** Item 17 cannot
be shortened: endurance is the one property that cannot be simulated.

---

## 4. Current snapshot (what exists right now)

### 2026-12-15 — Android node self-recovers after a Wi-Fi drop

- **Symptom:** `node-22` stayed `offline — last seen 11m ago` after the phone's
  Wi-Fi returned. The relay log showed the 11:37→11:42 host freeze/DNS outage
  recovered for local nodes; `node-22` never re-registered and sent no
  node-ping reports, so its Termux agent/supervisor was not running.
- **Fixes (`internal/nodewizard/wizard.go`):** Termux shell profiles now carry
  an idempotent interactive-only hook (`$PREFIX/etc/profile.d/viaduct-node.sh`,
  `~/.profile`, `~/.bashrc`, `~/.bash_profile` if present) that runs
  `start-node.sh`, so reopening Termux restarts a killed node; `start-node.sh`
  gained a `node.pid` fallback and detaches stdin; `run-node.sh` polls
  `127.0.0.1:18082/stats` and recycles `zrok2 access private` after ~90 s
  without `"connected":true` (and the agent after ~5 min); `run-zrok.sh` treats
  signal exits (`RC >= 128`) as deliberate so watchdog restarts never wipe the
  zrok environment.
- **Verified:** new `TestAndroidInstallerSurvivesTermuxKill`; full
  `go test -race ./...`, `go vet ./...`, `gofmt` clean; inner generated scripts
  pass `bash -n`. Production rebuilt + redeployed (`fd34c64-dirty`): public URL
  unchanged, live `/a.sh` shows the new markers, manifest android hash
  `28c3f121…` (zrok2 unchanged), SOCKS HTTPS 200, `node-1` active /
  `node-16` standby.
- **Owner action:** re-run the same Termux install command from the wizard
  link; identity reuse keeps `node-22`, only the ~9 MB viaduct binary is
  re-downloaded.

### 2026-12-15 — Android Go resolver fixed: dnsproxyd client + installer preflight

- **Root cause:** both `viaduct` and `zrok2` are built `CGO_ENABLED=0`. Go
  prefers the cgo resolver on Android but has none, so it falls back to
  `/etc/resolv.conf`; Android has no such file and Go's default nameserver is
  loopback, so every pure-Go lookup failed with
  `lookup api-v2.zrok.io on [::1]:53: ... connection refused` while `curl`
  (Bionic) worked. This killed `zrok2 enable/access` and the installer exactly
  at the network steps.
- **Fix:** new `internal/androiddns` (adapted from Tailscale v1.106.6,
  BSD-3-Clause; LICENSE included) installs before any other network use in
  both binaries. It prefers Android's per-network `dnsproxyd` resolver (VPN,
  Private DNS and Wi-Fi DNS honored; Android 9 `getaddrinfo` fallback) and
  falls back to the Termux `$PREFIX/etc/resolv.conf` nameservers when netd is
  unavailable. Non-Linux builds are a no-op stub.
- **Diagnostic:** `viaduct dns [-json] HOST...` prints the active resolver and
  lookup results; `viaduct` logs the active source to stderr. The installer's
  step [3/5] runs `./viaduct dns api-v2.zrok.io` after the viaduct preflight
  and aborts with an actionable error if the Go resolver still cannot reach
  the zrok API; old binaries get a "skipped" note instead of a hard failure.
- **zrok2:** `scripts/zrok2-main.go.txt` imports/installs the same package and
  logs the source; `build-zrok2.ps1` copies it into the pinned zrok2 v0.59.0
  source and rebuilds. New `zrok2-linux-arm64` (106,496,294 B) and
  `viaduct-android-arm64` (9,306,406 B) are PIE AArch64, CGO off, and contain
  `dnsproxyd`. Served manifest hashes changed, so installed phones re-download
  zrok2 once (~106 MB).
- **Install watchdog:** `diagBurst` raised to 8 so the DNS preflight's
  diagnostics survive the installer's diag throttling.
- **Verification:** 14/14 `internal/androiddns` tests pass in WSL Linux (unix
  sockets; cross-compiled test binary); full `go test ./...`, `go vet`,
  `gofmt` green; the served `/a.sh` was fetched from the public URL and
  contains the preflight; the production manifest serves the new sizes/hashes;
  a Linux `viaduct dns api-v2.zrok.io` resolves via the system resolver.
- **Production:** `production-up.ps1` now retries the public-share publish
  (the zrok controller occasionally EOFs the first ziti auth) and holds the
  shares-watchdog mutex during bring-up so the scheduled pass cannot start
  duplicate shares/relays. The stack was brought back up and verified: health
  `ok`, node stats 200, one of each process and share.
- **Still owner-only:** rerun the installer on the phone with a fresh link
  (`…/wizard?t=…`); no device was attached here.

### 2026-12-13 — friend's enroll 403 root-caused: node pool full + a state-merge bug

- **The 403:** `/enroll` returns 403 for every enroll error; the node pool
  was FULL (max_nodes=12, node-1..node-12 allocated; revocation does not
  recycle the counter). Raised to 40 (relay.json + production-up.ps1).
- **Installer diagnostics:** the Windows/shell enroll steps now print the
  SERVER'S REASON on failure (refetch without -f), retry once after 5 s, and
  delete a partial node.json so a rerun cannot "reuse" a corrupt enrollment.
- **Critical state bug fixed (`enroll.load()`):** json.Unmarshal MERGES into
  the target — fields absent from the file (omitempty drops an emptied
  `nodes` slice after another process revokes a node) kept their stale
  in-process values, so a revoked node RESURRECTED in the relay's memory and
  was even written back into the file by the next save. load() now decodes
  into a fresh store and assigns. Repro test:
  `TestLiveReloadAfterExternalRevoke`.
- **Local zrok access watchdog:** the production access forwarder (17445)
  died mid-session and node-1 went dark — the same failure mode as friends'
  installs. production-up.ps1 now owns the access via run-access.bat (one
  hidden window: idles while 17445 listens, restarts the access when it
  dies); started live on this machine.
- **Verified live:** friend's device enrolled successfully as node-14
  (shared link 2/20); node-13 (my capacity test) revoked and gone; node-1
  active, paired, session active, tunnel ok through SOCKS5; public URL
  unchanged. The friend must RE-DOWNLOAD w.bat from the link (the old copy
  lacks the stale-window kill + watchdog) — reinstall is safe by design.

### 2026-12-12 later — "friend online but node shows offline" root-caused and hardened

- **Diagnosis:** relay + zrok logs prove the friend's node never reaches the
  relay (zero inbound knocks in a 90 s watch; a healthy node retries every
  ≤30 s). Cause: the node loop survives while the zrok access forwarder
  (`run-zrok.bat`, a separate minimized window) is gone — the node then dials
  a dead local port forever. The agent binary retries internally and never
  exits, so nothing revived the dead leg.
- **Fixes (commit b02673a):** Windows `run-node.bat` is now a supervisor that
  revives BOTH legs every 5 s (node loop split into `run-viaduct.bat`);
  shell/Termux `run-node.sh` gained a 10 s watchdog for `run-zrok.sh`;
  relay logs TLS/auth failures at INFO with reasons; `TestInstallerScriptsSelfHeal`
  pins the contract. Redeployed; live `w.bat` verified to carry the watchdog.
- **Recovery for already-installed devices:** reboot + log in (the
  `ViaductNode` scheduled task starts the supervisor), or double-click
  `run-zrok.bat` in `%LOCALAPPDATA%\ViaductNode` — the running node connects
  within ~30 s.

### 2026-12-12 — node registry shows every enrolled device with its state

- **User-visible change:** the dashboard's Egress-nodes table and the public
  wizard `/q` page now list EVERY enrolled device — active, standby, and
  offline — not only the ones currently connected. Friends' devices that
  installed via the shared link but are not running right now appear with a
  grey `offline` badge and "waiting for device" instead of being invisible.
- **Implementation:** relay `snapshot()` merges the enrollment registry into
  `/status` `nodes` (live rows first: active, standbys, then offline rows;
  dedup by node id; revoked entries and empty node ids skipped). Shared
  tokens now emit one `List()` row per enrolled device (token-level row kept
  for `knownToken`/`findEntry`/CLI compatibility; device rows carry an empty
  Token so the CLI prints "used by node-X"). `nodeStateFunc` reports
  "offline" for enrolled-but-disconnected nodes on `/q`.
- **Verified live:** `/status` shows node-1 active + node-2, node-6…node-12
  offline (8 enrolled friend devices, shared link at 9/20 uses);
  `/api/status` passes all 9 rows to the dashboard; dashboard HTML carries
  the offline badge; tunnel `ok` through SOCKS5; public wizard URL
  (`https://do591xskc0aa.shares.zrok.io`) unchanged — the zrok share/access
  processes were NOT restarted, only relay/client/node-1 (surgical redeploy,
  `scripts/production-up.ps1` full rerun would have minted a new URL).
- **Tests:** `TestEnrolledNodesVisibleWhenOffline` pins the contract
  (enrolled-visible-offline, one live row when connected, revoke removes);
  four stale `len(s.Nodes)` assertions updated to the merged semantics;
  `go vet` clean, all 20 packages pass.

### 2026-12-12 morning — download integrity + auto-heal + dashboard link

- **Root cause of the "missing bytes" w.bat found: zrok's once-per-visitor
  interstitial.** Browser-like requests to a free public share receive a
  17,088-byte warning page ("You are about to visit a zrok share…"); only
  requests carrying the `skip_zrok_interstitial` header bypass it, and the
  page cannot be disabled on the hosted service without a paid account.
  Fixes shipped: the wizard's Windows auto-download now uses `fetch()` with
  the skip header (plain link as fallback), and every `curl` in `w.bat` /
  `a.sh` sends it. Verified through the public URL: browser-UA + header →
  real 3,172-byte installer; without the header → interstitial (expected).
- **Downloads are now integrity-checked end to end**: the relay renders each
  binary's SHA-256 into the install scripts (`certutil` on Windows,
  `sha256sum -c` on POSIX; corrupt zrok leg falls back to the direct relay
  address); script responses carry explicit `Content-Length` +
  `Content-Disposition: attachment`, and the served length matches byte for
  byte. Embedded hashes verified against the on-disk binaries.
- **Reboot self-heal installed**: `viaduct-production.cmd` in the user's
  Startup folder runs `production-up.ps1` (now single-instance mutex-guarded,
  `share public --open`) at every logon, so the relay, both zrok shares,
  client and node come back automatically and the wizard URL is re-created.
  The scheduled-task route needs admin on this machine; the Startup folder
  does not. The wizard URL is still ephemeral by platform design (no
  `reserve` in zrok2) — documented honestly in RUNBOOK §0c.
- **Dashboard shows the current wizard address**: relay `/status` now carries
  `wizard_base_url`, passed through the client to the dashboard's Egress-nodes
  panel with a copy button — the single source of truth for "what link do I
  send now" after any restart.
- Current public wizard share after the restarts:
  `https://mg9w1x5jmh8d.shares.zrok.io` (token unchanged:
  `p8JDjHNQOXlygUFM3Wi4U37K4atVORJM`, shared 18 slots). Tests green: vet,
  gofmt, relay/status/client/enroll packages; full suite re-run before push.

### 2026-12-12 early morning — §16 finishing pass after the interrupted soak

- **Fresh full harness proof: `PASS - 14 passed, 0 skipped, 0 failed (of 14
  checks)`** — `evidence\VIRTUAL_HARDWARE-20261212-010258.md`, artifacts in
  `run\vhw\20261212-010258\`. Notably **public HTTPS through the tunnel was a
  genuine PASS (200 via example.com through SOCKS5)** — WSL internet egress
  works again, so the formerly-skipped check ran for real with the corrected
  SKIP semantics (a skip now counts as SKIP; this run had none). All
  correctness and recovery checks green: 8 MiB, remote DNS, 4 MiB echo,
  24 channels, browser (DOM + 13,818-byte screenshot), SIGKILL, WAN outage,
  relay restart, client restart, full WSL reboot. The vhw stack was left
  running by the harness (disjoint from production ports).
- **Soak closed out as interrupted** (see the evening entry): 648 samples,
  647 ok, memory trend healthy (client RSS flat-to-down; agent sub-MB
  drift). STATUS.md now records the honest outcome and the clean-24 h
  rerun path (`scripts\soak.ps1 -Hours 24 -IntervalSec 60` with the host
  kept awake and no app restarts).
- Go verification at close: `go vet ./...` clean; `go test ./...` all 19
  packages pass; `gofmt -l` clean outside the git-ignored vendored zrok
  source.

### 2026-12-11 evening — soak interrupted; production restored on a NEW public URL

- **Soak FAILED to complete — no valid 24 h endurance claim.** The desktop
  app restarted at ~17:25Z and killed the soak client and WSL keeper; the
  last sample is 17:24:52Z. Final CSV: 648 samples, 647 ok, 1 known failure
  (2026-12-10T22:30:57Z curl=28). Earlier host-sleep gaps (263 min at
  22:59Z, 116 min at 07:49Z, plus 5–7 min blips) already disqualified a
  continuous-24 h reading; the final kill makes it official. Total probing
  ≈10.8 h spread over a 21 h wall-clock window. The hung soak launcher was
  killed; `soak-summary.md` was never written. Per §13, do not splice this
  into a 24 h claim: either rerun a clean 24 h soak (keep the host awake and
  do not restart the app) or document endurance as partial.
- **The same app restart took down the whole production stack** (relay,
  client, node, both zrok processes; public share 502). Restored the same
  evening via `production-up.ps1` + manual completion (relay + shares came
  up from the surviving script instance; client, node zrok access, and
  node-1 agent restarted manually; all verified paired/active/session).
- **The public wizard URL CHANGED** (the old share was ephemeral):
  now `https://udz455kzds88.shares.zrok.io`. Enrollment tokens survived
  (tokens.json), so the shared link is the same token at the new domain.
  `zrok-public.json` was stale (hyq325xnxe7b from a killed run) and was
  corrected to the live URL. Old links sent to friends are dead — re-send.
- **Lesson / hardening idea:** ephemeral zrok shares die with any restart.
  Reserve the public share (`zrok2 reserve public`) or install the production
  stack as a logon scheduled task so a reboot/app restart self-heals and the
  URL stays stable. Not yet done.

### 2026-12-11 late afternoon — shared one-click wizard links (LATEST)

- **One link now enrolls many devices.** `internal/enroll` gained shared
  tokens (`MaxUses`/`Uses`/per-device `Nodes`); `viaduct enroll -shared
  -uses N` mints a single link; every device that opens it gets its own node
  id, leaf cert and token, until the device cap (`-uses`, default 25) or the
  relay `max_nodes` is hit. Revoking a node id removes only that device;
  revoking the link token cuts it and all nodes it enrolled. Single-use
  links unchanged.
- **Wizard page is now genuinely one-click per platform**: the page detects
  the platform from the user agent and shows only it as the primary action
  (Windows opens with an automatic `w.bat` download; Android one copy-paste
  Termux command with wake-lock; Linux one shell line). Shared-link pages
  show `X of Y device slots left`; exhausted links say so. **Security fix**:
  the public `/q` view no longer leaks raw enrollment tokens (sanitized
  node ids/states only).
- **Verified live through the public zrok URL**: shared link minted
  (`-shared -uses 20`); two `/enroll` calls → node-3 and node-4 with distinct
  credentials, counter `shared 2/20 devices`; a node enrolled from the shared
  link connected via the zrok access and queued standby; killing the active
  node promoted the shared-link node to active with the client staying
  paired. Production stack restored to node-1 active afterwards.
- Full Go suite green after the change (vet clean, gofmt clean outside
  git-ignored run/zrok-build, all packages pass; new tests in
  `internal/enroll/enroll_test.go`: multi-device enrollment, exhaustion,
  per-node revoke, node-cap interaction, single-use regression).

### 2026-12-11 afternoon — production deployment on zrok

- **Production stack is UP and PROVEN end-to-end** (see RUNBOOK §0d):
  - `run\production\` fixture; relay data 127.0.0.1:7443, health/wizard
    127.0.0.1:18083; client 11090/18799; node zrok dial 17445.
  - zrok public wizard share: `https://ehhgq9it3hx7.shares.zrok.io`
    (URL also in `run\production\zrok-public.json`; changes if the share is
    recreated — re-mint links after).
  - zrok private share `viaduct-relay` resumed (tcpTunnel → 7443); nodes
    connect account-free via their local `zrok2 access private`.
  - 3 wizard links minted; token #1 used by sim node-1, #2 by sim node-2,
    #3 UNUSED (revoke or use as needed) — links are secrets, do not commit.
  - Live proof on 2026-12-11: enroll over the real public URL; node-1 joined
    ACTIVE with full NodeInfo (hostname/os/arch/ips); node-2 queued standby;
    HTTPS 200 through client → relay → zrok → node; dashboard one-click
    switch promoted node-2; killing active node-2 auto-failed-over to
    node-1 with client reconnects:0; soak untouched (509/510 ok, latest 63 ms).
  - Dashboard (http://127.0.0.1:18799) now has the Egress-nodes panel:
    Switch node button, per-row Make active, state chips, queue positions.
- **zrok2 static builds** (CGO-free, patched sqlite shim) in
  `run\zrok-build\` and served from the wizard `bin_dir`:
  `zrok2-linux-arm64` (runs on stock Termux AND under WSL qemu — verified),
  `zrok2-linux-amd64`, `zrok2-windows-amd64.exe`. Source with the two-file
  sqlite patch: `run\zrok-build\_zrok2-src` (git-ignored; `_` prefix keeps
  it out of `go build ./...`).
- **Wiring fixes this turn**: relay + `enroll` CLI now pass
  `zrok_share`/`zrok_dial` into the enroll service; `node-init` points the
  agent at the zrok dial when configured; install scripts (a.sh/w.bat) run a
  zrok access loop next to the agent, with direct-relay fallback for 32-bit
  ARM; the scripts leak the share token ONLY to requests carrying a known
  wizard token; `scripts/production-up.ps1` is the one-command bring-up
  (PS 5.1 lessons baked in: no-BOM JSON writes — `Set-Content -Encoding
  UTF8` BOMs break Go's JSON decoder; `curl.exe` instead of
  `Invoke-WebRequest` — IWR hangs past `-TimeoutSec` on slow-drip bodies;
  private-share start retries because the zrok controller sometimes times
  out on first auth; stale-killer matches only this deployment's processes).
- **Node switch feature** (from earlier today, all in this uncommitted tree):
  TControl switch op, `repairPairing()` failover fix (live clients re-pair
  after failover — relay tests prove it), dashboard switch API + UI,
  client-side switch request without deadlocks.
- **Soak status**: still running, 509/510 samples ok (the 1 known failure
  2026-12-10T22:30:57Z), latest latency 63 ms; ends 2026-12-11T20:20:04Z.
  Section 16 finishing work still pending for tonight.
- Simulated friend nodes still running (node-1 active) under
  `run\production\node-sim*`; the production client is running on 18799.
  To stop the production stack: close the client and kill the
  viaduct/zrok2 processes whose command lines mention `run\production` or
  `viaduct-relay`.

- **Virtual-hardware evidence:** `evidence\VIRTUAL_HARDWARE-20261210-230608.md`
  - `PASS - 14 passed, 0 skipped, 0 failed (of 14 checks)`

  - Artifacts: `run\vhw\20261210-230608\`
  - Browser screenshot: `run\vhw\20261210-230608\browser-screenshot.png` (13,818 bytes)
  - 8 MiB hash verified; 24 channels verified; SIGKILL, WAN outage, relay
    restart, client restart, and full reboot all recovered.
- **Older evidence for history:** `VIRTUAL_HARDWARE-20261210-224728.md`
  (13/14, browser stdout lock race), `-223755.md` (pattern/browser bugs),
  `-213009.md` (WSL idle shutdown), `-212727.md` (PowerShell stderr abort).
  These document why the current design choices exist. Keep them.
- **Go verification (this session):**
  - `go vet ./...`: clean.
  - `go test ./...`: pass; `integration` 92.214 s, all packages green.
  - `VIADUCT_FAULT_SCHEDULES=12 VIADUCT_FAULT_STEPS=5 go test ./integration -run TestSeededFaultSchedules`:
    pass in 149.049 s.
- **Soak (running):**
  - Directory: `run\soak\20261210-232003\`
  - Launcher/script PID: `29508` (see `soak.pid`)
  - Started 2026-12-10T20:20:04Z, 24 h, 60 s interval, 256 KiB SHA-256 probe.
  - First samples healthy: 137 ms, 101 ms; connected + paired + agent active.
  - Outputs: `soak.csv`, `soak.log`, `soak-summary.md` (at completion).
- **Live processes:**
  - Windows client: `viaduct-windows-amd64` (started 23:08 local).
  - WSL units: `viaduct-agent`, `viaduct-vhw-relay`, `viaduct-vhw-origin`,
    `viaduct-vhw-wan` all active.
  - WSL keeper: `wsl.exe -d Ubuntu -u root -e sleep 2147483647`.
- **Git:** branch `main`, base commit `21e7bc72701d`, everything uncommitted.
  `git status` shows modified core/docs/tests plus new `internal/wan`,
  `cmd/viaduct-wan`, harness/soak scripts, and fault tests. `/evidence/` is now
  ignored; `/run/` was already ignored. An empty stray `wsl` file at repo root
  was deleted.
- **Known honesty caveat (FIXED 2026-12-10):** the harness's HTTPS check used
  to emit PASS even when WSL cannot reach the public internet, because it
  returned early after logging "skipping the remote HTTPS assertion". The
  harness now emits `SKIP` explicitly (edit applied to
  `scripts/virtual-hardware.ps1`; the evidence report must be regenerated
  after the soak to reflect it). Do not claim public-internet egress from
  the current WSL environment.

- **Plan A - borrowed Android phone (brought up 2026-12-11, live):** the zrok
  rendezvous stack is running alongside the soak on disjoint ports. One-time
  share reservation `viaduct-relay` exists on the owner's zrok account
  (created via `zrok2 create share --backend-mode tcpTunnel --open`); token
  stored in `run\plan-a-phone\share-token.txt` (git-ignored). Running
  processes: `zrok2 share private --share-token viaduct-relay --headless
  127.0.0.1:7443` (PID see logs), `dist\viaduct-windows-amd64.exe relay`
  (health `127.0.0.1:18083/status`), and the plan-a client (SOCKS5
  `127.0.0.1:11081`, dashboard `127.0.0.1:18788`); logs under
  `run\plan-a-phone\logs\20261211-004242\`. **Rendezvous leg proven
  end-to-end:** a temporary `zrok2 access private viaduct-relay --bind
  127.0.0.1:17445 --headless` on this laptop reached the relay's mTLS
  listener through the zrok cloud and completed a TLS 1.3 handshake returning
  `CN=relay.viaduct.internal` (Viaduct Private CA); zrok logged
  `ACCEPT viaduct-relay`; the temp access was then stopped. The phone package
  (`run\plan-a-phone\phone-package\`: PHONE-STEPS.txt, install-agent.sh,
  agent PKI, `viaduct-linux-arm64`, zrok2 arm64) is ready to copy to the
  phone. zrok v2 CLI facts (D13 addendum): v2 ships as `zrok2.exe`; resume a
  reservation with `share private --share-token <tok> --headless <target>`
  (no `--backend-mode` when resuming - it errors); consume with `access
  private <tok> --bind <addr> --headless`. `paired=false` is expected until
  the phone joins. Do not run `plan-a-phone.ps1` casually: it regenerates the
  PKI and invalidates an already-deployed phone package. **Plan A local
  processes were stopped 2026-12-11 ~09:21 local** (relay + plan-a client)
  when the owner pivoted to the node-wizard path; the zrok reservation
  `viaduct-relay` still exists server-side and remains the intended public
  front for the relay's wizard UI. Plan A stays documented as the proven
  rendezvous leg (zrok cloud -> relay mTLS handshake verified).

- **Node wizard (built 2026-12-11, live-verified):** one-click enrollment of
  egress nodes on friends' devices — the replacement for Plan A's
  manual phone package. New code: `internal/enroll` (single-use tokens,
  per-node certs, 10-minute retry idempotence, hot-reloading JSON store),
  `internal/nodewizard` (routes `/wizard`, `/enroll`, `/a.sh`, `/w.bat`,
  `/bin/`, `/q` on the relay health listener; distinct from the untouched
  `internal/wizard` init wizard), queue + failover in `internal/relay`
  (enrolled agents queue FIFO as standbys; active node death promotes
  standby[0] and notifies the client; same-node reconnect reclaims its slot;
  legacy anonymous agents keep newest-connection-wins; node-id clients are
  rejected), `cmd/viaduct node-init|enroll` (node-init `-stats` overrides the
  stats port), and `scripts/build-node-bins.ps1` (android-arm64, linux-amd64,
  linux-arm, windows-amd64 into the wizard `bin_dir`). Live smoke in
  `run/wizard-smoke/`: enrollment, retry idempotence, CLI-minted tokens
  picked up by the running relay (mtime reload), node-2 active + node-3
  standby(1), kill node-2 -> node-3 promoted to active in seconds, `-stats`
  override honored. `gofmt`/`go vet` clean; full `go test ./...` passes.
  Docs: RUNBOOK §0c, README section. Not yet deployed for real: the relay
  needs an `enroll` config section, a public HTTPS `base_url` (zrok), and a
  populated `bin_dir`.

---

## 5. Context: why this architecture, and what it can and cannot prove

The owner cannot deploy a real agent on a campus network. The only honest way
to exercise the deployment is to make this machine behave like the two halves
of the topology:

- **Egress side (WSL VM):** real Ubuntu 26.04 userspace, real systemd, real
  Linux process supervision, and a real ARM64 binary executed through
  qemu-user binfmt. This is not full-system ARM emulation, but it is the actual
  ARM64 Go binary, the actual ELF loader path, and the actual shipped unit.
- **Client side (Windows host):** the actual Windows amd64 client binary, the
  actual SOCKS5 listener, the actual dashboard, and a real Chromium browser.
- **Distance and damage (test-only proxy):** a WAN emulator imposes 45 ms
  latency, 10 ms jitter, 1% loss, and 4 MiB/s per direction so correctness and
  recovery are tested under adversity rather than on loopback.
- **Destination (deterministic origin):** a local HTTP server that emits a
  known byte pattern, so every transfer can be verified by SHA-256 instead of
  by "it looked fine".

What this proves:

- The ARM64 agent binary executes and speaks the real protocol.
- The shipped systemd unit supervises the real binary.
- The tunnel tolerates latency/loss/bandwidth limits and recovers from abrupt
  termination, link outage, relay restart, client restart, and VM reboot.
- Browser traffic flows through SOCKS5 end to end.

What this cannot prove:

- That a specific campus Wi-Fi network permits the connection.
- That a specific Raspberry Pi or VPS performs identically.
- Real public-internet throughput from inside this WSL VM (currently blocked).
- That the physical hardware survives thermal/power events.

These limits must appear in the final documentation. Do not erase them.

---

## 6. Architecture and data flow

```text
+--------------------------- Windows host ----------------------------+
|  curl / Edge (headless or interactive)                              |
|        | SOCKS5 127.0.0.1:11080                                     |
|  viaduct client (real windows-amd64 binary)                         |
|        | mTLS to relay (token-authenticated)                         |
+--------|-------------------------------------------------------------+
         |  Windows -> WSL localhost forwarding (works)
+--------v---------------- WSL2 Ubuntu 26.04, systemd -----------------+
|  viaduct-vhw-relay.service  127.0.0.1:17443  /health 18081          |
|        ^                    pairing: agent <-> client                |
|        |                    E2E AES-256-GCM session                  |
|  viaduct-vhw-wan.service    127.0.0.1:17444 -> 17443                 |
|        45 ms latency, 10 ms jitter, 1% loss, 4 MiB/s                 |
|        ^                                                             |
|  viaduct-agent.service (User=viaduct, shipped unit, unchanged)       |
|        ExecStart=/usr/local/bin/viaduct agent -config ...            |
|        /usr/local/bin/viaduct = real linux/arm64 ELF under qemu      |
|        stats 127.0.0.1:18082                                        |
|        | dials targets at the egress                                 |
|  viaduct-vhw-origin.service  127.0.0.1:19000                         |
|        / (HTML), /healthz, /bytes?n=, /echo, /slow?ms=              |
+----------------------------------------------------------------------+

Dashboard: client 127.0.0.1:18787 (/, /healthz, /api/status)
```

Important direction fact: **WSL to Windows listeners is blocked on this host;
Windows to WSL localhost forwarding works.** That is why the client lives on
Windows and every server-side component lives in WSL. Do not invert this
topology without proving connectivity first.

Security properties already implemented and tested elsewhere in the repo:

- Mutual TLS with a private CA; relay verifies agent and client certificates.
- Role-specific tokens (`agent_token`, `client_token`) with challenge replay
  protection.
- End-to-end AES-256-GCM between client and agent; the relay forwards
  ciphertext and never holds the E2E key.
- Status endpoints expose counters and state, never key material.

---

## 7. Tech stack

| Layer | Choice | Notes |
| --- | --- | --- |
| Language | Go 1.27.5 installed; `go.mod` declares 1.24 | Standard library only; no third-party Go modules |
| Binaries | `cmd/viaduct` (relay/agent/client roles), `cmd/viaduct-origin`, `cmd/viaduct-wan` | One binary for the three roles |
| TLS / crypto | Go standard library | Custom init generates PKI, tokens, E2E key |
| Agent OS | Ubuntu 26.04 LTS in WSL2, systemd | `systemd=true` in `/etc/wsl.conf` |
| Agent execution | qemu-user aarch64 via binfmt_misc | qemu-aarch64 10.2.1; static Go ARM64 binary |
| Supervision | systemd | Shipped `deploy/systemd/viaduct-agent.service` |
| Client OS | Windows 10/11 | Real `viaduct-windows-amd64.exe` |
| Automation | Windows PowerShell 5.1 | No modules; native `wsl.exe`, `curl.exe` |
| Browser | Edge 158.0.4370.61 | Headless Chromium; Chrome also accepted |
| Verification | curl.exe, SHA-256, PowerShell jobs, Go tests/fuzz | Every byte pattern is deterministic |
| Optional | Rust | Allowed by the owner, but unnecessary; do not introduce it |

No Docker is required or trusted for the final proof. Docker ARM64 binfmt on
this machine works briefly and then fails with `exec format error`; it was
rejected. WSL + qemu-user is the proven path.

---

## 8. Proven decisions and rejected alternatives

| ID | Decision | Why it is proven | Rejected alternative |
| --- | --- | --- | --- |
| D1 | Run the ARM64 agent under WSL + qemu-user binfmt | ELF `e_machine=0xb7`, binfmt `enabled`, MainPID runs through qemu, unit SHA matches shipped unit | Docker `--platform linux/arm64` (fails after seconds); full-system QEMU (slow, no benefit here) |
| D2 | Keep the shipped agent unit byte-identical | Harness compares SHA-256 host vs guest; real systemd supervision | Hand-written test unit (would not prove the shipping artifact) |
| D3 | Client on Windows, servers in WSL | Windows -> WSL localhost forwarding works; WSL -> Windows is blocked | Servers on Windows / client in WSL (connectivity direction fails) |
| D4 | Deterministic origin instead of the public internet | Every transfer is SHA-256 verifiable; no external dependency | Real website (non-deterministic, network-dependent, currently unreachable from WSL) |
| D5 | Separate WAN emulator process in front of the relay | Independently stop/start to simulate Wi-Fi loss; bounded bandwidth/latency/loss reproducible | Linux `tc netem` inside WSL (fragile under WSL, needs privileges); no impairment (weak proof) |
| D6 | One `viaduct init` fixture, then edit only agent relay to the WAN port | Single root of trust; client and agent share tokens/keys; minimal harness mutation | Separate PKIs (more moving parts, no added proof) |
| D7 | Keep a persistent WSL session (keeper) | WSL shuts the VM down shortly after the last `wsl.exe` session; services die and probes fail with SOCKS reply 1 | Rely on systemd alone (insufficient); polling from the harness (still gaps) |
| D8 | Force 45 ms / 10 ms / 1% / 4 MiB/s in the validation path | Correctness and recovery proven under adversity; the design ceiling is visible | Loopback-only testing (hides queueing/recovery bugs) |
| D9 | PowerShell 5.1 harness with native tools | No install cost, no modules, reproducible on this machine | Python/Go harness (needs extra runtime); Bash-only (cannot drive Edge/Windows client) |
| D10 | Hash-based evidence plus a Markdown report | Reviewer can rerun and diff; exact hashes and PIDs are recorded | Screenshots/logs alone (ambiguous, easy to overclaim) |
| D11 | Algorithmic tests for failure schedules and backoff | Deterministic seeds; complements destructive emulation | Manual testing only (not repeatable) |
| D12 | Go only; Rust allowed but not adopted | Core is complete and tested; adding a language increases risk with no proof benefit | Rewriting components in Rust (no requirement) |
| D13 | zrok (free SaaS) reserved private `tcpTunnel` share is the no-money rendezvous for Path 1; relay binds loopback; no firewall, no DNS name, no VPN app on the phone | Chosen by the owner (prior agreement, recorded 2026-12-11); free tier allows 50 reserved shares, no card; outbound-only from campus; E2E key model unchanged | Rented VPS (costs money); Tailscale (extra VPN app on the borrowed phone) |
| D14 | Node wizard: one-click enrolled nodes on friends' devices, FIFO standby queue with automatic promotion (no preemption), per-node tokens/certs, individual revocation | Chosen by the owner (2026-12-11) after Plan A's manual phone package; zero agent-side changes (agents already dial-forever), client unchanged (re-pairs on TPeerLost); live smoke proved queue + promotion | Plan A manual package (one phone, manual setup, no failover); cloud "virtual device" (no free host exists that can join campus Wi-Fi) |
| D14 | Friend's existing campus machine is the campus presence (2026-12-11, after the phone fell through) | Zero new hardware: software on a machine already plugged into campus Wi-Fi; relay+agent+zrok share packaged for Windows (`scripts\plan-c-friend.ps1` -> `run\plan-c-friend\friend-package`), configs verified through the strict loader; one campus device at a time per PKI | Cloud VM "joining campus Wi-Fi" (a VM has no radio - physically impossible); leaving owned hardware on campus (ruled out by owner) |
| D15 | The home underlay is the real bottleneck; compression is the honest multiplier (2026-12-11) | Information theory: every browsed byte crosses the home link regardless of tunnels/VPNs/relays; Opera-Mini-class server-side compression yields 2-5x effective browsing; Cloudflare Workers free tier (100k req/day, no card, Rust->WASM) hosts the proxy ("viaduct-squeeze"); zero-connectivity days are covered by pre-fetch + offline shelf (`scripts\burst.ps1`, `cmd/viaduct-shelf`) | Claiming a tunnel, VPN, or cloud VM reduces home data usage (it does not); pretending a cloud device can join campus Wi-Fi |
| D16 | No campus device at all: the laptop itself is the channel - offline-first study sync (2026-12-11) | The owner carries the laptop to campus anyway; `scripts\study-sync.ps1` pulls the semester's material over the free campus pipe into a resumable local library, and `viaduct-shelf` serves it at home with zero connectivity; whole-reference-library ZIM downloads (Wikipedia etc.) slot into the same manifest | Live home browsing with zero campus presence and zero home link (physically impossible - no channel into the home exists); all three tunnel packages (phone/friend/laptop) stay ready for the day any campus presence appears |
| D17 | Continuous availability by (a) agent-reported egress health with relay-side automatic failover, (b) client `tunnel_fallback` direct path, (c) enrollment LAN candidates + relay bound on the LAN, (d) `system_env_proxy` for command-line tools (2026-12-15) | Each piece is unit/race tested; failover skips standbys known to be offline; fallback keeps proxy-aware traffic flowing when a node is broken; LAN candidates are the only path that survives a home-WAN + zrok outage when a node is on the same network | Literal "PC with zero network path stays online" (physically impossible); TUN/raw-socket interception (large privileged change, rejected); promoting a node with unknown/down egress (gamble, rejected) |
| D18 | UDP data plane plus an embedded Windows TUN front end (2026-12-16; supersedes the TUN half of D17's rejected option) | Browser WebRTC/broadcast needs OS-wide UDP; SOCKS5 UDP is now carried end-to-end, and `viaduct tun` embeds tun2socks v2.6.0 + wireguard-go + the signed Wintun DLL (all license-compatible) instead of requiring an external privileged front end. Split TCP on the physical adapter keeps the relay/zrok and local agent off the tunnel; `egress_interface` prevents the local agent's UDP loop | Tailscale exit node (owner rejected); external tun2socks/sing-box (extra privileged moving part, version skew); sending all TCP through the node (recursive zrok/loop and phone-data cost); capturing IPv6/multicast in v1 (deferred) |

---

## 9. Topology, ports, units, and paths

### Ports

| Port | Owner | Purpose |
| --- | --- | --- |
| 17443 | relay | mTLS tunnel listener (client connects directly) |
| 17444 | WAN emulator | agent connects here; forwards to 17443 with impairment |
| 18081 | relay | loopback health and `/status` |
| 18082 | agent | loopback `/healthz` and `/stats` |
| 19000 | origin | deterministic HTTP target |
| 11080 | client | SOCKS5 listener |
| 18787 | client | dashboard and `/api/status` |

### Systemd units in WSL

| Unit | Binary | Notes |
| --- | --- | --- |
| `viaduct-agent.service` | `/usr/local/bin/viaduct` (ARM64, qemu) | **Shipped unit, unchanged**; `User=viaduct`; `Restart=always`; `RestartSec=5` |
| `viaduct-vhw-relay.service` | `/opt/viaduct/bin/viaduct-amd64 relay` | Test-only; generated by harness |
| `viaduct-vhw-origin.service` | `/opt/viaduct/bin/viaduct-origin-amd64` | Test-only; generated by harness |
| `viaduct-vhw-wan.service` | `/opt/viaduct/bin/viaduct-wan-amd64` | Test-only; generated by harness |

All four are enabled at boot. `origin.test` maps to `127.0.0.1` in
`/etc/hosts`; the harness re-adds it after reboot.

### Key paths

| Path | Contents |
| --- | --- |
| `run\vhw\<stamp>\` | Per-run binaries, PKI fixture, client config, downloads, parallel payloads, browser DOM/screenshot, logs |
| `run\vhw\<stamp>\init\` | `client.json`, `agent.json`, `relay.json`, CA and leaf certs/keys |
| `run\vhw\<stamp>\client\` | Copy of client config and client certs used by the Windows client |
| `run\soak\<stamp>\` | `soak.csv`, `soak.log`, `soak.pid`, `soak-summary.md` |
| `evidence\VIRTUAL_HARDWARE-<stamp>.md` | Final human-readable report (ignored by git) |
| `deploy\systemd\viaduct-agent.service` | The unit that must remain unchanged |
| `scripts\build.ps1` | Cross-build: linux amd64/arm64, windows amd64, origin, WAN |
| `scripts\virtual-hardware.ps1` | The one-command proof |
| `scripts\soak.ps1` | Detached endurance sampler |

### Configuration shape (names only; never print secret values)

- Relay: `role`, `listen`, `health_listen`, `tls{ca,cert,key}`,
  `agent_token`, `client_token`, `log_level`.
- Agent: `role`, `relay`, `server_name`, `tls{...}`, `token`, `e2e_key`,
  `stats_listen`, `log_level`.
- Client: `role`, `relay`, `server_name`, `tls{...}`, `token`, `e2e_key`,
  `socks_listen`, `dashboard_listen`, `log_level`.

The harness generates one PKI, copies `agent.json` to WSL, rewrites only the
agent's relay endpoint to `127.0.0.1:17444` (the WAN), and leaves the client
pointing directly at `127.0.0.1:17443`.

---

## 10. Exact commands

Run everything from `C:\Users\kkc36\viaduct`.

### Full proof (rebuild + provision + all checks)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\virtual-hardware.ps1
```

Expected: `**PASS** - 14 passed, 0 skipped, 0 failed`, a new report under
`evidence\`, and the stack left running for soak. Do not run this while a soak
is active.

### Reuse the current build (fast rerun)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\virtual-hardware.ps1 -SkipBuild
```

### Other harness switches

```powershell
-SkipBrowser      # skip headless rendering
-StopAtEnd        # tear down client, units, keeper after checks
-Distro Ubuntu    # WSL distribution
-BaselineBytes 8388608
-ParallelChannels 24
```

### Go verification

```powershell
go vet ./...
go test ./...
```

Longer algorithmic run (PowerShell does not accept inline `VAR=value` syntax):

```powershell
$env:VIADUCT_FAULT_SCHEDULES = '12'
$env:VIADUCT_FAULT_STEPS = '5'
$env:VIADUCT_FAULT_SEED = '20261210'
go test ./integration -run TestSeededFaultSchedules -timeout 20m
Remove-Item Env:VIADUCT_FAULT_SCHEDULES, Env:VIADUCT_FAULT_STEPS, Env:VIADUCT_FAULT_SEED
```

Fuzzing (short, repeatable smoke):

```powershell
go test ./internal/proto -run '^$' -fuzz '^FuzzReadFrame$' -fuzztime 10s
go test ./internal/client -run '^$' -fuzz '^FuzzSocksRequest$' -fuzztime 10s
```

### Soak: start a new clean run (only after reset)

```powershell
$soak = (Resolve-Path .\scripts\soak.ps1).Path
Start-Process -FilePath powershell.exe `
  -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$soak`" -Hours 24 -IntervalSec 60" `
  -WindowStyle Hidden -PassThru
```

The script writes its own PID to `run\soak\<stamp>\soak.pid`. It refuses to
start unless relay health, client connected, and E2E session are all true.

### Soak: monitor (read-only)

```powershell
$d = 'run\soak\20261210-232003'
Get-Content "$d\soak.log" -Tail 20
(Import-Csv "$d\soak.csv" | Measure-Object).Count
Import-Csv "$d\soak.csv" | Group-Object ok | Format-Table Name, Count
Import-Csv "$d\soak.csv" | Where-Object { $_.ok -ne 'true' } |
  Format-Table timestamp_utc, http_code, note
Import-Csv "$d\soak.csv" |
  Measure-Object latency_ms, client_rss_bytes, agent_memory_bytes -Average -Minimum -Maximum
```

When the 24 hours complete, read `soak-summary.md`, then do a manual memory
trend check: compare the first and last 30 samples of `client_rss_bytes` and
`agent_memory_bytes`. A flat or slowly varying profile is expected; a monotonic
climb with no plateau is a defect.

### Live status endpoints

```powershell
curl.exe -s http://127.0.0.1:18081/status        # relay view from Windows
wsl -d Ubuntu -u root -e curl -s http://127.0.0.1:18081/status
wsl -d Ubuntu -u root -e curl -s http://127.0.0.1:18082/stats
curl.exe -s http://127.0.0.1:18787/api/status    # client view
```

### WSL unit status

```powershell
wsl -d Ubuntu -u root -e systemctl is-active viaduct-agent viaduct-vhw-relay viaduct-vhw-origin viaduct-vhw-wan
wsl -d Ubuntu -u root -e systemctl status viaduct-agent --no-pager -l
wsl -d Ubuntu -u root -e journalctl -u viaduct-agent -n 50 --no-pager
```

### Origin endpoints

| Endpoint | Behavior |
| --- | --- |
| `GET /` | HTML with `VIADUCT ORIGIN` marker |
| `GET /healthz` | Exactly `origin ok` |
| `GET /bytes?n=N` | 32 KiB chunks of `'a'+(i%26)`; pattern resets each chunk |
| `POST /echo` | Echoes the request body |
| `GET /slow?ms=N` | Delays N milliseconds, then responds |

The `/bytes` pattern rule is critical. A global `'a'+(i%26)` pattern across the
whole response is wrong and will fail every hash check.

---

## 11. What the harness proves (check-by-check)

| Harness check | Concrete assertion | Goal addressed |
| --- | --- | --- |
| Agent provenance | `file` = ARM aarch64; ELF byte `b7 00`; binfmt enabled; unit hashes equal; MainPID exe is qemu | Real artifact, shipped supervision |
| Windows reachability | relay `/healthz` HTTP 200 and TCP 17443 connect from Windows | Cross-boundary topology |
| Client bring-up | dashboard healthy; relay `agent_connected && client_connected && paired`; agent `session_active` | Pairing and SOCKS5 |
| 8 MiB transfer | SHA-256 equals 32 KiB-chunk pattern | Bulk correctness under impairment |
| Remote DNS | SOCKS5 hostname request returns `origin ok` | Egress DNS semantics |
| 4 MiB echo | SHA-256 of echoed body matches upload | Upstream correctness |
| 24 parallel channels | Every 256 KiB payload hash matches | Concurrency isolation |
| Public HTTPS | `example.com` through SOCKS5 returns 200 | **Conditional**: skipped when WSL egress is blocked |
| Browser rendering | headless DOM contains marker; screenshot > 8 KiB | Real browser path |
| SIGKILL | systemd restarts with a new MainPID; tunnel recovers; 1 MiB hash | Power-cut analogue |
| WAN outage | WAN unit stopped, client observes loss, restart, recover, 1 MiB hash | Wi-Fi drop analogue |
| Relay restart | uptime decreases; tunnel recovers; 1 MiB hash | VPS reboot analogue |
| Client restart | fresh client reconnects with no manual state; 1 MiB hash | Laptop restart analogue |
| Full WSL reboot | all four units enabled and active; agent PID/timestamp changed; keeper restarted; 1 MiB hash | Full-node reboot |
| Soak (separate) | 256 KiB probe every 60 s for 24 h; every sample byte-exact, paired, agent active | Endurance |

The evidence report records the environment (PowerShell, OS, Go, WSL, qemu,
browser), artifact hashes, per-check details, and the final count.

---

## 12. Algorithmic verification (what complements emulation)

Emulation cannot deterministically trigger every race or every reconnect
schedule. The repository therefore includes:

- `internal/proto/frame_test.go` - strengthened `FuzzReadFrame`; malformed
  frames must fail closed and never panic. The old duplicate fuzz file was
  removed.
- `internal/client/socks_fuzz_test.go` - `FuzzSocksRequest`; malformed SOCKS5
  handshakes never panic or bypass validation.
- `internal/backoff/backoff_test.go` - virtual-day backoff bound; the client
  retries forever without unbounded delay and without giving up.
- `integration/schedule_test.go` - seeded fault schedules over client/relay/
  agent with `VIADUCT_FAULT_SCHEDULES`, `VIADUCT_FAULT_STEPS`,
  `VIADUCT_FAULT_SEED`; asserts that every scheduled fault is survived and the
  tunnel returns to health.
- `integration/harness_test.go` - in-process end-to-end harness used by the
  suite (faults, auth, status, concurrency).
- `internal/wan/wan_test.go` - latency byte-exactness, bandwidth capping,
  bad config, close semantics.

Last verified: full suite pass; 12 schedules x 5 steps pass (149 s); fuzz
smoke previously run. Re-run all of these before the final claim.

---

## 13. Soak protocol and current run

### Current run

- Stamp: `20261210-232003`
- Start: 2026-12-10T20:20:04Z; planned end: 2026-12-11T20:20:04Z (24 h).
- **OUTCOME (2026-12-12): INCOMPLETE.** The run was interrupted at
  2026-12-11T17:24:52Z with 648 of ~1440 samples (647 ok, 1 fail: a single
  curl timeout at 2026-12-10T22:30:57Z that self-recovered; reconnect
  attempts back to 0 afterwards). Host-sleep gaps make the wall clock ~21 h
  while only 648 samples landed. `soak-summary.md` was never written. There
  is **no continuous-24 h endurance claim**; a clean uninterrupted 24 h run
  remains open work (owner approval pending - it restarts the stack).
- Probe: 256 KiB `GET http://origin.test:19000/bytes?n=262144` via
  `curl --socks5-hostname 127.0.0.1:11080`, SHA-256 checked every sample.
- Health gate per sample: payload hash, client `connected`, client
  `session_active`, relay `paired`, systemd agent `active`.
- Automatic behavior: restarts the WSL keeper every 10 samples if missing;
  never restarts the client, relay, origin, WAN, or agent. A real failure must
  remain visible in the CSV.
- Outputs: CSV with one row per sample; log with start/end and every failure;
  Markdown summary at the end.

### Completion criteria

- ~1440 samples (allow small drift from host scheduling).
- **Zero failed samples** for a clean PASS.
- Every failed sample must be root-caused. Environment-caused failures (host
  sleep, Windows update reboot, WSL networking reset) are not tunnel defects,
  but they invalidate the continuous-endurance claim. Document the gap and run
  a fresh, uninterrupted 24 h soak before claiming 24 h endurance.
- Memory: no unbounded growth in client RSS or agent `MemoryCurrent`.
- `reconnect_attempts` should remain low; isolated increments after injected
  faults are acceptable, but the soak itself injects no faults.

### If the soak process died

The soak is a detached PowerShell process. Host sleep/reboot or a manual kill
ends it. Do not splice partial logs into a "24 h" claim. Reset deliberately:

1. Re-run `scripts\virtual-hardware.ps1` (after preserving the old evidence) or
   verify the stack is healthy with the commands in section 10.
2. Start a new soak with a new stamp.
3. Record the restart reason in the final documentation.

### Analysis to include in the final report

- Samples, uptime %, average/min/max probe latency.
- Max consecutive failures and the note of the first failure.
- First/last memory values and trend.
- Byte counters from the dashboard before/after (warning: dashboard history is
  recent-only; use the CSV).
- The exact stack (WSL, qemu, ARM64 ELF hash, unit hash) and evidence paths.

---

## 14. Troubleshooting playbook

| Symptom | Root cause | Fix |
| --- | --- | --- |
| SOCKS probe fails with curl exit 97 / SOCKS reply 1 | WSL VM shut down after the last `wsl.exe` session | Ensure a keeper: `Get-CimInstance Win32_Process -Filter "Name='wsl.exe'"` contains `sleep 2147483647`; start `Start-Process wsl.exe "-d Ubuntu -u root -e sleep 2147483647"` |
| `NativeCommandError` aborts the harness | PowerShell 5.1 + `$ErrorActionPreference=Stop` + native stderr (`systemctl enable` symlinks) | Run native calls with `$ErrorActionPreference='Continue'` locally (as `Invoke-WslExec` does), or suppress stderr with `2>$null` |
| Browser DOM is empty or file is locked | `Start-Job` stream capture; parent exits before redirected file is released | Use `Start-Process` with redirects + `WaitForExit` + read with retry (`Read-TextFileWithRetry`); use `--headless=new`, `--proxy-bypass-list=<-loopback>`, and an IP URL |
| Hash mismatch on `/bytes` | Expected pattern generated globally instead of per 32 KiB chunk | Build a 32 KiB chunk of `'a'+(i%26)`, tile it, hash the result |
| Health body mismatch | Origin returns `origin ok` with a newline | Trim and compare exactly to `origin ok` |
| Relay restart check fails | Checking client observation instead of relay state | Compare relay `uptime_seconds` before/after; it must decrease |
| Reboot check sees only one unit active | `systemctl is-active` with multiple units is ambiguous on failure | Run a bash loop that exits nonzero if any unit is inactive |
| WSL cannot reach the public internet | Host NAT/firewall blocks WSL egress; Windows egress works | Do not fake it. Either restore WSL egress (see below) and rerun, or mark the HTTPS check `SKIP` explicitly |
| qemu binfmt missing after reboot | binfmt entry not mounted/registered | `mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc`; `systemctl restart systemd-binfmt`; reinstall `qemu-user-binfmt` if needed |
| `origin.test` fails at egress after reboot | `/etc/hosts` entry lost | Add `127.0.0.1 origin.test`; the harness re-adds it |
| Port already in use | Stale client or previous stack | Stop stale `viaduct-windows-amd64.exe` whose command line contains `run\vhw`; check with `Get-NetTCPConnection -LocalPort 11080,17443,18081,18787` |
| Browser profile locked | Reused `--user-data-dir` from a live Edge | Use a fresh profile directory per run; kill only headless Edge processes you started |
| Soak samples fail after the host sleeps | PowerShell process suspended/killed, WSL VM reset | Restart a clean soak; document the interruption |
| mTLS/cert errors after regenerating | Client/agent configs point at old fixture | Always use the same `<stamp>` directory for client and WSL; do not mix fixtures |

Optional WSL egress experiment (only when no soak is running): Windows has
internet but WSL TCP egress times out on this machine. A `%UserProfile%\.wslconfig`
with `networkingMode=mirrored` sometimes fixes NAT/firewall cases, but it
restarts WSL and can change localhost behavior. If you try it, re-verify
Windows -> WSL forwarding and rerun the full harness. If it breaks anything,
revert. Never present this as required for the core proof.

---

## 15. Honest limits (must be repeated in final docs)

- The agent runs under **user-mode qemu** in WSL, not on physical ARM hardware.
  It is the real ARM64 ELF and the real shipped unit, but it is not a Pi.
- WAN impairment is emulated by a userspace proxy, not a radio link. It
  exercises loss/latency/bandwidth behavior, not Wi-Fi drivers or campus
  authentication.
- There is no real VPS and no campus egress. The origin is local and
  deterministic. Public-internet claims are limited to the earlier one-machine
  smoke test recorded in `STATUS.md`; the current WSL VM cannot reach the
  public internet.
- A 24 h soak on this stack is not a 24 h soak on the real Pi/VPS path.
- The harness's HTTPS check emitted a PASS for a skip in OLD revisions. In
  the current tree it goes through the explicit `Skip` function (own counter,
  printed separately in the summary). Re-verified 2026-12-11; the post-soak
  full run will show the truthful passed/skipped/failed counts.
- "Fast internet": the product data path is a minimal Go stream copy with no
  artificial cap; the 4 MiB/s cap belongs only to the test WAN. Real-world
  speed is bounded by the egress node and its network. With zero resources
  there is no honest way to measure real campus/VPS throughput; say so. If a
  speed claim is needed, measure the direct path on loopback (bypass the WAN)
  and label it as local overhead, not internet speed.

---

## 16. Remaining work, in order

State as of 2026-12-11 ~14:50 local: items 2, 4, 5, 6 and 8 are DONE (HTTPS
skip semantics verified correct in the current tree; go vet/test, the 12x5
seeded schedule run and both fuzz smokes re-run green; docs updated —
`docs/virtual-hardware.md` written, README/RUNBOOK/STATUS updated; tree
clean; production on zrok deployed, verified end-to-end and pushed).

Android Go resolver work (2026-12-15) is also DONE and deployed; the only
remaining phone step is an install with a fresh wizard link. What remains:

1. **Protect and finish the soak** (ends 2026-12-11T20:20:04Z / 23:20 local).
   Do not perturb the stack. When it ends: verify `soak-summary.md`, check
   the memory trend (first vs last 30 samples of `client_rss_bytes` and
   `agent_memory_bytes`), and root-cause any failed sample (the one known
   failure so far: 2026-12-10T22:30:57Z curl=28, ~10 min after start).
3. **Re-run the full proof after the soak ends:**
   `scripts\virtual-hardware.ps1` (full build; it restarts the WSL stack, so
   only after the soak), confirm the honest pass/skip count, archive the
   report, then fill the soak result into `STATUS.md`.
7. **Optional performance proof.** After the soak and with the owner's
   agreement, measure a 64 MiB direct-path transfer (agent pointed at 17443 or
   WAN stopped and config changed) and record throughput as a local overhead
   measurement. Do not confuse it with the impaired-path correctness proof.
9. **Commit only when the owner asks.** If asked, inspect `git status`/diff,
   never stage `run/`, `evidence/`, keys, or configs, and write a message that
   matches the repository style.

---

## 17. File map (what matters)

```text
cmd/viaduct/                  role binary (relay, agent, client, init, version)
cmd/viaduct-origin/           deterministic origin
cmd/viaduct-wan/              WAN impairment proxy
internal/agent/               egress agent + tunnel tests
internal/client/              SOCKS5 client, dashboard, fuzz tests
internal/relay/               relay, pairing, status
internal/link/                mTLS link, reconnect
internal/proto/               framing, fuzz target
internal/secure/              E2E AES-256-GCM
internal/auth/                tokens, challenge replay protection
internal/certgen/             PKI generation
internal/config/              strict per-role JSON config
internal/status/              JSON status structs
internal/wan/                 impairment implementation + tests
internal/backoff/             retry policy + virtual-day test
internal/wizard/              init wizard
integration/harness_test.go   in-process end-to-end harness
integration/schedule_test.go  seeded fault schedules
deploy/systemd/               shipped agent and relay units
scripts/build.ps1             cross-build
scripts/virtual-hardware.ps1  one-command proof (see section 10)
scripts/soak.ps1              detached 24 h endurance sampler
evidence/                     generated reports (git-ignored)
run/vhw/<stamp>/              per-run artifacts (git-ignored)
run/soak/<stamp>/             soak artifacts (git-ignored)
HANDOFF.md                    this file
STATUS.md, README.md, RUNBOOK.md, docs/architecture.md
```

---

## 18. Appendix A - Evidence report shape

The harness writes:

```markdown
# Viaduct Virtual Hardware Validation - <stamp>
Generated: <UTC>
## Environment
## Build
## Fixture Generation
## Systemd Units
## WSL Setup
## Agent Provenance
- PASS: ...
## Windows Reachability
...
## Result
**PASS** - N passed, N skipped, N failed (of N checks).
Artifacts: `<runDir>`
Evidence: `<reportPath>`
```

A reviewer must be able to rerun the one command and reproduce the same
verdict. Hashes, PIDs, timestamps, and the qemu/binfmt facts are the anchors;
prose is secondary.

## 19. Appendix B - Soak summary shape

`soak-summary.md` contains duration, sample counts, uptime %, latency
average/min/max, max consecutive failures, first failure timestamp, last
failure note, verdict, and the probe description. Include the first/last
memory values and the continuum caveat in the final docs.

## 20. Appendix C - Status JSON keys used by verification

Client `/api/status`: `connected`, `session_active`, `active_channels`,
`bytes_down`, `bytes_up`, `reconnect_attempts`, `last_error`,
`relay.agent_connected`, `relay.client_connected`, `relay.paired`,
`relay.uptime_seconds`, `relay.agent`.

Relay `/status`: `uptime_seconds`, `agent_connected`, `client_connected`,
`paired`, byte counters.

Agent `/stats`: `session_active`, `active_channels`, `bytes_in`, `bytes_out`,
`uptime_seconds`, `version`.

---

## 21. Final standard

The next agent succeeds only if a skeptical reviewer can:

1. Read the evidence report and see the real ARM64/systemd provenance.
2. Rerun one command and reproduce the verdict on this machine.
3. Read the soak CSV and see a continuous 24 h window of byte-exact probes.
4. Read the docs and see the limitations stated plainly.
5. Find no fabricated claim, no hidden mock, no committed secret, and no
   shortened endurance window presented as complete.

Achieve that, and the impossible-without-hardware goal is as proven as it can
honestly be on this machine.
