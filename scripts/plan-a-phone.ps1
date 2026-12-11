# Viaduct Path 1 - borrowed Android phone, zrok rendezvous, zero money.
#
# Topology (chosen: zrok private share, decision D13 in HANDOFF.md):
#
#   phone (campus Wi-Fi, Termux)                 home laptop (Windows)
#   ┌──────────────────────────┐                ┌──────────────────────────────┐
#   │ zrok access private ─────┼── outbound ───>│ zrok share reserved ──┐      │
#   │   127.0.0.1:7443         │   to zrok SaaS │ viaduct relay <───────┘ 7443 │
#   │ viaduct agent ───────────┼───────────────>│   127.0.0.1:7443 (loopback)  │
#   │ viaduct client + SOCKS5/dashboard 127.0.0.1:11081 / 18788              │
#   └──────────────────────────┘                └──────────────────────────────┘
#
# Everything on the laptop binds loopback; zrok connects outbound only, so no
# firewall rules and no DNS name are needed. The relay cert uses the fixed
# synthetic name relay.viaduct.internal (never resolved, only verified).
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\plan-a-phone.ps1
#   ... -NoStart          # generate configs + phone package only
#   ... -Reinit           # regenerate PKI (INVALIDATES the phone package)
#   ... -ShareToken xxx   # reuse an existing reservation
param(
  [string]$ShareToken,
  [switch]$NoStart,
  [switch]$Reinit,
  [switch]$SkipDownload
)

$ErrorActionPreference = 'Continue'
$repoRoot = Split-Path -Parent $PSScriptRoot
$base = Join-Path $repoRoot 'run\plan-a-phone'
$secrets = Join-Path $base 'secrets'
$pkg = Join-Path $base 'phone-package'
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$logs = Join-Path $base "logs\$stamp"
$relayName = 'relay.viaduct.internal'

# Ports chosen to avoid the running virtual-hardware soak stack
# (17443/17444/18081/18082/19000/11080/18787).
$relayListen = '127.0.0.1:7443'
$healthListen = '127.0.0.1:18083'
$socksListen = '127.0.0.1:11081'
$dashboardListen = '127.0.0.1:18788'

function Note([string]$s) { Write-Host $s }
function Fail([string]$s, [int]$code = 2) { Write-Host "PLAN-A: $s" -ForegroundColor Yellow; exit $code }

Note "Viaduct Path 1 - zrok rendezvous (relay on this laptop, agent on a borrowed phone)"

# --- 1. zrok preflight (v2 ships as zrok2; older releases as zrok) ----------
$zc = Get-Command zrok2, zrok -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $zc) {
  Note "zrok CLI not found (looked for zrok2 and zrok). Install it first:"
  Note "  download https://github.com/openziti/zrok/releases (v2 ships as zrok2), or: winget install -e --id NetFoundry.zrok"
  Note "Then create a free account at https://zrok.io and run:  zrok2 enable <your-account-token>"
  Fail "zrok is required for this topology"
}
$zcmd = $zc.Source
$zname = [IO.Path]::GetFileNameWithoutExtension($zcmd)
Note "[ok] zrok CLI: $zcmd"
$zst = (& $zcmd status 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0 -or $zst -notmatch '<<SET>>') {
  Note "zrok is installed but this environment is not enabled."
  Note "Create a free account at https://zrok.io, then run:  $zname enable <your-account-token>"
  Fail "zrok environment not enabled"
}
Note "[ok] zrok environment enabled"

# --- 2. port availability (never kill anything) -----------------------------
foreach ($p in 7443, 18083, 11081, 18788) {
  $c = $null
  try { $c = Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue } catch {}
  if ($c) {
    $owner = (Get-Process -Id ($c[0].OwningProcess) -ErrorAction SilentlyContinue).ProcessName
    Fail "port $p is already in use by '$owner' (PID $($c[0].OwningProcess)). Stop it or change the ports in this script."
  }
}
Note "[ok] ports free: $relayListen (relay), $healthListen (health), $socksListen (SOCKS5), $dashboardListen (dashboard)"

# --- 3. binaries ------------------------------------------------------------
$winBin = Join-Path $repoRoot 'dist\viaduct-windows-amd64.exe'
$armBin = Join-Path $repoRoot 'dist\viaduct-linux-arm64'
if (-not (Test-Path $winBin)) {
  Note "building windows client/relay binary..."
  go build -o $winBin ./cmd/viaduct
  if ($LASTEXITCODE -ne 0) { Fail "go build (windows) failed" }
}
if (-not (Test-Path $armBin)) {
  Note "cross-compiling linux/arm64 agent binary..."
  $env:GOOS = 'linux'; $env:GOARCH = 'arm64'; $env:CGO_ENABLED = '0'
  go build -o $armBin ./cmd/viaduct
  Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
  if ($LASTEXITCODE -ne 0) { Fail "go build (linux/arm64) failed" }
}
Note "[ok] binaries present"

# --- 4. share reservation (stable name -> stable phone config) --------------
$tokenFile = Join-Path $base 'share-token.txt'
if (-not $ShareToken -and (Test-Path $tokenFile)) {
  $ShareToken = (Get-Content $tokenFile -Raw).Trim()
  Note "[ok] reusing reserved share token from $tokenFile"
}
if (-not $ShareToken) {
  Note "creating private tcpTunnel share reservation 'viaduct-relay' ($zname create share)"
  $res = (& $zcmd create share --backend-mode tcpTunnel --open -s viaduct-relay 2>&1 | Out-String)
  Note ($res.Trim())
  if ($LASTEXITCODE -eq 0) {
    $ShareToken = 'viaduct-relay'   # -s requests this exact token name
  } else {
    # name taken or refused: recover the token from the message, or retry unnamed
    if ($res -match "'([a-z0-9\-]{6,})'") { $ShareToken = $Matches[1] }
    else {
      $res2 = (& $zcmd create share --backend-mode tcpTunnel --open 2>&1 | Out-String)
      Note ($res2.Trim())
      if ($LASTEXITCODE -eq 0 -and $res2 -match "'([a-z0-9\-]{6,})'") { $ShareToken = $Matches[1] }
    }
  }
  if (-not $ShareToken) {
    Fail "create share failed. If 'viaduct-relay' already exists, pass its token with -ShareToken (see 'zrok2 list')."
  }
  New-Item -ItemType Directory -Force -Path $base | Out-Null
  Set-Content -Path $tokenFile -Value $ShareToken -Encoding ASCII
}
Note "[ok] share token: $ShareToken (private; never commit)"

# --- 5. PKI ------------------------------------------------------------------
if ((Test-Path (Join-Path $secrets 'relay.json')) -and -not $Reinit) {
  Note "[ok] reusing existing PKI in $secrets (use -Reinit to regenerate; that invalidates the phone package)"
} else {
  if (Test-Path $secrets) { Note "regenerating PKI in $secrets (-Reinit)..." }
  & $winBin init --out $secrets `
    --relay-host $relayName `
    --relay-addr $relayListen `
    --relay-listen $relayListen `
    --relay-health-listen $healthListen `
    --socks-listen $socksListen `
    --dashboard-listen $dashboardListen `
    --force
  if ($LASTEXITCODE -ne 0) { Fail "viaduct init failed" }
  Note "[ok] PKI + configs generated (agent and client both dial $relayListen; TLS name $relayName)"
}

# --- 6. start the laptop stack ----------------------------------------------
$procInfo = @()
if (-not $NoStart) {
  New-Item -ItemType Directory -Force -Path $logs | Out-Null
  $jobs = @(
    @{ name = 'zrok-share'; exe = $zcmd; args = @('share', 'private', '--share-token', $ShareToken, '--headless', $relayListen) },
    @{ name = 'relay';      exe = $winBin; args = @('relay', '-config', (Join-Path $secrets 'relay.json')) },
    @{ name = 'client';     exe = $winBin; args = @('client', '-config', (Join-Path $secrets 'client.json')) }
  )
  foreach ($j in $jobs) {
    $so = Join-Path $logs "$($j.name).out.log"
    $se = Join-Path $logs "$($j.name).err.log"
    $p = Start-Process -FilePath $j.exe -ArgumentList $j.args -WindowStyle Hidden `
        -RedirectStandardOutput $so -RedirectStandardError $se -PassThru
    $procInfo += @{ name = $j.name; id = $p.Id }
    Note "[started] $($j.name) (PID $($p.Id)) -> logs in $logs"
  }
  # health wait: relay status, then client view
  $deadline = [DateTime]::UtcNow.AddSeconds(20)
  $ok = $false
  while ([DateTime]::UtcNow -lt $deadline) {
    try {
      $r = Invoke-RestMethod -Uri "http://127.0.0.1:18083/status" -TimeoutSec 2
      $ok = $true; break
    } catch { Start-Sleep -Milliseconds 800 }
  }
  if ($ok) { Note "[ok] relay health is up at $healthListen/status" }
  else { Note "[warn] relay health did not answer within 20s - check $logs\relay.err.log" }
  try {
    $c = Invoke-RestMethod -Uri "http://$dashboardListen/api/status" -TimeoutSec 3
    Note ("[ok] client dashboard up at http://$dashboardListen (connected=$($c.connected); paired=$($c.relay.paired) - paired turns true once the phone joins)")
  } catch { Note "[warn] client dashboard not answering yet - check $logs\client.err.log" }
} else {
  Note "[skip] -NoStart: not starting the stack"
}

# --- 7. phone package --------------------------------------------------------
New-Item -ItemType Directory -Force -Path $pkg | Out-Null
foreach ($f in 'agent.json', 'ca.pem', 'agent.pem', 'agent-key.pem') {
  Copy-Item (Join-Path $secrets $f) (Join-Path $pkg $f) -Force
}
Copy-Item $armBin (Join-Path $pkg 'viaduct-linux-arm64') -Force
Copy-Item (Join-Path $repoRoot 'deploy\termux\install-agent.sh') $pkg -Force
Set-Content -Path (Join-Path $pkg 'share-token.txt') -Value $ShareToken -Encoding ASCII

if (-not (Test-Path (Join-Path $pkg 'zrok')) -and -not $SkipDownload) {
  try {
    Note "downloading zrok linux/arm64 for the phone package..."
    $rel = Invoke-RestMethod -Uri 'https://api.github.com/repos/openziti/zrok/releases/latest' -TimeoutSec 30
    $asset = $rel.assets | Where-Object { $_.name -match 'linux_arm64\.tar\.gz$' } | Select-Object -First 1
    if ($asset) {
      $tgz = Join-Path $env:TEMP $asset.name
      Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $tgz -TimeoutSec 120
      $tmp = Join-Path $env:TEMP ("zrok-" + [guid]::NewGuid().ToString('N'))
      New-Item -ItemType Directory -Force -Path $tmp | Out-Null
      & "$env:SystemRoot\System32\tar.exe" -xzf $tgz -C $tmp
      $zb = Get-ChildItem $tmp -Recurse -Filter 'zrok*' -File | Where-Object { $_.Extension -notmatch '\.(md|txt)$' } | Select-Object -First 1
      if ($zb) { Copy-Item $zb.FullName (Join-Path $pkg $zb.Name) -Force; Note "[ok] zrok arm64 ($($zb.Name)) included in package" }
      Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
  } catch { Note "[warn] could not download zrok arm64 ($($_.Exception.Message)); download it manually into the package folder" }
} 

$phoneZ = if (Test-Path (Join-Path $pkg 'zrok2')) { 'zrok2' } else { 'zrok' }
$shareLine = "$phoneZ access private $ShareToken --bind 127.0.0.1:7443 --headless"
$steps = @"
VIADUCT AGENT - BORROWED ANDROID PHONE (TERMUX + PROOT UBUNTU)
==============================================================
Package stamp: $stamp (agent PKI + zrok share '$ShareToken')

WHAT THE PHONE NEEDS
 - Termux (F-Droid build): https://f-droid.org/en/packages/com.termux/
 - Wi-Fi connected (campus network; if a portal login page is required,
   open it once in the phone's browser first)
 - Charger plugged in

ONE-TIME SETUP (about 5 minutes, mostly waiting)
 1) Install Termux and open it once (let its first-run bootstrap finish).
 2) Copy viaduct-phone.tar.gz from the laptop into the phone's Download
    folder (USB cable -> 'Transferring files', or any file transfer).
 3) In Termux, paste this ONE line and press enter:
      termux-setup-storage; tar -xzf /sdcard/Download/viaduct-phone.tar.gz -C /sdcard/Download && sh /sdcard/Download/viaduct-phone/viadb.sh
    - tap ALLOW when Android asks for storage access
    - the script installs proot Ubuntu, enables zrok, registers one
      supervised service (viaduct-stack) and starts everything
 4) Watch progress (rerun any time):
      tail -30 `$HOME/viaduct-setup.log

VERIFY (on the phone)
    curl -s http://127.0.0.1:18082/stats      # session_active true when paired
    curl -s http://127.0.0.1:19000/healthz    # origin ok
VERIFY (on the laptop)
    curl -s http://$healthListen/status     # paired: true
    curl -s http://127.0.0.1:18788/api/status # session_active: true

BROWSE FROM THE LAPTOP
    SOCKS5 127.0.0.1:11081 with remote DNS, e.g.
    curl --socks5-hostname 127.0.0.1:11081 https://example.com
    Dashboard: http://127.0.0.1:18788

KEEP IT ALIVE (this phone IS the 'always online' node)
 - Charger in; the screen may sleep; termux-wake-lock is set by the bootstrap.
 - Settings > Apps > Termux > Battery > Unrestricted.
 - If the tunnel drops: open the campus Wi-Fi login page once in the phone's
   browser (portal re-auth); the services reconnect by themselves.
 - Service control in Termux:  sv status viaduct-stack / sv restart viaduct-stack

OPTIONAL HARDENING (needs a PC with adb; Android 12+ phantom-process fix)
    adb shell device_config put activity_manager max_phantom_processes 2147483647

IF THE SHARE TOKEN CHANGES
    Update /sdcard/Download/viaduct-phone/in-distro-start.sh on the phone
    (and run\plan-a-phone\share-token.txt on the laptop), then
    sv restart viaduct-stack. The laptop side reuses its stored token.

SECRETS IN THIS PACKAGE
    agent-key.pem and account-token.txt (the bootstrap deletes the token
    copy after enabling zrok). Do not forward this package to anyone else;
    ca-key.pem never leaves the laptop.
"@
Set-Content -Path (Join-Path $pkg 'PHONE-STEPS.txt') -Value $steps -Encoding UTF8

# --- 7b. bootstrap scripts + distributable tarball ---------------------------
Copy-Item (Join-Path $PSScriptRoot '..\deploy\termux\viadb.sh') $pkg -Force
Copy-Item (Join-Path $PSScriptRoot '..\deploy\termux\in-distro-start.sh') $pkg -Force
$stage = Join-Path $base 'stage\viaduct-phone'
New-Item -ItemType Directory -Force -Path (Split-Path $stage -Parent) | Out-Null
if (Test-Path $stage) { (Get-Item $stage).Delete() }
New-Item -ItemType Junction -Path $stage -Target $pkg | Out-Null
$tarGz = Join-Path $base 'viaduct-phone.tar.gz'
& "$env:SystemRoot\System32\tar.exe" -czf $tarGz -C (Split-Path $stage -Parent) 'viaduct-phone' | Out-Null
(Get-Item $stage).Delete()
if (Test-Path $tarGz) { Note "[ok] distributable tarball: $tarGz (copy this ONE file to the phone)" }

# --- 8. summary ---------------------------------------------------------------
Note ""
Note "=== Plan A (phone) is prepared ==="
Note "Laptop stack : zrok share + relay + client (logs: $logs)"
Note "SOCKS5       : $socksListen   (use with remote DNS)"
Note "Dashboard    : http://$dashboardListen"
Note "Phone package: $pkg  <- copy this whole folder to the phone, then follow PHONE-STEPS.txt"
Note "Secrets      : $secrets (ca-key.pem is the crown jewels - keep offline)"
if ($procInfo) { Note "PIDs         : " + (($procInfo | ForEach-Object { "$($_.name)=$($_.id)" }) -join ', ') }
Note ""
Note "Honest limits: campus portal re-auth, Android battery/phantom-process kills,"
Note "and zrok free-tier quotas are the real-world failure modes. Everything else"
Note "is already validated by the virtual-hardware harness."
exit 0
