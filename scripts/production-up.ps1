# Viaduct production bring-up (Windows host, zrok transport).
#
# One command that wires the complete production topology and leaves it
# running — including your own client and the local node, so a rebooted
# machine returns to a fully working tunnel with no manual steps:
#
#   friend devices --zrok(public)--> wizard UI --\
#   friend nodes   --zrok(private tcpTunnel, share "viaduct-relay")--> relay
#   local node     --zrok(access private, 127.0.0.1:17445)--> relay
#   your laptop    --127.0.0.1:7443--> relay  (client + dashboard + node local)
#   LAN nodes      --192.168.x.x:7443--> relay  (fallback when zrok/public path is down)
#
# Ports (all disjoint from the soak 17443/17444/18081/18082/19000/11080/18787
# and the smoke rig 18443/18091/11081/18797/18181-18183):
#   relay data      0.0.0.0:7443        (LAN fallback; zrok private share target)
#   relay health    127.0.0.1:18083     (wizard front; zrok public share target)
#   node zrok dial  127.0.0.1:17445     (local zrok access to the private share)
#   node stats      127.0.0.1:18093     (local node-1 health)
#   client socks    127.0.0.1:11090
#   client http     127.0.0.1:11091     (Windows system proxy auto-enabled)
#   client dash     127.0.0.1:18799
#
# Idempotent as a bring-up: every rerun performs a clean restart of exactly the
# processes this script owns (matched by command line), reuses the fixture and
# the public share URL while it still answers, and never touches WSL or the
# soak.
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\production-up.ps1
#   ... -SkipBuild          fast rerun with existing dist binaries
#   ... -Links 5            mint five wizard links at the end
param(
    [string]$Zrok2Exe = "C:\Users\kkc36\viaduct-deploy\windows\zrok2.exe",
    [string]$ZrokHome = "$env:USERPROFILE\.zrok2",
    [string]$RelayShareToken = "viaduct-relay",
    [string]$DialAddr = "127.0.0.1:17445",
    [int]$Links = 3,
    [switch]$SkipBuild
)
$ErrorActionPreference = 'Stop'
# Single-instance guard: two concurrent bring-ups would fight over ports and
# zrok shares. A second invocation exits immediately (also makes the logon
# scheduled task safe to fire repeatedly).
$script:mutex = New-Object System.Threading.Mutex($false, "Global\ViaductProductionUp")
if (-not $script:mutex.WaitOne([TimeSpan]::FromSeconds(3))) {
    Write-Output "[prod] another production-up instance holds the lock; exiting."
    exit 0
}
$repo = Resolve-Path (Join-Path $PSScriptRoot "..")
$prod = Join-Path $repo "run\production"
$logs = Join-Path $prod "logs"
$bin  = Join-Path $prod "bin"
$dist = Join-Path $repo "dist"
$exe  = Join-Path $dist "viaduct-windows-amd64.exe"

function Note($msg) { Write-Output "[prod] $msg" }
function Die($msg)  { throw "[prod] $msg" }
# PS 5.1 Set-Content -Encoding UTF8 emits a BOM; Go's json decoder rejects it.
function Write-NoBom($path, $text) { [System.IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding($false))) }
# PS 5.1 Invoke-WebRequest can hang past -TimeoutSec on slow-drip bodies; curl.exe honors -m strictly.
function HttpBody($url, $timeoutSec) {
    & curl.exe -s -m $timeoutSec --noproxy "*" $url 2>$null
}
function HttpOk($url, $expect, $timeoutSec) {
    $b = HttpBody $url $timeoutSec
    return ($LASTEXITCODE -eq 0 -and $b -and $b.Trim() -eq $expect)
}

if (-not (Test-Path $Zrok2Exe)) { Die "zrok2.exe not found at $Zrok2Exe" }
if (-not (Test-Path (Join-Path $ZrokHome "environment.json"))) {
    Die "zrok environment not enabled: $ZrokHome\environment.json missing (run: zrok2 enable <token>)"
}

# Take the watchdog's pass mutex for the whole bring-up. The run-shares.ps1
# scheduled task can fire while this script is mid-flight; with a stale process
# snapshot it then starts duplicates (a second relay dies on bind, a second
# private share stacks). run-shares.ps1 exits when it cannot take this mutex.
$script:watchdogMutex = New-Object System.Threading.Mutex($false, "Global\ViaductSharesWatchdogPass")
$gotWatchdogMutex = $false
try {
    $gotWatchdogMutex = $script:watchdogMutex.WaitOne([TimeSpan]::FromSeconds(30))
} catch [System.Threading.AbandonedMutexException] {
    # A prior bring-up/watchdog process exited without calling ReleaseMutex.
    # The OS hands ownership to us; the abandoned state is informational only.
    $gotWatchdogMutex = $true
}
if (-not $gotWatchdogMutex) {
    Note "WARNING: watchdog pass did not release its lock within 30s; continuing."
}

# --- 0. stop stale production processes (only ones this script owns) ---------
$stale = Get-CimInstance Win32_Process -Filter "Name='viaduct-windows-amd64.exe' OR Name='zrok2.exe' OR Name='python.exe'" |
    Where-Object {
        $_.CommandLine -like "*run\production*" -or
        $_.CommandLine -like "*zrok-probe.py*" -or
        $_.CommandLine -like "*share private*viaduct-relay*" -or
        $_.CommandLine -like "*access private viaduct-relay*" -or
        $_.CommandLine -like "*share public*18083*"
    }
foreach ($p in $stale) {
    Note ("stopping stale pid " + $p.ProcessId)
    Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
}
# Pause the stack watchdog for the duration of bring-up: it revives exactly
# the processes this script is about to kill and restart, and racing it would
# double-start them. Section 4c starts a fresh loop at the end.
Get-CimInstance Win32_Process -Filter "Name='cmd.exe'" |
    Where-Object { $_.CommandLine -like '*run-shares.bat*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

# --- 1. build ----------------------------------------------------------------
if (-not $SkipBuild) {
    Note "building dist binaries..."
    & (Join-Path $PSScriptRoot "build.ps1") | Out-Null
    Note "building node wizard binaries..."
    & (Join-Path $PSScriptRoot "build-node-bins.ps1") -Out $bin | Out-Null
}
New-Item -ItemType Directory -Force -Path $bin, $logs | Out-Null
# zrok2 statics for the wizard bin dir (built once by run\zrok-build).
foreach ($z in @("zrok2-linux-arm64", "zrok2-linux-amd64", "zrok2-windows-amd64.exe")) {
    $src = Join-Path $repo "run\zrok-build\$z"
    $dst = Join-Path $bin $z
    if ((Test-Path $src) -and -not (Test-Path $dst)) { Copy-Item $src $dst }
}

# --- 2. fixture ---------------------------------------------------------------
if (-not (Test-Path (Join-Path $prod "relay.json"))) {
    Note "generating production PKI fixture in run\production..."
    & $exe init --relay-host 127.0.0.1 --out $prod --force `
        --relay-listen 0.0.0.0:7443 --relay-health-listen 127.0.0.1:18083 `
        --socks-listen 127.0.0.1:11090 --http-proxy-listen 127.0.0.1:11091 --system-proxy `
        --dashboard-listen 127.0.0.1:18799
    if ($LASTEXITCODE -ne 0) { Die "viaduct init failed" }
}
$relayPath = Join-Path $prod "relay.json"
$clientPath = Join-Path $prod "client.json"
$relay = Get-Content $relayPath -Raw | ConvertFrom-Json
if (-not $relay.enroll) { $relay | Add-Member -NotePropertyName enroll -NotePropertyValue ([pscustomobject]@{}) }
# Bind the data port on all interfaces: zrok still targets 127.0.0.1, while a
# node on the same LAN can fall back to the relay's private IP when the public
# path is down. Authentication stays mTLS + per-node tokens.
$relay | Add-Member -NotePropertyName listen -NotePropertyValue "0.0.0.0:7443" -Force
if (-not $relay.node_health) { $relay | Add-Member -NotePropertyName node_health -NotePropertyValue ([pscustomobject]@{}) }
$relay.node_health | Add-Member -NotePropertyName egress_timeout_seconds -NotePropertyValue 10 -Force
$relay.node_health | Add-Member -NotePropertyName stats_timeout_seconds -NotePropertyValue 30 -Force
$relay.node_health | Add-Member -NotePropertyName switch_cooldown_seconds -NotePropertyValue 15 -Force
$cli = Get-Content $clientPath -Raw | ConvertFrom-Json
$cli | Add-Member -NotePropertyName http_proxy_listen -NotePropertyValue "127.0.0.1:11091" -Force
$cli | Add-Member -NotePropertyName system_proxy -NotePropertyValue $true -Force
$cli | Add-Member -NotePropertyName system_env_proxy -NotePropertyValue $true -Force
$cli | Add-Member -NotePropertyName connect_policy -NotePropertyValue "tunnel_fallback" -Force
Write-NoBom $clientPath ($cli | ConvertTo-Json -Depth 8)
# Preserve a previously confirmed base URL instead of writing PENDING: an
# attempt that dies before the share is re-confirmed must never poison
# relay.json with a value the relay refuses to start on (enroll.base_url
# must be https://). Fall back to the last confirmed wizard URL, and only
# then to PENDING (fresh installs with no share yet).
$existingBase = [string]$relay.enroll.base_url
if ($existingBase -notmatch '^https://') {
    $pubFile0 = Join-Path $prod "zrok-public.json"
    if (Test-Path $pubFile0) {
        try {
            $prev0 = Get-Content $pubFile0 -Raw | ConvertFrom-Json
            if ($prev0.url -match '^https://') { $existingBase = $prev0.url }
        } catch { }
    }
}
if ($existingBase -notmatch '^https://') { $existingBase = "PENDING" }
$relay.enroll | Add-Member -NotePropertyName base_url -NotePropertyValue $existingBase -Force
$relay.enroll | Add-Member -NotePropertyName relay_addr -NotePropertyValue "127.0.0.1:7443" -Force
$relay.enroll | Add-Member -NotePropertyName zrok_share -NotePropertyValue $RelayShareToken -Force
$relay.enroll | Add-Member -NotePropertyName zrok_dial -NotePropertyValue $DialAddr -Force
$relay.enroll | Add-Member -NotePropertyName server_name -NotePropertyValue $cli.server_name -Force
if (-not $relay.enroll.ca_cert) {
    $caCert = (Get-ChildItem $prod -Filter "*.pem" | Where-Object { $_.Name -match "^ca[.-]" -and $_.Name -notmatch "key" } | Select-Object -First 1).FullName
    $caKey  = (Get-ChildItem $prod | Where-Object { $_.Name -match "ca.*key" } | Select-Object -First 1).FullName
    $relay.enroll | Add-Member -NotePropertyName ca_cert -NotePropertyValue $caCert -Force
    $relay.enroll | Add-Member -NotePropertyName ca_key -NotePropertyValue $caKey -Force
}
$relay.enroll | Add-Member -NotePropertyName e2e_key -NotePropertyValue $cli.e2e_key -Force
$relay.enroll | Add-Member -NotePropertyName bin_dir -NotePropertyValue $bin -Force
$relay.enroll | Add-Member -NotePropertyName state_file -NotePropertyValue (Join-Path $prod "tokens.json") -Force
$relay.enroll | Add-Member -NotePropertyName max_nodes -NotePropertyValue 40 -Force
Write-NoBom $relayPath ($relay | ConvertTo-Json -Depth 8)

# --- 3. public wizard share (stable across reruns while it stays up) ---------
$pubFile = Join-Path $prod "zrok-public.json"
$pubUrl = $null
if (Test-Path $pubFile) {
    $prev = Get-Content $pubFile -Raw | ConvertFrom-Json
    if ($prev.url) {
        # A live reuse requires OUR backend answer, not zrok's error page.
        if (HttpOk "$($prev.url)/healthz" "ok" 20) {
            $pubUrl = $prev.url; Note "reusing public wizard share: $pubUrl"
        }
    }
}
if (-not $pubUrl) {
    # The wizard share is PINNED to its zrok name (public:do591xskc0aa): the
    # name is released from any backendless share, re-reserved, and a fresh
    # share is bound under the SAME name, so the URL never changes.
    Note "republishing the pinned public wizard share (URL is preserved)..."
    $env:ZROK_HOME = $ZrokHome
    $pubLog = Join-Path $logs "zrok-public.log"
    $pubErr = Join-Path $logs "zrok-public.err.log"
    # The zrok controller occasionally answers the first ziti authenticate with
    # a transient EOF, exactly like the private share; retry the whole publish.
    $pubUrl = $null
    $pubProc = $null
    for ($attempt = 1; $attempt -le 4; $attempt++) {
        if ($pubProc) {
            Stop-Process -Id $pubProc.Id -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 2
        }
        if ($attempt -gt 1) { Note "retrying public share publish (attempt $attempt)..." }
        # zrok2 reports already-satisfied states on stderr ("name exists" 409,
        # "share not held by a live share"); under EAP=Stop PS 5.1 turns redirected
        # stderr into a terminating NativeCommandError, which killed every
        # post-reboot bring-up at exactly this step. Tolerate both calls and judge
        # success by the share answering below.
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            & $Zrok2Exe delete share public:do591xskc0aa 2>&1 | Out-Null
            & $Zrok2Exe create name do591xskc0aa 2>&1 | Out-Null
        } finally {
            $ErrorActionPreference = $prevEap
        }
        Remove-Item -LiteralPath $pubLog, $pubErr -ErrorAction SilentlyContinue
        $pubProc = Start-Process -FilePath $Zrok2Exe -ArgumentList "share public -n public:do591xskc0aa --headless --open 127.0.0.1:18083" -WindowStyle Hidden `
            -RedirectStandardOutput $pubLog -RedirectStandardError $pubErr -PassThru
        for ($i = 0; $i -lt 30; $i++) {
            Start-Sleep -Seconds 2
            if (Test-Path $pubLog) {
                $logText = Get-Content $pubLog -Raw -ErrorAction SilentlyContinue
                if ($logText) {
                    # v2 headless prints the endpoint hostname with or without scheme.
                    $m = [regex]::Match($logText, "https://[A-Za-z0-9.-]+")
                    if ($m.Success) { $pubUrl = $m.Value; break }
                    $m = [regex]::Match($logText, "[A-Za-z0-9-]+\.shares\.zrok\.io")
                    if ($m.Success) { $pubUrl = "https://" + $m.Value; break }
                }
            }
            if ($pubProc.HasExited) { break }
        }
        if ($pubUrl) { break }
    }
    if (-not $pubUrl) {
        # The wizard share is not on the data path. Never abort bring-up here:
        # leaving the client down with the system proxy still pointing at it
        # would make the PC look offline even though Wi-Fi works.
        $pubUrl = $existingBase
        Note "WARNING: zrok public share did not confirm; keeping existing base URL ($pubUrl). See $pubErr"
    } else {
        Write-NoBom $pubFile (@{ url = $pubUrl; created_utc = (Get-Date).ToUniversalTime().ToString("o") } | ConvertTo-Json)
        Note "public wizard share: $pubUrl"
    }
}
if ($pubUrl -match '^https://') {
    $relay.enroll | Add-Member -NotePropertyName base_url -NotePropertyValue $pubUrl -Force
    Write-NoBom $relayPath ($relay | ConvertTo-Json -Depth 8)
} else {
    Note "WARNING: no confirmed HTTPS wizard URL; keeping relay.enroll.base_url unchanged"
}

# --- 4. relay + private share ------------------------------------------------
# Allow enrolled LAN nodes to reach the data port. Scope it to the local subnet
# and every profile: home Wi-Fi often reports itself as Public, and a
# Private-only rule would silently not apply. The rule is best-effort: a
# non-elevated shell cannot create it, and the stack still works through zrok.
try {
    if (-not (Get-NetFirewallRule -DisplayName "Viaduct relay 7443" -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName "Viaduct relay 7443" -Direction Inbound -Action Allow `
            -Protocol TCP -LocalPort 7443 -Profile Any -RemoteAddress LocalSubnet | Out-Null
        Note "created firewall rule 'Viaduct relay 7443' (TCP 7443 from the local subnet)"
    }
} catch {
    Note "WARNING: could not create the LAN firewall rule for 7443 (run elevated to enable LAN fallback)"
}
Note "starting relay (data 0.0.0.0:7443, health 127.0.0.1:18083)..."
Start-Process -FilePath $exe -ArgumentList "relay -config `"$relayPath`"" -WindowStyle Hidden `
    -RedirectStandardOutput (Join-Path $logs "relay.log") -RedirectStandardError (Join-Path $logs "relay.err.log")

# The zrok controller occasionally times out on first auth; retry the share.
$privOk = $false
for ($attempt = 1; $attempt -le 6; $attempt++) {
    Note "starting zrok private share '$RelayShareToken' -> 127.0.0.1:7443 (attempt $attempt)..."
    $privErr = Join-Path $logs "zrok-private.err.log"
    Start-Process -FilePath $Zrok2Exe -ArgumentList "share private -s $RelayShareToken --headless 127.0.0.1:7443" -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $logs "zrok-private.log") -RedirectStandardError $privErr
    $gaveUp = $false
    for ($i = 0; $i -lt 15; $i++) {
        Start-Sleep -Seconds 4
        $errText = Get-Content $privErr -Raw -ErrorAction SilentlyContinue
        if ($errText -and $errText -match "exit status|unable to create") { $gaveUp = $true; break }
        $conn = Get-NetTCPConnection -LocalPort 7443 -State Listen -ErrorAction SilentlyContinue
        if ($conn) { $privOk = $true; break }
    }
    if ($privOk) { break }
    if (-not $gaveUp) { Start-Sleep -Seconds 10 } else { Start-Sleep -Seconds 8 }
}
if (-not $privOk) { Note "WARNING: private share did not confirm; the relay may still be reachable locally. Check $logs\zrok-private.err.log" }

# --- 4b. local access to the private share (what the local node dials) --------
# The access forwarder is owned by a watchdog loop (run-access.bat): while
# 17445 listens it idles; when the access dies it restarts it. One window
# owns the access, so reruns never stack duplicate forwarders.
$accWD = Get-CimInstance Win32_Process -Filter "Name='cmd.exe'" |
    Where-Object { $_.CommandLine -like '*run-access.bat*' }
if (-not $accWD) {
    Note "starting zrok access watchdog (run-access.bat, $RelayShareToken -> 127.0.0.1:17445)..."
    $accBat = Join-Path $prod "run-access.bat"
    Write-NoBom $accBat (@"
@echo off
:loop
%SystemRoot%\System32\netstat.exe -ano | %SystemRoot%\System32\find.exe /C /I ":17445 " >nul 2>&1
if errorlevel 1 (
  "$Zrok2Exe" access private $RelayShareToken --headless --bind 127.0.0.1:17445 >> "$logs\zrok-access.log" 2>&1
)
%SystemRoot%\System32\timeout.exe /t 5 /nobreak >nul
goto loop
"@ -replace "`r`n", "`r`n")
    Start-Process -FilePath "cmd.exe" -ArgumentList "/c `"$accBat`"" -WindowStyle Hidden
}

# --- 4c. shares watchdog (revives the private + public zrok legs) -------------
# Windows DNS hiccups drop the ziti router channels and can kill both share
# processes; run-shares.ps1 restarts the private share and re-publishes the
# public one under its pinned name (so the wizard URL never changes). One
# window owns the watchdog, so reruns never stack duplicate loops.
$shrPs1 = Join-Path $prod "run-shares.ps1"
# Always regenerate: the watchdog is code that must track this script, and a
# stale copy silently ignores mutex/republish fixes.
Write-NoBom $shrPs1 (@'
# Viaduct stack watchdog (one pass; looped by run-shares.bat).
#
# Revives every long-running production leg that a crash or a Windows DNS
# hiccup can take down:
#   - private data-path share  (token "viaduct-relay" -> 127.0.0.1:7443)
#   - public wizard share      (name "do591xskc0aa" -> 127.0.0.1:18083)
#   - relay, client and the local node (viaduct-windows-amd64.exe)
#
# zrok2 cannot re-attach a backend to an existing public share (no
# "share public -s"), so a crashed public share is RE-PUBLISHED: the name is
# released from its dead share, re-reserved, and bound to a fresh share under
# the SAME name. The wizard URL therefore never changes:
#   https://do591xskc0aa.shares.zrok.io
$ErrorActionPreference = 'SilentlyContinue'
$zrok     = 'C:\Users\kkc36\viaduct-deploy\windows\zrok2.exe'
$exe      = 'C:\Users\kkc36\viaduct\dist\viaduct-windows-amd64.exe'
$prod     = 'C:\Users\kkc36\viaduct\run\production'
$zrokHome = "$env:USERPROFILE\.zrok2"
$logs     = "$prod\logs"
$env:ZROK_HOME = $zrokHome

$zprocs = @(Get-CimInstance Win32_Process -Filter "Name='zrok2.exe'")
$vprocs = @(Get-CimInstance Win32_Process -Filter "Name='viaduct-windows-amd64.exe'")

# One pass at a time: the scheduled task and the bat loop can overlap, and
# two concurrent passes double-start processes (the loser dies on bind).
$passMu = New-Object System.Threading.Mutex($false, "Global\ViaductSharesWatchdogPass")
$pmGot = $false
try {
    $pmGot = $passMu.WaitOne(0)
} catch [System.Threading.AbandonedMutexException] {
    # The previous pass died without releasing the mutex; we now own it.
    $pmGot = $true
}
if (-not $pmGot) { exit 0 }

$hasPriv   = $zprocs | Where-Object { $_.CommandLine -like '*share private -s viaduct-relay*' }
$hasPub    = $zprocs | Where-Object { $_.CommandLine -like '*share public -n public:do591xskc0aa*' }
$hasRelay  = $vprocs | Where-Object { $_.CommandLine -like '*relay -config*' -and $_.CommandLine -like '*run\production*' }
$hasClient = $vprocs | Where-Object { $_.CommandLine -like '*client -config*' -and $_.CommandLine -like '*run\production*' }
$hasNode1  = $vprocs | Where-Object { $_.CommandLine -like '*agent -config*' -and $_.CommandLine -like '*node-sim*' }

# Full TUN mode: the phone node reaches the relay over the LAN, so zrok
# shares and local standby nodes are not needed. Starting them would add
# tunnel traffic and could fail over to this PC's own connection.
$tunActive = [bool](Get-NetAdapter -Name 'Viaduct' -ErrorAction SilentlyContinue)

# Self-repair: a bring-up that died mid-flight can leave enroll.base_url as
# PENDING (the relay refuses to start on it). Heal from the last confirmed
# wizard URL so the relay comes back on this pass instead of crash-looping.
$relayCfgPath = "$prod\relay.json"
try {
    $relayCfg = Get-Content $relayCfgPath -Raw | ConvertFrom-Json
    if ($relayCfg.enroll.base_url -and $relayCfg.enroll.base_url -notmatch '^https://') {
        $pubCfg = Get-Content "$prod\zrok-public.json" -Raw | ConvertFrom-Json
        if ($pubCfg.url -match '^https://') {
            $relayCfg.enroll.base_url = $pubCfg.url
            [System.IO.File]::WriteAllText($relayCfgPath, ($relayCfg | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
            Write-Output ("{0}: repaired enroll.base_url from zrok-public.json" -f (Get-Date -Format o))
        }
    }
} catch { }

if (-not $hasPriv -and -not $tunActive) {
    Start-Process -FilePath $zrok `
        -ArgumentList 'share private -s viaduct-relay --headless 127.0.0.1:7443' `
        -WindowStyle Hidden `
        -RedirectStandardOutput "$logs\zrok-private.log" `
        -RedirectStandardError "$logs\zrok-private.err.log"
    Write-Output ("{0}: restarted private share (viaduct-relay)" -f (Get-Date -Format o))
}

if (-not $hasPub -and -not $tunActive) {
    # Release the wizard name from its backendless share, re-reserve it, and
    # republish a fresh share bound to the same name (same public URL).
    & $zrok delete share public:do591xskc0aa 2>&1 | Out-Null
    & $zrok create name do591xskc0aa 2>&1 | Out-Null
    Start-Process -FilePath $zrok `
        -ArgumentList 'share public -n public:do591xskc0aa --headless --open 127.0.0.1:18083' `
        -WindowStyle Hidden `
        -RedirectStandardOutput "$logs\zrok-public.log" `
        -RedirectStandardError "$logs\zrok-public.err.log"
    Write-Output ("{0}: republished public share do591xskc0aa" -f (Get-Date -Format o))
}

if (-not $hasRelay) {
    Start-Process -FilePath $exe `
        -ArgumentList ('relay -config "{0}\relay.json"' -f $prod) `
        -WindowStyle Hidden `
        -RedirectStandardOutput "$logs\relay.log" `
        -RedirectStandardError "$logs\relay.err.log"
    Write-Output ("{0}: restarted relay" -f (Get-Date -Format o))
}

if (-not $hasClient) {
    Start-Process -FilePath $exe `
        -ArgumentList ('client -config "{0}\client.json"' -f $prod) `
        -WindowStyle Hidden `
        -RedirectStandardOutput "$logs\client.log" `
        -RedirectStandardError "$logs\client.err.log"
    Write-Output ("{0}: restarted client" -f (Get-Date -Format o))
}

if (-not $hasNode1 -and -not $tunActive) {
    Start-Process -FilePath $exe `
        -ArgumentList ('agent -config "{0}\node-sim\agent.json"' -f $prod) `
        -WindowStyle Hidden `
        -RedirectStandardOutput "$prod\node-sim\agent.log" `
        -RedirectStandardError "$prod\node-sim\agent.err"
    Write-Output ("{0}: restarted node-1" -f (Get-Date -Format o))
}

# Enrolled local node (node-16): revive its supervisor loop if this host has
# one. Only the loop needs watchdogging - it restarts the agent itself. Its
# own run-zrok.bat would fight the stack access leg for 17445, so it is
# deliberately not started here.
$nodeLoop = Get-CimInstance Win32_Process -Filter "Name='cmd.exe'" |
    Where-Object { $_.CommandLine -like '*ViaductNode*run-viaduct.bat*' }
if (-not $nodeLoop -and -not $tunActive) {
    $nodeBat = "$env:LOCALAPPDATA\ViaductNode\run-viaduct.bat"
    if (Test-Path $nodeBat) {
        Start-Process cmd -ArgumentList "/c", $nodeBat -WindowStyle Hidden
        Write-Output ("{0}: restarted local node supervisor (ViaductNode)" -f (Get-Date -Format o))
    }
}
'@)
$shrBat = Join-Path $prod "run-shares.bat"
$shrBatText = @'
@echo off
rem single-instance guard: bail if another loop is already alive
powershell -NoProfile -Command "$n=@(Get-CimInstance Win32_Process -Filter \"Name='cmd.exe'\" | Where-Object { $_.CommandLine -like '*run-shares.bat*' }).Count; if ($n -gt 1) { exit 9 }"
if errorlevel 9 exit /b 9
:loop
powershell -NoProfile -ExecutionPolicy Bypass -File "__PROD__\run-shares.ps1" >> "__LOGS__\run-shares.log" 2>&1
%SystemRoot%\System32\timeout.exe /t 10 /nobreak >nul
goto loop
'@
Write-NoBom $shrBat ($shrBatText.Replace('__PROD__', $prod).Replace('__LOGS__', $logs))
$shrWD = Get-CimInstance Win32_Process -Filter "Name='cmd.exe'" |
    Where-Object { $_.CommandLine -like '*run-shares.bat*' }
if (-not $shrWD) {
    Note "starting zrok shares watchdog (run-shares.bat)..."
    Start-Process cmd -ArgumentList "/c", (Join-Path $prod "run-shares.bat") -WindowStyle Hidden
}
if (-not (Get-NetTCPConnection -LocalPort 17445 -State Listen -ErrorAction SilentlyContinue)) {
    $accOk = $false
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Seconds 2
        if (Get-NetTCPConnection -LocalPort 17445 -State Listen -ErrorAction SilentlyContinue) { $accOk = $true; break }
    }
    if (-not $accOk) { Note "WARNING: local access on 17445 did not come up; the local node cannot reach the relay until it does. Check $logs\zrok-access.err.log" }
} else {
    Note "local access 17445 already listening."
}

# --- 5b. public wizard gate (needs the relay up behind it) --------------------
$pubUp = $false
for ($i = 0; $i -lt 20; $i++) {
    Start-Sleep -Seconds 3
    if (HttpOk "$pubUrl/healthz" "ok" 12) { $pubUp = $true; break }
}
if (-not $pubUp) { Note "WARNING: wizard URL not confirming yet: $pubUrl (zrok frontends can lag); links still mint." }

# --- 5. health gates -----------------------------------------------------------
$ok = $false
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Seconds 2
    if (HttpOk "http://127.0.0.1:18083/healthz" "ok" 5) { $ok = $true; break }
}
if (-not $ok) { Die "relay health never came up; see $logs\relay.err.log" }
$zAlive = Get-Process zrok2 -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Zrok2Exe }
if (-not $zAlive) { Note "WARNING: no zrok2 share process visible; check $logs\zrok-private.err.log" }

# --- 5c. your client (SOCKS5 + dashboard) --------------------------------------
if (Get-NetTCPConnection -LocalPort 18799 -State Listen -ErrorAction SilentlyContinue) {
    Note "client already running (dashboard listening on 18799)."
} else {
    Note "starting client (SOCKS5 127.0.0.1:11090, HTTP proxy 127.0.0.1:11091, dashboard http://127.0.0.1:18799)..."
    Start-Process -FilePath $exe -ArgumentList "client -config `"$clientPath`"" -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $logs "client.log") -RedirectStandardError (Join-Path $logs "client.err.log")
    $cliOk = $false
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Seconds 2
        if (Get-NetTCPConnection -LocalPort 18799 -State Listen -ErrorAction SilentlyContinue) { $cliOk = $true; break }
    }
    if (-not $cliOk) { Note "WARNING: client dashboard did not come up; see $logs\client.err.log" }
}

# --- 5d. the local node (node-1), so the tunnel works before friends enroll ----
$nodeCfg = Join-Path $prod "node-sim\agent.json"
if (Test-Path $nodeCfg) {
    if (Get-NetTCPConnection -LocalPort 18093 -State Listen -ErrorAction SilentlyContinue) {
        Note "local node-1 already running (stats on 18093)."
    } else {
        Note "starting local node-1 (dials the relay through zrok access 17445)..."
        Start-Process -FilePath $exe -ArgumentList "agent -config `"$nodeCfg`"" -WindowStyle Hidden `
            -RedirectStandardOutput (Join-Path $prod "node-sim\agent.log") -RedirectStandardError (Join-Path $prod "node-sim\agent.err")
        $nodeOk = $false
        for ($i = 0; $i -lt 20; $i++) {
            Start-Sleep -Seconds 2
            if (Get-NetTCPConnection -LocalPort 18093 -State Listen -ErrorAction SilentlyContinue) { $nodeOk = $true; break }
        }
        if (-not $nodeOk) { Note "WARNING: local node stats never came up; see node-sim\agent.err" }
    }
}

# --- 5e. the enrolled local node (node-16), if this host has one --------------
# Its supervisor (run-viaduct.bat) loops the agent every 5s, so only the loop
# itself needs reviving after a reboot. Its own run-zrok.bat would fight the
# stack's access leg for 127.0.0.1:17445, so it is deliberately NOT started
# here; the shared access leg (4b) serves every local node.
$nodeDir = Join-Path $env:LOCALAPPDATA "ViaductNode"
if (Test-Path (Join-Path $nodeDir "run-viaduct.bat")) {
    $nodeLoop = Get-CimInstance Win32_Process -Filter "Name='cmd.exe'" |
        Where-Object { $_.CommandLine -like '*run-viaduct.bat*' }
    if (-not $nodeLoop) {
        Note "starting enrolled local node supervisor (ViaductNode run-viaduct.bat)..."
        Start-Process cmd -ArgumentList "/c", (Join-Path $nodeDir "run-viaduct.bat") -WindowStyle Hidden
    } else {
        Note "enrolled local node supervisor already running."
    }
}

# --- 6. mint wizard links -------------------------------------------------------
Note "minting $Links wizard links..."
$linksOut = & $exe enroll -config $relayPath -n $Links | Out-String
Write-Output ""
Write-Output "================ VIADUCT PRODUCTION IS UP ================"
Write-Output $linksOut
Write-Output "Client + dashboard: http://127.0.0.1:18799   SOCKS5: 127.0.0.1:11090"
Write-Output "HTTP proxy / Windows system proxy: 127.0.0.1:11091"
Write-Output "Local node-1 stats: http://127.0.0.1:18093/stats"
Write-Output "Queue status: $pubUrl/q"
Write-Output "Logs: $logs"
Write-Output "=========================================================="
