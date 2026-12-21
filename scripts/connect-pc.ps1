# Start or stop the Viaduct client on demand.
# While it runs, this PC uses Viaduct for internet like a network link: the
# Windows system proxy and the user proxy variables point to the local HTTP
# proxy 127.0.0.1:11091, and traffic exits through the phone node when it is
# healthy. If the phone or relay is unavailable, traffic falls back to this
# PC's own internet. A clean stop restores the previous proxy settings.
#
# -Auto and -Watch are used by the scheduled tasks from
# install-autoconnect.ps1. They stay quiet, log to autoconnect.log, and refuse
# to start unless connect_policy is tunnel_fallback (so a strict tunnel can
# never cut the PC off).
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\connect-pc.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\connect-pc.ps1 -Status
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\connect-pc.ps1 -Stop
param(
    [switch]$Stop,
    [switch]$Status,
    [switch]$Auto,
    [switch]$Watch,
    [switch]$SendBreak,
    [int]$TargetPid = 0,
    [string]$ConfigDir = (Join-Path $PSScriptRoot "..\run\phone-test"),
    [string]$HotspotSsid = "Viaduct",
    [switch]$NoWifiJoin
)
$ErrorActionPreference = "Stop"
$ConfigDir = (Resolve-Path $ConfigDir).Path
$exe = Join-Path $ConfigDir "viaduct-client.exe"
$config = "client-tunnel.json"
$pidFile = Join-Path $ConfigDir "client-daily.pid"
$statusUrl = "http://127.0.0.1:8787/api/status"
$autoLog = Join-Path $ConfigDir "autoconnect.log"

function Write-AutoLog {
    param([string]$Message)
    if (-not ($Auto -or $Watch)) { return }
    try {
        $fi = Get-Item $autoLog -ErrorAction SilentlyContinue
        if ($fi -and $fi.Length -gt 262144) {
            Move-Item -Force $autoLog "$autoLog.1" -ErrorAction SilentlyContinue
        }
        $line = "{0} {1}" -f (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"), $Message
        [System.IO.File]::AppendAllText($autoLog, $line + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
    } catch { }
}

function Get-ClientStatus {
    try {
        return Invoke-RestMethod -Uri $statusUrl -TimeoutSec 3
    } catch {
        return $null
    }
}

function Get-RunningPid {
    if (-not (Test-Path $pidFile)) { return $null }
    $id = (Get-Content $pidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
    if (-not $id) { return $null }
    $proc = Get-Process -Id ([int]$id) -ErrorAction SilentlyContinue
    if ($proc -and $proc.ProcessName -like "viaduct-client*") { return [int]$id }
    return $null
}

function Get-WifiInfo {
    $out = & netsh wlan show interfaces 2>$null
    if ($LASTEXITCODE -ne 0) { return $null }
    $name = ""
    $state = ""
    $ssid = ""
    foreach ($line in $out) {
        if ($line -match '^\s*Name\s*:\s*(.+?)\s*$') { $name = $Matches[1] }
        elseif ($line -match '^\s*State\s*:\s*(.+?)\s*$') { $state = $Matches[1] }
        elseif ($line -match '^\s*SSID\s*:\s*(.+?)\s*$') { $ssid = $Matches[1] }
    }
    if (-not $name) { return $null }
    [pscustomobject]@{ Name = $name; State = $state; Ssid = $ssid }
}

function Ensure-ViaductWifi {
    if ($NoWifiJoin -or -not $HotspotSsid) { return }
    $profiles = & netsh wlan show profiles name="$HotspotSsid" 2>$null
    if ($LASTEXITCODE -ne 0 -or (($profiles -join "`n") -notmatch [regex]::Escape($HotspotSsid))) {
        return
    }
    $wifi = Get-WifiInfo
    if ($wifi -and ($wifi.Ssid -eq $HotspotSsid)) { return }
    $nets = & netsh wlan show networks mode=ssid 2>$null
    if ($LASTEXITCODE -ne 0 -or (($nets -join "`n") -notmatch ("SSID\s+\d+\s*:\s*" + [regex]::Escape($HotspotSsid) + "\s*(\r?\n|$)"))) {
        return
    }
    Write-AutoLog "hotspot SSID '$HotspotSsid' is in range; requesting Windows Wi-Fi join"
    & netsh wlan connect name="$HotspotSsid" ssid="$HotspotSsid" 2>$null | Out-Null
    # Let DHCP and the default gateway settle before resolving the relay.
    for ($i = 0; $i -lt 8; $i++) {
        Start-Sleep -Milliseconds 750
        $wifi = Get-WifiInfo
        if ($wifi -and ($wifi.Ssid -eq $HotspotSsid)) { break }
    }
}

function Get-HotspotGateway([string]$IfaceName) {
    if (-not $IfaceName) { return $null }
    try {
        $cfg = Get-NetIPConfiguration -InterfaceAlias $IfaceName -ErrorAction Stop
        foreach ($gw in @($cfg.IPv4DefaultGateway)) {
            if ($gw -and $gw.NextHop -and ($gw.NextHop -notmatch ':')) { return [string]$gw.NextHop }
        }
    } catch { }
    try {
        $route = Get-NetRoute -InterfaceAlias $IfaceName -DestinationPrefix "0.0.0.0/0" -ErrorAction Stop |
            Where-Object { $_.NextHop -and $_.NextHop -ne "0.0.0.0" } | Select-Object -First 1
        if ($route) { return [string]$route.NextHop }
    } catch { }
    return $null
}

# When the PC is joined to the phone hotspot, the relay address is the phone's
# hotspot gateway. Android may pick a different private subnet on each hotspot
# start, so the relay config is rebuilt from client-hotspot.template.json
# whenever the gateway changes. The TLS name stays "viaduct.hotspot".
function Resolve-HotspotConfig {
    $templatePath = Join-Path $ConfigDir "client-hotspot.template.json"
    $cfgPath = Join-Path $ConfigDir $config
    if (-not (Test-Path $templatePath)) { return $null }
    $wifi = Get-WifiInfo
    if (-not $wifi -or ($wifi.Ssid -ne $HotspotSsid)) { return $null }
    $gateway = $null
    for ($i = 0; $i -lt 8; $i++) {
        $gateway = Get-HotspotGateway $wifi.Name
        if ($gateway) { break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $gateway) {
        Write-AutoLog "hotspot SSID '$HotspotSsid' is connected but no IPv4 gateway was found"
        return $null
    }
    try {
        $tpl = Get-Content -Path $templatePath -Raw | ConvertFrom-Json
    } catch {
        Write-AutoLog "hotspot template is unreadable: $($_.Exception.Message)"
        return $null
    }
    $port = "48450"
    if ($tpl.relay -match ':(\d+)$') { $port = $Matches[1] }
    $tpl.relay = "${gateway}:${port}"
    $tpl.server_name = "viaduct.hotspot"
    $newJson = ($tpl | ConvertTo-Json -Depth 12) + "`n"
    $oldJson = ""
    if (Test-Path $cfgPath) {
        $oldJson = Get-Content -Path $cfgPath -Raw -ErrorAction SilentlyContinue
    }
    $changed = $false
    try {
        $old = $oldJson | ConvertFrom-Json
        if (($old.relay -ne $tpl.relay) -or ($old.server_name -ne $tpl.server_name)) { $changed = $true }
    } catch { $changed = $true }
    if ($changed) {
        $tmpCfg = "$cfgPath.tmp"
        [System.IO.File]::WriteAllText($tmpCfg, $newJson, (New-Object System.Text.UTF8Encoding($false)))
        Move-Item -Force $tmpCfg $cfgPath
    }
    return [pscustomobject]@{ Gateway = $gateway; Relay = $tpl.relay; Changed = $changed }
}

# Scheduled-task entry points. They never start a strict tunnel because that
# mode has no direct fallback and could leave the PC without internet.
if ($Auto -or $Watch) {
    if ($Auto) {
        Ensure-ViaductWifi
        $resolved = Resolve-HotspotConfig
        if ($resolved) {
            Write-AutoLog "hotspot relay resolved gateway=$($resolved.Gateway) relay=$($resolved.Relay) changed=$($resolved.Changed)"
            if ($resolved.Changed) {
                $oldPid = Get-RunningPid
                if ($oldPid) {
                    Write-AutoLog "restarting client for new hotspot gateway (pid=$oldPid)"
                    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$PSCommandPath" -Stop -ConfigDir "$ConfigDir" 2>$null | Out-Null
                }
            }
        }
    } else {
        Resolve-HotspotConfig | Out-Null
    }
    $policy = $null
    try {
        $cfgObj = Get-Content -Path (Join-Path $ConfigDir $config) -Raw | ConvertFrom-Json
        $policy = $cfgObj.connect_policy
    } catch { }
    if ($policy -ne "tunnel_fallback") {
        Write-AutoLog "skip: connect_policy is '$policy', expected tunnel_fallback"
        exit 0
    }
    $existing = Get-RunningPid
    if ($existing) {
        if ($Auto) { Write-AutoLog "already running pid=$existing" }
        exit 0
    }
    if ($Watch) {
        $reg = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
        $enabled = $false
        $server = ""
        if ($reg) {
            try { $enabled = ([int]$reg.ProxyEnable -eq 1) } catch { $enabled = $false }
            $server = [string]$reg.ProxyServer
        }
        if ((-not $enabled) -or ($server -notmatch '127\.0\.0\.1:11091')) {
            exit 0
        }
        Write-AutoLog "watchdog: stale Viaduct proxy detected; starting client"
    } else {
        Write-AutoLog "auto: network or logon trigger; starting client"
    }
}

# Send CTRL_BREAK to the hidden client's console so it stops cleanly and
# restores the Windows proxy settings. Runs in a child process so this
# script keeps its own console and output.
if ($SendBreak) {
    Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class ViaductCtrlStop {
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool FreeConsole();
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool AttachConsole(uint dwProcessId);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool GenerateConsoleCtrlEvent(uint dwCtrlEvent, uint dwProcessGroupId);
  [DllImport("kernel32.dll", SetLastError=true)] public static extern bool SetConsoleCtrlHandler(IntPtr handler, bool add);
}
"@
    [ViaductCtrlStop]::FreeConsole() | Out-Null
    if ([ViaductCtrlStop]::AttachConsole([uint32]$TargetPid)) {
        [ViaductCtrlStop]::SetConsoleCtrlHandler([IntPtr]::Zero, $true) | Out-Null
        [ViaductCtrlStop]::GenerateConsoleCtrlEvent(1, 0) | Out-Null
        Start-Sleep -Milliseconds 1000
        [ViaductCtrlStop]::FreeConsole() | Out-Null
    }
    exit 0
}

function Show-Status($st) {
    if (-not $st) {
        Write-Host "Client is not running (no dashboard on 127.0.0.1:8787)."
        return
    }
    $relay = $st.relay
    Write-Host "connected=$($st.connected) session_active=$($st.session_active) policy=$($st.connect_policy)"
    Write-Host "traffic_path=$($st.active_path) $($st.path_reason)"
    Write-Host "direct_fallbacks=$($st.direct_fallbacks) direct_active=$($st.direct_active)"
    Write-Host "windows_proxy=$($st.system_proxy_active) env_proxy=$($st.system_env_proxy_active)"
    if ($relay) {
        Write-Host "relay: agent_connected=$($relay.agent_connected) client_connected=$($relay.client_connected) paired=$($relay.paired)"
        if ($relay.agent) {
            $ag = $relay.agent
            Write-Host "node: connected=$($ag.connected) egress_ok=$($ag.egress_ok) active_channels=$($ag.active_channels)"
        }
    }
}

if ($Stop) {
    $id = Get-RunningPid
    if ($id) {
        $helper = Start-Process -FilePath "powershell.exe" -ArgumentList @(
            "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"",
            "-SendBreak", "-TargetPid", "$id"
        ) -WindowStyle Hidden -PassThru
        $helper.WaitForExit(10000) | Out-Null
        $stopped = $false
        for ($i = 0; $i -lt 20; $i++) {
            Start-Sleep -Milliseconds 500
            if (-not (Get-Process -Id $id -ErrorAction SilentlyContinue)) { $stopped = $true; break }
        }
        if (-not $stopped) {
            Stop-Process -Id $id -Force -ErrorAction SilentlyContinue
            Write-Host "Client did not stop cleanly; killed PID $id. Previous proxy settings will be restored on the next start."
        } else {
            Write-Host "Client stopped cleanly (PID $id)."
        }
        Remove-Item $pidFile -ErrorAction SilentlyContinue
        $proxyEnable = (Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name ProxyEnable -ErrorAction SilentlyContinue).ProxyEnable
        $envProxy = [Environment]::GetEnvironmentVariable('HTTP_PROXY', 'User')
        Write-Host "Windows system proxy after stop: ProxyEnable=$proxyEnable  user HTTP_PROXY=$envProxy"
    } else {
        Remove-Item $pidFile -ErrorAction SilentlyContinue
        Write-Host "Client is not running."
    }
    exit 0
}

if ($Status) {
    Show-Status (Get-ClientStatus)
    exit 0
}

# Manual start: if this PC is already on the phone hotspot, use its gateway.
if (-not $Auto -and -not $Watch) {
    $resolved = Resolve-HotspotConfig
    if ($resolved) {
        Write-Host "Hotspot gateway: $($resolved.Gateway) (relay $($resolved.Relay))"
    }
}

if (-not (Test-Path $exe)) {
    Write-Error "Client binary not found: $exe"
}
if (-not (Test-Path (Join-Path $ConfigDir $config))) {
    Write-Error "Client config not found: $config in $ConfigDir"
}

$id = Get-RunningPid
if ($id) {
    Write-Host "Client already running (PID $id)."
} else {
    $log = Join-Path $ConfigDir "client-daily.log"
    $proc = Start-Process -FilePath $exe -ArgumentList @("client", "-config", $config) `
        -WorkingDirectory $ConfigDir -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput $log -RedirectStandardError "$log.err"
    Set-Content -Path $pidFile -Value $proc.Id
    Write-Host "Client started (PID $($proc.Id))."
    if ($Auto -or $Watch) { Write-AutoLog "started client pid=$($proc.Id)" }
}

$st = $null
$waitLimit = 15
if ($Auto -or $Watch) { $waitLimit = 6 }
for ($i = 0; $i -lt $waitLimit; $i++) {
    Start-Sleep -Seconds 1
    $st = Get-ClientStatus
    if ($st -and $st.connected -and $st.session_active) { break }
    if ($Auto -or $Watch) {
        if ($st -and $st.system_proxy_active) { break }
    }
    if ($i -ge 3 -and $st -and $st.connected -and $st.relay -and (-not $st.relay.agent_connected)) { break }
}

if ($Auto -or $Watch) {
    if ($st -and ($st.connected -or $st.system_proxy_active)) {
        $path = "unknown"
        if ($st.active_path) { $path = [string]$st.active_path }
        Write-AutoLog "ready connected=$($st.connected) path=$path proxy=$($st.system_proxy_active)"
        exit 0
    }
    Write-AutoLog "failed: client did not become ready"
    exit 1
}

Show-Status $st

if ($st -and $st.connected -and $st.session_active) {
    Write-Host ""
    Write-Host "This PC now uses Viaduct for internet like a network link:"
    Write-Host "  Windows system proxy: 127.0.0.1:11091 (active in browsers and apps that use it)"
    Write-Host "  New programs: HTTP_PROXY / HTTPS_PROXY = http://127.0.0.1:11091"
    Write-Host "  SOCKS5:     127.0.0.1:1080"
    Write-Host "  HTTP proxy: 127.0.0.1:11091"
    Write-Host "  Egress node: the phone relay (byte counters on the dashboard)"
    Write-Host "  If the phone hotspot or relay goes offline, this PC keeps using internet through its"
    Write-Host "  own network or the hotspot directly, and returns to the tunnel automatically."
    Write-Host "Dashboard: http://127.0.0.1:8787"
    Write-Host "Stop and restore normal internet with:  .\scripts\connect-pc.ps1 -Stop"
} elseif ($st -and $st.connected) {
    Write-Host ""
    Write-Host "Phone node is not connected. This PC stays online through the local proxy:"
    Write-Host "  Browsers and CLIs use the proxy on 127.0.0.1:11091."
    Write-Host "  Traffic goes directly over this PC's Wi-Fi or hotspot until the phone returns."
    Write-Host "  The switch back to the phone tunnel is automatic."
    Write-Host "Dashboard: http://127.0.0.1:8787"
    Write-Host "Stop and restore normal internet with:  .\scripts\connect-pc.ps1 -Stop"
} else {
    Write-Host ""
    Write-Host "Client is not ready. Check the dashboard and logs."
    Write-Host "Dashboard: http://127.0.0.1:8787  (stop with -Stop)"
    exit 1
}
