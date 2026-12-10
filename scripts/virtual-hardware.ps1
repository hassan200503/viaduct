[CmdletBinding()]
param(
  [string]$Stamp = (Get-Date -Format "yyyyMMdd-HHmmss"),
  [string]$Distro = "Ubuntu",
  [switch]$SkipBuild,
  [switch]$SkipBrowser,
  [switch]$StopAtEnd,
  [int64]$BaselineBytes = 8388608,
  [int]$ParallelChannels = 24
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.WebRequest]::DefaultWebProxy = New-Object Net.WebProxy

$root = Split-Path -Parent $PSScriptRoot
$runDir = Join-Path (Join-Path (Join-Path $root "run") "vhw") $Stamp
$evidenceDir = Join-Path $root "evidence"
$reportPath = Join-Path $evidenceDir "VIRTUAL_HARDWARE-$Stamp.md"
$reportLines = New-Object System.Collections.Generic.List[string]
$detailLines = New-Object System.Collections.Generic.List[string]
$script:passes = 0
$script:skips = 0
$script:failures = 0
$script:clientProc = $null

function Emit([string]$text) {
  Write-Host $text
  $reportLines.Add($text) | Out-Null
}

function Detail([string]$text) {
  foreach ($line in ($text -split "`r?`n")) {
    Write-Host "    $line"
    $detailLines.Add($line) | Out-Null
  }
}

function Note([string]$text) {
  foreach ($line in ($text -split "`r?`n")) {
    Emit "- $line"
  }
}

function Section([string]$title) {
  Emit ""
  Emit "## $title"
  Emit ""
}

function Skip([string]$name, [string]$reason) {
  $script:skips++
  Emit "- SKIP: $name ($reason)"
}

function Check {
  param([string]$Name, [scriptblock]$Body)
  $detailLines.Clear()
  Write-Host ""
  Write-Host ">>> $Name"
  try {
    & $Body
    $script:passes++
    Emit "- PASS: $Name"
    foreach ($d in $detailLines) { Emit "  - $d" }
  } catch {
    $script:failures++
    Emit "- FAIL: $Name"
    foreach ($d in $detailLines) { Emit "  - $d" }
    Emit "  - error: $($_.Exception.Message)"
    Write-Host "FAIL: $($_.Exception.Message)" -ForegroundColor Red
  }
}

function Wait-Until {
  param([scriptblock]$Condition, [int]$TimeoutSec, [string]$What)
  $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSec)
  while ([DateTime]::UtcNow -lt $deadline) {
    if (& $Condition) { return }
    Start-Sleep -Milliseconds 500
  }
  throw "timed out after ${TimeoutSec}s waiting for $What"
}

function To-WslPath([string]$path) {
  $full = [IO.Path]::GetFullPath($path)
  $drive = $full.Substring(0, 1).ToLowerInvariant()
  $rest = $full.Substring(2).Replace('\', '/')
  return "/mnt/$drive$rest"
}

function Invoke-WslExec {
  param([string]$Command)
  $previous = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    $output = & wsl.exe -d $Distro -u root -e bash -c $Command 2>&1
    $code = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $previous
  }
  $text = (($output | ForEach-Object { "$_" }) -join "`n").Trim()
  return [pscustomobject]@{ Code = $code; Output = $text }
}

function Invoke-Wsl {
  param([string]$Command)
  $r = Invoke-WslExec -Command $Command
  if ($r.Code -ne 0) {
    throw "WSL command failed ($($r.Code)): $Command`n$($r.Output)"
  }
  return $r.Output
}

function Get-ClientStatus {
  try {
    return Invoke-RestMethod -Uri "http://127.0.0.1:18787/api/status" -TimeoutSec 5
  } catch {
    return $null
  }
}

function Wait-Tunnel([int]$TimeoutSec = 90) {
  $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSec)
  while ([DateTime]::UtcNow -lt $deadline) {
    $s = Get-ClientStatus
    if ($s -and $s.connected -and $s.session_active -and $s.relay -and
        $s.relay.agent_connected -and $s.relay.client_connected -and $s.relay.paired) {
      return $s
    }
    Start-Sleep -Milliseconds 500
  }
  throw "tunnel did not become healthy within ${TimeoutSec}s"
}

function Wait-Dashboard([int]$TimeoutSec = 30) {
  Wait-Until {
    try {
      (Invoke-WebRequest -Uri "http://127.0.0.1:18787/healthz" -TimeoutSec 3 -UseBasicParsing).StatusCode -eq 200
    } catch {
      $false
    }
  } $TimeoutSec "client dashboard on 18787"
}

function New-PatternBuffer([int64]$Length) {
  $chunk = New-Object byte[] (32KB)
  for ($i = 0; $i -lt $chunk.Length; $i++) {
    $chunk[$i] = [byte](97 + ($i % 26))
  }
  $buf = New-Object byte[] $Length
  $filled = 0
  while ($filled -lt $Length) {
    $n = [Math]::Min($chunk.Length, $Length - $filled)
    [Array]::Copy($chunk, 0, $buf, $filled, $n)
    $filled += $n
  }
  return $buf
}

function Get-Sha256Bytes([byte[]]$Bytes) {
  $sha = [Security.Cryptography.SHA256]::Create()
  try {
    return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace("-", "").ToLowerInvariant()
  } finally {
    $sha.Dispose()
  }
}

function Invoke-Curl {
  param([string]$Url, [string]$OutFile)
  & $script:curlExe --silent --show-error --fail --connect-timeout 10 --max-time 300 `
    --socks5-hostname 127.0.0.1:11080 -o $OutFile $Url
  if ($LASTEXITCODE -ne 0) {
    throw "curl exit $LASTEXITCODE for $Url"
  }
}

function Assert-TunnelDownload([int64]$Length) {
  $out = Join-Path $runDir ("download-{0}.bin" -f $Length)
  $url = "http://origin.test:19000/bytes?n=$Length"
  Invoke-Curl -Url $url -OutFile $out
  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $out).Hash.ToLowerInvariant()
  $expected = Get-Sha256Bytes (New-PatternBuffer $Length)
  if ($actual -ne $expected) {
    throw "payload hash mismatch for $Length bytes: got $actual want $expected"
  }
  Detail "downloaded $Length bytes through the tunnel, sha256=$actual"
}

function Start-WslKeeper {
  $existing = Get-CimInstance Win32_Process -Filter "Name='wsl.exe'" | Where-Object {
    $_.CommandLine -like "*sleep 2147483647*" -and $_.CommandLine -like "*$Distro*"
  } | Select-Object -First 1
  if ($existing) {
    $script:wslKeeperPid = $existing.ProcessId
    return
  }
  $proc = Start-Process -FilePath "wsl.exe" `
    -ArgumentList "-d $Distro -u root -e sleep 2147483647" `
    -WindowStyle Hidden -PassThru
  $script:wslKeeperPid = $proc.Id
  Start-Sleep -Seconds 1
  if ($proc.HasExited) { throw "the WSL keeper session exited immediately" }
}

function Stop-WslKeeper {
  if ($script:wslKeeperPid) {
    Stop-Process -Id $script:wslKeeperPid -Force -ErrorAction SilentlyContinue
    $script:wslKeeperPid = $null
  }
}

function Start-Client {
  if ($script:clientProc -and -not $script:clientProc.HasExited) {
    return
  }
  $out = Join-Path $runDir "client.stdout.log"
  $err = Join-Path $runDir "client.stderr.log"
  $script:clientProc = Start-Process -FilePath $script:winExe `
    -ArgumentList @("client", "-config", $script:clientCfg) `
    -RedirectStandardOutput $out -RedirectStandardError $err `
    -PassThru -WindowStyle Hidden
  Detail "started Windows client pid $($script:clientProc.Id)"
}

function Stop-Client {
  if ($script:clientProc -and -not $script:clientProc.HasExited) {
    Stop-Process -Id $script:clientProc.Id -Force
    Wait-Process -Id $script:clientProc.Id -Timeout 15 -ErrorAction SilentlyContinue
    Detail "stopped Windows client pid $($script:clientProc.Id)"
  }
  $script:clientProc = $null
}

function Read-TextFileWithRetry {
  param([string]$Path, [int]$TimeoutSec = 15)
  $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSec)
  while ($true) {
    try {
      if (Test-Path -LiteralPath $Path) {
        return [IO.File]::ReadAllText($Path)
      }
    } catch [IO.IOException] {
    }
    if ([DateTime]::UtcNow -ge $deadline) { break }
    Start-Sleep -Milliseconds 200
  }
  if (Test-Path -LiteralPath $Path) { return [IO.File]::ReadAllText($Path) }
  return ""
}

function Invoke-Browser {
  param([string[]]$BrowserArgs, [string]$OutFile, [int]$TimeoutSec = 90)
  $stderrFile = "$OutFile.stderr"
  $proc = Start-Process -FilePath $script:browserExe -ArgumentList $BrowserArgs `
    -RedirectStandardOutput $OutFile -RedirectStandardError $stderrFile `
    -PassThru -WindowStyle Hidden
  if (-not $proc.WaitForExit($TimeoutSec * 1000)) {
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    throw "browser timed out after ${TimeoutSec}s"
  }
  Start-Sleep -Milliseconds 300
  $text = Read-TextFileWithRetry -Path $OutFile
  $errText = Read-TextFileWithRetry -Path $stderrFile
  return [pscustomobject]@{ Code = $proc.ExitCode; Text = $text; ErrorText = $errText }
}

try {
  $utc = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
  Emit "# Viaduct Virtual Hardware Validation - $Stamp"
  Emit ""
  Emit "Generated: $utc"
  Emit ""
  Emit "Hardware-free replica of the RUNBOOK deployment: the agent is the real"
  Emit "linux/arm64 binary running under systemd inside WSL (qemu-user binfmt),"
  Emit "the relay/origin/impairment proxy run in WSL, the client is the real"
  Emit "Windows binary, and the browser reaches a deterministic origin through"
  Emit "SOCKS5, mTLS and the relay."
  Emit ""

  New-Item -ItemType Directory -Force -Path $runDir | Out-Null
  New-Item -ItemType Directory -Force -Path $evidenceDir | Out-Null
  $script:runDir = $runDir

  Section "Environment"
  Note "PowerShell $($PSVersionTable.PSVersion)"
  Note "Host OS: $((Get-CimInstance Win32_OperatingSystem).Caption)"
  Note "Working copy: $root"
  Note "Run directory: $runDir"
  $goVersion = (& go version 2>&1 | Out-String).Trim()
  Note $goVersion
  $wslVersion = ((& wsl.exe --version 2>&1 | Out-String) -replace "`0", "").Trim()
  Note $wslVersion
  $uname = Invoke-Wsl "uname -a"
  Note $uname
  Note "WSL CPUs: $(Invoke-Wsl 'nproc')"
  $qemuVer = Invoke-WslExec "qemu-aarch64 -version"
  if ($qemuVer.Code -eq 0) { Note (($qemuVer.Output -split "`n")[0]) }
  $curlCmd = Get-Command curl.exe -ErrorAction SilentlyContinue
  if (-not $curlCmd) { throw "curl.exe not found" }
  $script:curlExe = $curlCmd.Source
  Note "curl: $($script:curlExe)"

  $programRoots = @(${env:ProgramFiles(x86)}, $env:ProgramFiles) | Where-Object { $_ }
  $browserCandidates = @()
  foreach ($base in $programRoots) {
    $browserCandidates += (Join-Path $base "Microsoft\Edge\Application\msedge.exe")
    $browserCandidates += (Join-Path $base "Google\Chrome\Application\chrome.exe")
  }
  $script:browserExe = $browserCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
  if ($script:browserExe) {
    Note "browser: $($script:browserExe) $((Get-Item -LiteralPath $script:browserExe).VersionInfo.ProductVersion)"
  } else {
    Note "browser: none found"
  }

  $bootProbe = Invoke-WslExec "systemctl disable --now viaduct-vhw-boot-test.service >/dev/null 2>&1; rm -f /etc/systemd/system/viaduct-vhw-boot-test.service; systemctl daemon-reload"
  $probeFile = Join-Path $root "run\vhw-boot-test.service"
  if (Test-Path -LiteralPath $probeFile) { Remove-Item -LiteralPath $probeFile -Force }
  Note "removed earlier boot probe unit"

  $stale = @(Get-CimInstance Win32_Process | Where-Object {
      $_.Name -eq "viaduct-windows-amd64.exe" -and $_.CommandLine -like "*run*vhw*"
    })
  foreach ($p in $stale) {
    Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
  }
  if ($stale.Count -gt 0) { Note "stopped $($stale.Count) stale harness client(s)" }

  Start-WslKeeper
  Note "WSL keeper session started (pid $($script:wslKeeperPid))"

  Section "Build"
  if (-not $SkipBuild) {
    $buildOutput = (& (Join-Path $root "scripts\build.ps1") 2>&1 | Out-String)
    Note $buildOutput
  } else {
    Note "build skipped by request"
  }

  $binDir = Join-Path $runDir "bin"
  New-Item -ItemType Directory -Force -Path $binDir | Out-Null
  $artifacts = @(
    "viaduct-linux-amd64",
    "viaduct-linux-arm64",
    "viaduct-windows-amd64.exe",
    "viaduct-origin-linux-amd64",
    "viaduct-wan-linux-amd64"
  )
  $script:winExe = Join-Path $binDir "viaduct-windows-amd64.exe"
  foreach ($name in $artifacts) {
    $src = Join-Path (Join-Path $root "dist") $name
    if (-not (Test-Path -LiteralPath $src)) { throw "missing build artifact $src" }
    $dst = Join-Path $binDir $name
    Copy-Item -LiteralPath $src -Destination $dst -Force
    Note ("{0} sha256={1}" -f $name, (Get-FileHash -Algorithm SHA256 -LiteralPath $dst).Hash.ToLowerInvariant())
  }

  $versionLine = (& $script:winExe version 2>&1 | Out-String).Trim()
  Note "client binary: $versionLine"

  Section "Fixture Generation"
  $initDir = Join-Path $runDir "init"
  & $script:winExe init --relay-host relay.vhw.test --relay-ip 127.0.0.1 `
    --relay-addr 127.0.0.1:17443 --relay-listen 127.0.0.1:17443 `
    --relay-health-listen 127.0.0.1:18081 --agent-stats-listen 127.0.0.1:18082 `
    --socks-listen 127.0.0.1:11080 --dashboard-listen 127.0.0.1:18787 `
    --out $initDir
  if ($LASTEXITCODE -ne 0) { throw "viaduct init failed" }

  $agentJson = Join-Path $initDir "agent.json"
  $agentText = [IO.File]::ReadAllText($agentJson)
  $agentText = $agentText -replace '"relay":\s*"127\.0\.0\.1:17443"', '"relay": "127.0.0.1:17444"'
  if ($agentText -notmatch '127\.0\.0\.1:17444') { throw "could not point the agent at the WAN emulator" }
  [IO.File]::WriteAllText($agentJson, $agentText, (New-Object Text.UTF8Encoding($false)))
  Note "agent.json relay -> 127.0.0.1:17444 (WAN emulator)"
  Note "client.json relay -> 127.0.0.1:17443 (direct)"

  $clientDir = Join-Path $runDir "client"
  New-Item -ItemType Directory -Force -Path $clientDir | Out-Null
  foreach ($name in @("client.json", "ca.pem", "client.pem", "client-key.pem")) {
    Copy-Item -LiteralPath (Join-Path $initDir $name) -Destination (Join-Path $clientDir $name) -Force
  }
  $script:clientCfg = Join-Path $clientDir "client.json"

  Section "Systemd Units"
  $unitDir = Join-Path $runDir "systemd"
  New-Item -ItemType Directory -Force -Path $unitDir | Out-Null
  Copy-Item -LiteralPath (Join-Path $root "deploy\systemd\viaduct-agent.service") -Destination (Join-Path $unitDir "viaduct-agent.service") -Force

  $relayUnit = @"
[Unit]
Description=Viaduct virtual-hardware relay (test-only)
Documentation=https://github.com/hassan200503/viaduct/blob/main/RUNBOOK.md
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=viaduct
Group=viaduct
WorkingDirectory=/var/lib/viaduct
ExecStart=/opt/viaduct/bin/viaduct-amd64 relay -config /etc/viaduct/relay.json
Restart=always
RestartSec=2

NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadOnlyPaths=/etc/viaduct
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
"@
  $originUnit = @"
[Unit]
Description=Viaduct virtual-hardware origin (test-only)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=viaduct
Group=viaduct
WorkingDirectory=/var/lib/viaduct
ExecStart=/opt/viaduct/bin/viaduct-origin-amd64 -listen 127.0.0.1:19000
Restart=always
RestartSec=2

NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
"@
  $wanUnit = @"
[Unit]
Description=Viaduct WAN impairment emulator (test-only)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=viaduct
Group=viaduct
WorkingDirectory=/var/lib/viaduct
ExecStart=/opt/viaduct/bin/viaduct-wan-amd64 -listen 127.0.0.1:17444 -target 127.0.0.1:17443 -latency 45ms -jitter 10ms -loss 0.01 -bandwidth 4194304
Restart=always
RestartSec=1

NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
"@
  [IO.File]::WriteAllText((Join-Path $unitDir "viaduct-vhw-relay.service"), ($relayUnit -replace "`r`n", "`n"), (New-Object Text.UTF8Encoding($false)))
  [IO.File]::WriteAllText((Join-Path $unitDir "viaduct-vhw-origin.service"), ($originUnit -replace "`r`n", "`n"), (New-Object Text.UTF8Encoding($false)))
  [IO.File]::WriteAllText((Join-Path $unitDir "viaduct-vhw-wan.service"), ($wanUnit -replace "`r`n", "`n"), (New-Object Text.UTF8Encoding($false)))
  Note "agent unit: shipped deploy/systemd/viaduct-agent.service, unchanged"
  Note "relay/origin/WAN units: generated under $unitDir"

  Section "WSL Setup"
  $runDirWsl = To-WslPath $runDir
  $setupScript = @'
set -euo pipefail
if [ "$(id -u)" -ne 0 ]; then
  echo "must run as root" >&2
  exit 1
fi
RUNDIR='__RUNDIR__'
if ! command -v curl >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq curl ca-certificates
fi
if ! command -v file >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get install -y -qq file
fi
if [ ! -e /proc/sys/fs/binfmt_misc/qemu-aarch64 ]; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq qemu-user qemu-user-binfmt
fi
mountpoint -q /proc/sys/fs/binfmt_misc || mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc
grep -q enabled /proc/sys/fs/binfmt_misc/qemu-aarch64 || systemctl restart systemd-binfmt
if ! id -u viaduct >/dev/null 2>&1; then
  useradd --system --home /var/lib/viaduct --shell /usr/sbin/nologin viaduct
fi
install -d -m 0755 /opt/viaduct /opt/viaduct/bin /var/lib/viaduct /etc/viaduct
chown -R viaduct:viaduct /var/lib/viaduct
install -m 0755 "$RUNDIR/bin/viaduct-linux-amd64" /opt/viaduct/bin/viaduct-amd64
install -m 0755 "$RUNDIR/bin/viaduct-origin-linux-amd64" /opt/viaduct/bin/viaduct-origin-amd64
install -m 0755 "$RUNDIR/bin/viaduct-wan-linux-amd64" /opt/viaduct/bin/viaduct-wan-amd64
install -m 0755 "$RUNDIR/bin/viaduct-linux-arm64" /usr/local/bin/viaduct
install -m 0600 "$RUNDIR/init/agent.json" /etc/viaduct/agent.json
install -m 0600 "$RUNDIR/init/relay.json" /etc/viaduct/relay.json
install -m 0644 "$RUNDIR/init/ca.pem" /etc/viaduct/ca.pem
install -m 0644 "$RUNDIR/init/agent.pem" /etc/viaduct/agent.pem
install -m 0600 "$RUNDIR/init/agent-key.pem" /etc/viaduct/agent-key.pem
install -m 0644 "$RUNDIR/init/relay.pem" /etc/viaduct/relay.pem
install -m 0600 "$RUNDIR/init/relay-key.pem" /etc/viaduct/relay-key.pem
chmod 0755 /etc/viaduct
chown -R viaduct:viaduct /etc/viaduct
install -m 0644 "$RUNDIR/systemd/viaduct-agent.service" /etc/systemd/system/viaduct-agent.service
install -m 0644 "$RUNDIR/systemd/viaduct-vhw-relay.service" /etc/systemd/system/viaduct-vhw-relay.service
install -m 0644 "$RUNDIR/systemd/viaduct-vhw-origin.service" /etc/systemd/system/viaduct-vhw-origin.service
install -m 0644 "$RUNDIR/systemd/viaduct-vhw-wan.service" /etc/systemd/system/viaduct-vhw-wan.service
grep -q origin.test /etc/hosts || echo 127.0.0.1 origin.test >> /etc/hosts
systemctl disable --now viaduct-vhw-boot-test.service >/dev/null 2>&1 || true
rm -f /etc/systemd/system/viaduct-vhw-boot-test.service
systemctl daemon-reload
systemctl enable viaduct-agent.service >/dev/null 2>&1
systemctl enable viaduct-vhw-relay.service viaduct-vhw-origin.service viaduct-vhw-wan.service >/dev/null 2>&1
systemctl restart viaduct-vhw-origin.service viaduct-vhw-wan.service viaduct-vhw-relay.service
systemctl restart viaduct-agent.service
echo __SETUP_OK__
'@
  $setupScript = $setupScript.Replace("__RUNDIR__", $runDirWsl) -replace "`r`n", "`n"
  $setupPath = Join-Path $runDir "wsl-setup.sh"
  [IO.File]::WriteAllText($setupPath, $setupScript, (New-Object Text.UTF8Encoding($false)))
  $setupWsl = To-WslPath $setupPath

  $setupOut = Invoke-Wsl "bash $setupWsl"
  if ($setupOut -notmatch "__SETUP_OK__") { throw "WSL setup did not finish: $setupOut" }
  Note "WSL setup completed"

  Wait-Until { (Invoke-WslExec "curl -fsS --max-time 2 -o /dev/null http://127.0.0.1:18081/healthz").Code -eq 0 } 30 "relay health endpoint"
  Wait-Until { (Invoke-WslExec "curl -fsS --max-time 2 -o /dev/null http://127.0.0.1:18082/healthz").Code -eq 0 } 30 "agent stats endpoint"
  Wait-Until { (Invoke-WslExec "curl -fsS --max-time 2 -o /dev/null http://127.0.0.1:19000/healthz").Code -eq 0 } 30 "origin health endpoint"
  Note "relay, agent stats and origin are healthy"

  Section "Agent Provenance"
  Check "agent is the linux/arm64 binary supervised by the shipped systemd unit" {
    $fileOut = Invoke-Wsl "file /usr/local/bin/viaduct"
    Detail $fileOut
    if ($fileOut -notmatch "ARM aarch64|ARM64") { throw "agent binary is not ARM64" }
    $header = Invoke-Wsl "od -An -tx1 -N20 /usr/local/bin/viaduct"
    Detail "ELF header: $header"
    if ($header -notmatch "\bb7\s+00\b") { throw "ELF e_machine is not AArch64 (0xb7)" }
    $binfmt = Invoke-Wsl "cat /proc/sys/fs/binfmt_misc/qemu-aarch64"
    if ($binfmt -notmatch "enabled") { throw "qemu-aarch64 binfmt entry is not enabled" }
    Detail ($binfmt -split "`n")[0]
    $armVersion = Invoke-Wsl "/usr/local/bin/viaduct version"
    Detail "ARM64 binary executes: $armVersion"
    $unitHashWsl = (Invoke-Wsl "sha256sum /etc/systemd/system/viaduct-agent.service").Split(" ")[0]
    $unitHashWin = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $root "deploy\systemd\viaduct-agent.service")).Hash.ToLowerInvariant()
    Detail "unit sha256 host=$unitHashWin guest=$unitHashWsl"
    if ($unitHashWsl -ne $unitHashWin) { throw "installed agent unit differs from the shipped unit" }
    $execLine = Invoke-Wsl "grep -F ExecStart=/usr/local/bin/viaduct /etc/systemd/system/viaduct-agent.service"
    Detail $execLine
    $pidValue = (Invoke-Wsl "systemctl show -p MainPID --value viaduct-agent").Trim()
    if ($pidValue -notmatch "^\d+$" -or $pidValue -eq "0") { throw "agent MainPID missing" }
    $comm = Invoke-Wsl "ps -o comm= -p $pidValue"
    $exe = Invoke-Wsl "readlink -f /proc/$pidValue/exe"
    Detail "MainPID=$pidValue comm=$comm exe=$exe"
    if ($exe -notmatch "qemu") { throw "agent is not running through qemu binfmt (exe=$exe)" }
    $journal = Invoke-Wsl "journalctl -u viaduct-agent -n 12 --no-pager"
    Detail $journal
  }

  Section "Windows Reachability"
  Check "Windows reaches the WSL relay over localhost forwarding" {
    $health = Invoke-WebRequest -Uri "http://127.0.0.1:18081/healthz" -TimeoutSec 10 -UseBasicParsing
    Detail "relay health from Windows: HTTP $($health.StatusCode)"
    $tcp = New-Object Net.Sockets.TcpClient
    try {
      $tcp.Connect("127.0.0.1", 17443)
      Detail "TCP 127.0.0.1:17443 connected from Windows"
    } finally {
      $tcp.Close()
    }
  }

  Section "Client Bring-Up"
  Check "Windows client pairs with the agent and opens SOCKS5" {
    Start-Client
    Wait-Dashboard 30
    $st = Wait-Tunnel 90
    $rs = (Invoke-Wsl "curl -fsS --max-time 3 http://127.0.0.1:18081/status") | ConvertFrom-Json
    Detail "relay view: agent_connected=$($rs.agent_connected) client_connected=$($rs.client_connected) paired=$($rs.paired)"
    if (-not ($rs.agent_connected -and $rs.client_connected -and $rs.paired)) {
      throw "relay status is not fully paired"
    }
    $as = (Invoke-Wsl "curl -fsS --max-time 3 http://127.0.0.1:18082/stats") | ConvertFrom-Json
    Detail "agent view: session_active=$($as.session_active) version=$($as.version) channels=$($as.active_channels)"
    $statusJson = $st | ConvertTo-Json -Depth 8
    [IO.File]::WriteAllText((Join-Path $runDir "client-status.json"), $statusJson, (New-Object Text.UTF8Encoding($false)))
    Detail "client status saved under $runDir"
  }

  Section "Baseline Traffic"
  Check "$([int]($BaselineBytes / 1MB)) MiB transfer is byte-exact through the impaired link" {
    Assert-TunnelDownload $BaselineBytes
  }
  Check "remote DNS resolves on the campus side" {
    $localDns = $null
    try { $localDns = Resolve-DnsName origin.test -ErrorAction Stop } catch { }
    Detail "Windows local resolution of origin.test: $(if ($localDns) { 'present' } else { 'absent' })"
    $out = Join-Path $runDir "dns-check.bin"
    Invoke-Curl -Url "http://origin.test:19000/healthz" -OutFile $out
    $body = (Get-Content -Raw -LiteralPath $out).Trim()
    if ($body -ne "origin ok") { throw "unexpected health body: $body" }
    Detail "SOCKS5 hostname request for origin.test reached the origin"
  }
  Check "4 MiB upload/echo round trip is byte-exact" {
    $payload = New-PatternBuffer (4MB)
    $upload = Join-Path $runDir "upload-4m.bin"
    $echoed = Join-Path $runDir "echo-4m.bin"
    [IO.File]::WriteAllBytes($upload, $payload)
    & $script:curlExe --silent --show-error --fail --connect-timeout 10 --max-time 300 `
      --socks5-hostname 127.0.0.1:11080 --data-binary "@$upload" -o $echoed `
      "http://origin.test:19000/echo"
    if ($LASTEXITCODE -ne 0) { throw "echo curl exit $LASTEXITCODE" }
    $want = Get-Sha256Bytes $payload
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $echoed).Hash.ToLowerInvariant()
    if ($got -ne $want) { throw "echo hash mismatch: got $got want $want" }
    Detail "4 MiB echoed byte-exactly, sha256=$got"
  }
  Check "$ParallelChannels concurrent channels carry byte-exact traffic" {
    $parallelDir = Join-Path $runDir "parallel"
    New-Item -ItemType Directory -Force -Path $parallelDir | Out-Null
    $url = "http://origin.test:19000/bytes?n=262144"
    $requested = [Math]::Min($ParallelChannels, 32)
    $jobs = @()
    for ($i = 0; $i -lt $requested; $i++) {
      $out = Join-Path $parallelDir ("ch-{0:d2}.bin" -f $i)
      $jobs += Start-Job -ScriptBlock {
        param($curl, $outFile, $target)
        & $curl --silent --show-error --fail --connect-timeout 10 --max-time 180 `
          --socks5-hostname 127.0.0.1:11080 -o $outFile $target
        [pscustomobject]@{ Code = $LASTEXITCODE; File = $outFile }
      } -ArgumentList $script:curlExe, $out, $url
    }
    $completed = @(Wait-Job -Job $jobs -Timeout 240)
    if ($completed.Count -ne $jobs.Count) {
      Stop-Job -Job $jobs -ErrorAction SilentlyContinue
      Remove-Job -Job $jobs -Force -ErrorAction SilentlyContinue
      throw "$($jobs.Count - $completed.Count) parallel channels timed out"
    }
    $results = @(Receive-Job -Job $jobs)
    Remove-Job -Job $jobs -Force
    $bad = @($results | Where-Object { $_.Code -ne 0 })
    if ($bad.Count -gt 0) { throw "$($bad.Count) parallel curl invocations failed" }
    $expected = Get-Sha256Bytes (New-PatternBuffer 262144)
    foreach ($r in $results) {
      $h = (Get-FileHash -Algorithm SHA256 -LiteralPath $r.File).Hash.ToLowerInvariant()
      if ($h -ne $expected) { throw "channel $($r.File) payload mismatch" }
    }
    Detail "$($results.Count) channels x 256 KiB verified, sha256=$expected"
  }
  $wslInternet = Invoke-WslExec "curl -fsS --max-time 15 -o /dev/null https://example.com"
  if ($wslInternet.Code -ne 0) {
    Skip "public HTTPS works through the tunnel" "upstream internet unavailable from WSL; remote assertion not exercised"
  } else {
    Check "public HTTPS works through the tunnel" {
      $code = (& $script:curlExe --silent --show-error --max-time 60 `
          --socks5-hostname 127.0.0.1:11080 -o NUL -w "%{http_code}" https://example.com 2>&1 | Out-String).Trim()
      Detail "https://example.com through SOCKS5: $code"
      if ($code -ne "200") { throw "tunneled HTTPS returned $code" }
    }
  }

  Section "Browser Rendering"
  if ($SkipBrowser) {
    Skip "headless browser rendering" "disabled by -SkipBrowser"
  } elseif (-not $script:browserExe) {
    Skip "headless browser rendering" "no Edge/Chrome found"
  } else {
    Check "headless browser renders the campus origin through SOCKS5" {
      $profileDir = Join-Path $runDir "browser-profile"
      $domFile = Join-Path $runDir "browser-dom.txt"
      $shotFile = Join-Path $runDir "browser-screenshot.png"
      $common = @(
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--user-data-dir=$profileDir",
        "--proxy-server=socks5://127.0.0.1:11080",
        "--proxy-bypass-list=<-loopback>",
        "--virtual-time-budget=5000"
      )
      $originUrl = "http://127.0.0.1:19000/"
      $res = Invoke-Browser -BrowserArgs ($common + @("--dump-dom", $originUrl)) -OutFile $domFile
      if ($res.Text -notmatch "VIADUCT ORIGIN") {
        $common[0] = "--headless"
        $res = Invoke-Browser -BrowserArgs ($common + @("--dump-dom", $originUrl)) -OutFile $domFile
      }
      if ($res.Text -notmatch "VIADUCT ORIGIN") { throw "browser DOM did not contain the origin marker" }
      Detail "DOM contains 'VIADUCT ORIGIN'"
      $shotArgs = @($common | Where-Object { $_ -ne "--virtual-time-budget=5000" }) +
        @("--virtual-time-budget=5000", "--window-size=1280,800", "--screenshot=$shotFile", $originUrl)
      Invoke-Browser -BrowserArgs $shotArgs -OutFile (Join-Path $runDir "browser-stdout.txt") | Out-Null
      if (-not (Test-Path -LiteralPath $shotFile)) { throw "browser screenshot was not written" }
      $shotSize = (Get-Item -LiteralPath $shotFile).Length
      if ($shotSize -lt 8192) { throw "browser screenshot is suspiciously small ($shotSize bytes)" }
      Detail "screenshot $shotFile ($shotSize bytes)"
    }
  }

  Section "Fault Recovery"
  Check "SIGKILL is recovered by the shipped unit (power-cut analogue)" {
    $before = (Invoke-Wsl "systemctl show -p MainPID --value viaduct-agent").Trim()
    $kill = Invoke-WslExec "systemctl kill -s KILL viaduct-agent"
    if ($kill.Code -ne 0) { throw "systemctl kill failed: $($kill.Output)" }
    Wait-Until {
      $active = Invoke-WslExec "systemctl is-active --quiet viaduct-agent"
      if ($active.Code -ne 0) { return $false }
      $now = (Invoke-WslExec "systemctl show -p MainPID --value viaduct-agent").Output.Trim()
      return ($now -match "^\d+$" -and $now -ne $before)
    } 60 "systemd to restart the agent with a new PID"
    $after = (Invoke-Wsl "systemctl show -p MainPID --value viaduct-agent").Trim()
    Detail "agent MainPID $before -> $after after SIGKILL"
    Wait-Tunnel 90 | Out-Null
    Assert-TunnelDownload 1048576
  }
  Check "WAN outage is survived (Wi-Fi drop analogue)" {
    Invoke-Wsl "systemctl stop viaduct-vhw-wan"
    Wait-Until {
      $s = Get-ClientStatus
      return ($s -and (-not $s.connected -or -not $s.relay -or -not $s.relay.agent_connected))
    } 20 "the client to observe the impaired-link outage"
    Start-Sleep -Seconds 2
    Invoke-Wsl "systemctl start viaduct-vhw-wan"
    Wait-Tunnel 90 | Out-Null
    Assert-TunnelDownload 1048576
  }
  Check "relay restart is survived (VPS reboot analogue)" {
    $before = (Invoke-Wsl "curl -fsS --max-time 3 http://127.0.0.1:18081/status") | ConvertFrom-Json
    Invoke-Wsl "systemctl restart viaduct-vhw-relay"
    Wait-Until {
      $r = Invoke-WslExec "curl -fsS --max-time 2 -o /dev/null http://127.0.0.1:18081/healthz"
      return ($r.Code -eq 0)
    } 30 "the restarted relay health endpoint"
    Wait-Tunnel 90 | Out-Null
    $after = (Invoke-Wsl "curl -fsS --max-time 3 http://127.0.0.1:18081/status") | ConvertFrom-Json
    Detail "relay uptime $($before.uptime_seconds)s -> $($after.uptime_seconds)s"
    if ($after.uptime_seconds -ge $before.uptime_seconds) { throw "relay uptime did not reset" }
    Assert-TunnelDownload 1048576
  }
  Check "client restart reconnects without manual state" {
    Stop-Client
    Start-Sleep -Seconds 1
    Start-Client
    Wait-Dashboard 30
    Wait-Tunnel 90 | Out-Null
    Assert-TunnelDownload 1048576
  }
  Check "full WSL reboot restores every systemd unit and the tunnel" {
    $agentBefore = (Invoke-Wsl "systemctl show -p MainPID --value viaduct-agent").Trim()
    $bootBefore = (Invoke-Wsl "systemctl show -p ActiveEnterTimestamp --value viaduct-agent").Trim()
    & wsl.exe --terminate $Distro 2>$null
    Start-Sleep -Seconds 4
    Invoke-WslExec "echo boot" | Out-Null
    Wait-Until {
      $r = Invoke-WslExec 'for u in viaduct-vhw-relay viaduct-vhw-origin viaduct-vhw-wan viaduct-agent; do systemctl is-active --quiet $u || exit 1; done'
      return ($r.Code -eq 0)
    } 180 "all systemd units to become active after the WSL reboot"
    Start-WslKeeper
    Note "WSL keeper session restarted (pid $($script:wslKeeperPid))"
    Invoke-Wsl "grep -q origin.test /etc/hosts || echo 127.0.0.1 origin.test >> /etc/hosts" | Out-Null
    Wait-Until { (Invoke-WslExec "curl -fsS --max-time 2 -o /dev/null http://127.0.0.1:18081/healthz").Code -eq 0 } 120 "relay health after the WSL reboot"
    $agentAfter = (Invoke-Wsl "systemctl show -p MainPID --value viaduct-agent").Trim()
    $bootAfter = (Invoke-Wsl "systemctl show -p ActiveEnterTimestamp --value viaduct-agent").Trim()
    Detail "agent MainPID $agentBefore -> $agentAfter"
    Detail "agent active since: $bootBefore -> $bootAfter"
    if ($agentAfter -eq $agentBefore) { throw "agent PID did not change across the reboot" }
    $enabled = Invoke-Wsl "systemctl is-enabled viaduct-agent viaduct-vhw-relay viaduct-vhw-origin viaduct-vhw-wan"
    Detail ($enabled -replace "`n", " ")
    if ($enabled -match "disabled") { throw "a unit is not enabled at boot" }
    Wait-Tunnel 180 | Out-Null
    Assert-TunnelDownload 1048576
    $journal = Invoke-Wsl "journalctl -u viaduct-agent -n 8 --no-pager"
    Detail $journal
  }

  if ($StopAtEnd) {
    Section "Teardown"
    Stop-Client
    Invoke-WslExec "systemctl stop viaduct-vhw-wan viaduct-vhw-relay viaduct-vhw-origin viaduct-agent" | Out-Null
    Stop-WslKeeper
    Note "harness processes stopped"
  }
} catch {
  $script:failures++
  Emit ""
  Emit "## Fatal"
  Emit ""
  Emit "- error: $($_.Exception.Message)"
  Write-Host "FATAL: $($_.Exception.Message)" -ForegroundColor Red
} finally {
  $total = $script:passes + $script:skips + $script:failures
  $verdict = if ($script:failures -eq 0) { "PASS" } else { "FAIL" }
  Emit ""
  Emit "## Result"
  Emit ""
  Emit "**$verdict** - $($script:passes) passed, $($script:skips) skipped, $($script:failures) failed (of $total checks)."
  Emit ""
  Emit "Artifacts: ``$runDir``"
  if (-not $StopAtEnd) {
    Emit ""
    Emit "The Windows client and WSL services were left running for soak testing."
  }
  [IO.File]::WriteAllText($reportPath, ($reportLines -join "`n") + "`n", (New-Object Text.UTF8Encoding($false)))
  Write-Host ""
  Write-Host "Evidence: $reportPath"
  if ($script:failures -gt 0) { exit 1 }
}
