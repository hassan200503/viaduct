[CmdletBinding()]
param(
  [double]$Hours = 24,
  [int]$IntervalSec = 60,
  [string]$Stamp = (Get-Date -Format "yyyyMMdd-HHmmss"),
  [string]$Distro = "Ubuntu"
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.WebRequest]::DefaultWebProxy = New-Object Net.WebProxy

$root = Split-Path -Parent $PSScriptRoot
$soakDir = Join-Path (Join-Path (Join-Path $root "run") "soak") $Stamp
New-Item -ItemType Directory -Force -Path $soakDir | Out-Null
$csvPath = Join-Path $soakDir "soak.csv"
$logPath = Join-Path $soakDir "soak.log"
$summaryPath = Join-Path $soakDir "soak-summary.md"
$pidPath = Join-Path $soakDir "soak.pid"
[IO.File]::WriteAllText($pidPath, "$PID", (New-Object Text.UTF8Encoding($false)))

$curlExe = (Get-Command curl.exe).Source
$probeFile = Join-Path $soakDir "probe.bin"

function Write-Log([string]$line) {
  $ts = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
  $text = "$ts $line"
  Add-Content -LiteralPath $logPath -Value $text -Encoding ASCII
  Write-Host $text
}

function Invoke-WslText([string]$command) {
  $previous = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    $out = & wsl.exe -d $Distro -u root -e bash -c $command 2>$null
    $code = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $previous
  }
  return [pscustomobject]@{ Code = $code; Text = (($out | Out-String).Trim()) }
}

function Ensure-Keeper {
  $existing = Get-CimInstance Win32_Process -Filter "Name='wsl.exe'" -ErrorAction SilentlyContinue | Where-Object {
    $_.CommandLine -like "*sleep 2147483647*" -and $_.CommandLine -like "*$Distro*"
  } | Select-Object -First 1
  if ($existing) { return $true }
  Start-Process -FilePath "wsl.exe" -ArgumentList "-d $Distro -u root -e sleep 2147483647" -WindowStyle Hidden | Out-Null
  Start-Sleep -Seconds 3
  return $true
}

function New-PatternChunk {
  $chunk = New-Object byte[] (32KB)
  for ($i = 0; $i -lt $chunk.Length; $i++) { $chunk[$i] = [byte](97 + ($i % 26)) }
  return $chunk
}

function Get-Sha256([byte[]]$bytes) {
  $sha = [Security.Cryptography.SHA256]::Create()
  try {
    return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace("-", "").ToLowerInvariant()
  } finally {
    $sha.Dispose()
  }
}

function New-ProbeBuffer([int]$length) {
  $chunk = New-PatternChunk
  $buf = New-Object byte[] $length
  $filled = 0
  while ($filled -lt $length) {
    $n = [Math]::Min($chunk.Length, $length - $filled)
    [Array]::Copy($chunk, 0, $buf, $filled, $n)
    $filled += $n
  }
  return $buf
}

$probeLen = 262144
$expectedHash = Get-Sha256 (New-ProbeBuffer $probeLen)

function Get-ClientStatus {
  try { return Invoke-RestMethod -Uri "http://127.0.0.1:18787/api/status" -TimeoutSec 10 } catch { return $null }
}

$header = "timestamp_utc,ok,http_code,latency_ms,connected,session_active,active_channels,bytes_down,bytes_up,reconnect_attempts,relay_paired,agent_active,agent_memory_bytes,client_rss_bytes,note"
[IO.File]::WriteAllText($csvPath, $header + "`n", (New-Object Text.UTF8Encoding($false)))

$stackReady = $false
for ($attempt = 0; $attempt -lt 30; $attempt++) {
  try {
    $h = Invoke-WebRequest -Uri "http://127.0.0.1:18081/healthz" -TimeoutSec 5 -UseBasicParsing
    $s = Get-ClientStatus
    if ($h.StatusCode -eq 200 -and $s -and $s.connected -and $s.session_active) {
      $stackReady = $true
      break
    }
  } catch {
  }
  Start-Sleep -Seconds 2
}
if (-not $stackReady) {
  Write-Log "FATAL: stack is not healthy; run scripts/virtual-hardware.ps1 first"
  exit 1
}

Ensure-Keeper | Out-Null
Write-Log "SOAK START hours=$Hours interval=${IntervalSec}s dir=$soakDir expected_sha256=$expectedHash"

$endTime = [DateTime]::UtcNow.AddHours($Hours)
$samples = 0
$okSamples = 0
$failedSamples = 0
$consecutiveFail = 0
$maxConsecutiveFail = 0
$latencySum = 0
$latencyMin = [int64]::MaxValue
$latencyMax = 0
$lastNote = ""
$firstFailureAt = $null

while ([DateTime]::UtcNow -lt $endTime) {
  $sampleStart = [DateTime]::UtcNow
  $samples++

  if ($samples % 10 -eq 0) { Ensure-Keeper | Out-Null }

  $sw = [Diagnostics.Stopwatch]::StartNew()
  $previous = $ErrorActionPreference
  $ErrorActionPreference = "Continue"
  try {
    & $curlExe --silent --show-error --fail --connect-timeout 10 --max-time 120 `
      --socks5-hostname 127.0.0.1:11080 -o $probeFile "http://origin.test:19000/bytes?n=$probeLen" 2>$null
    $curlCode = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $previous
  }
  $sw.Stop()
  $latency = [int64]$sw.ElapsedMilliseconds

  $payloadOk = $false
  if ($curlCode -eq 0 -and (Test-Path -LiteralPath $probeFile)) {
    $sizeOk = (Get-Item -LiteralPath $probeFile).Length -eq $probeLen
    if ($sizeOk) {
      $payloadOk = ((Get-FileHash -Algorithm SHA256 -LiteralPath $probeFile).Hash.ToLowerInvariant() -eq $expectedHash)
    }
  }

  $st = Get-ClientStatus
  $connected = if ($st) { [bool]$st.connected } else { $false }
  $session = if ($st) { [bool]$st.session_active } else { $false }
  $channels = if ($st) { [int]$st.active_channels } else { -1 }
  $down = if ($st) { [int64]$st.bytes_down } else { 0 }
  $up = if ($st) { [int64]$st.bytes_up } else { 0 }
  $reconnects = if ($st) { [int64]$st.reconnect_attempts } else { -1 }
  $paired = if ($st -and $st.relay) { [bool]$st.relay.paired } else { $false }

  $agentActive = $false
  $agentMemory = 0
  $agentCheck = Invoke-WslText "systemctl is-active viaduct-agent"
  if ($agentCheck.Code -eq 0 -and $agentCheck.Text -eq "active") {
    $agentActive = $true
    $mem = Invoke-WslText "systemctl show -p MemoryCurrent --value viaduct-agent"
    if ($mem.Text -match "^\d+$") { $agentMemory = [int64]$mem.Text }
  }

  $clientRss = 0
  $clientProc = Get-Process -Name "viaduct-windows-amd64" -ErrorAction SilentlyContinue |
    Sort-Object StartTime | Select-Object -Last 1
  if ($clientProc) { $clientRss = [int64]$clientProc.WorkingSet64 }

  $ok = $payloadOk -and $curlCode -eq 0 -and $connected -and $session -and $paired -and $agentActive
  $note = ""
  if (-not $ok) {
    if ($curlCode -ne 0) { $note = "curl=$curlCode" }
    elseif (-not $payloadOk) { $note = "payload_mismatch" }
    elseif (-not $connected) { $note = "client_disconnected" }
    elseif (-not $session) { $note = "session_inactive" }
    elseif (-not $paired) { $note = "relay_unpaired" }
    elseif (-not $agentActive) { $note = "agent_inactive" }
    $note = ($note -replace ",", ";")
    if (-not $firstFailureAt) { $firstFailureAt = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ") }
  }

  if ($ok) {
    $okSamples++
    $consecutiveFail = 0
    $latencySum += $latency
    if ($latency -lt $latencyMin) { $latencyMin = $latency }
    if ($latency -gt $latencyMax) { $latencyMax = $latency }
  } else {
    $failedSamples++
    $consecutiveFail++
    if ($consecutiveFail -gt $maxConsecutiveFail) { $maxConsecutiveFail = $consecutiveFail }
    if ($note) { $lastNote = $note }
  }

  $ts = $sampleStart.ToString("yyyy-MM-ddTHH:mm:ssZ")
  $line = "$ts,$($ok.ToString().ToLower()),$curlCode,$latency,$($connected.ToString().ToLower()),$($session.ToString().ToLower()),$channels,$down,$up,$reconnects,$($paired.ToString().ToLower()),$($agentActive.ToString().ToLower()),$agentMemory,$clientRss,$note"
  Add-Content -LiteralPath $csvPath -Value $line -Encoding ASCII

  if ($samples -eq 1 -or $samples % 10 -eq 0 -or -not $ok) {
    Write-Log "sample=$samples ok=$ok latency=${latency}ms channels=$channels down=$down up=$up reconnects=$reconnects agent=$agentActive note=$note"
  }

  $elapsed = ([DateTime]::UtcNow - $sampleStart).TotalSeconds
  $sleep = $IntervalSec - $elapsed
  if ($sleep -gt 0) { Start-Sleep -Milliseconds ([int]($sleep * 1000)) }
}

Remove-Item -LiteralPath $probeFile -Force -ErrorAction SilentlyContinue
$uptimePct = if ($samples -gt 0) { [Math]::Round(100.0 * $okSamples / $samples, 3) } else { 0 }
$avgLatency = if ($okSamples -gt 0) { [Math]::Round($latencySum / $okSamples, 1) } else { 0 }
$minLatency = if ($okSamples -gt 0) { $latencyMin } else { 0 }
$verdict = if ($failedSamples -eq 0) { "PASS" } else { "ATTENTION" }

$summary = @"
# Viaduct Soak Summary - $Stamp

- Duration requested: $Hours h at ${IntervalSec}s intervals
- Started: $($endTime.AddHours(-$Hours).ToString("yyyy-MM-ddTHH:mm:ssZ"))
- Finished: $([DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"))
- Samples: $samples
- Healthy samples: $okSamples
- Failed samples: $failedSamples
- Uptime: $uptimePct %
- Probe latency ms: avg=$avgLatency min=$minLatency max=$latencyMax
- Max consecutive failed samples: $maxConsecutiveFail
- First failure: $(if ($firstFailureAt) { $firstFailureAt } else { "none" })
- Last failure note: $(if ($lastNote) { $lastNote } else { "none" })
- Verdict: $verdict

Probe: 256 KiB GET /bytes through SOCKS5 -> relay -> ARM64 agent -> deterministic origin,
byte-exact SHA-256 verified on every sample. Health required client connected + E2E session +
relay paired + systemd agent active.

Artifacts: $soakDir
"@
[IO.File]::WriteAllText($summaryPath, $summary, (New-Object Text.UTF8Encoding($false)))
Write-Log "SOAK END verdict=$verdict samples=$samples ok=$okSamples failed=$failedSamples uptime=$uptimePct%"
