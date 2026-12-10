# Viaduct Plan B - burst-window fetch orchestrator.
#
# Designed for a small paid data window (e.g. 1 GB valid for 1 hour): it runs
# a prioritized, resumable download queue under hard time and byte budgets,
# then writes an honest report of what passed, failed, or was skipped.
# Big downloads are never wasted: curl resumes them in the next window.
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\burst.ps1 [-Plan] [-BudgetMB 850] [-BudgetMin 50]
#
# Queue format (run\burst\queue.txt):  priority|kind|url|outdir|extra
#   kinds: file (resumable download), page (save as html), yt (yt-dlp, worst quality)
#   priority 1 runs first; lines starting with # are ignored.
param(
  [int]$BudgetMB = 850,
  [int]$BudgetMin = 50,
  [switch]$Plan,
  [string]$QueueFile
)

$ErrorActionPreference = 'Continue'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $QueueFile) { $QueueFile = Join-Path $repoRoot 'run\burst\queue.txt' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$runDir = Join-Path $repoRoot "run\burst\$stamp"
New-Item -ItemType Directory -Force -Path $runDir | Out-Null
$reportPath = Join-Path $runDir 'report.md'
$report = New-Object System.Collections.Generic.List[string]
$script:bytesUsed = 0
$script:passCount = 0
$script:failCount = 0
$script:skipCount = 0
$sw = [Diagnostics.Stopwatch]::StartNew()
$budgetBytes = [int64]($BudgetMB) * 1MB
$budgetSec = $BudgetMin * 60
$anyFail = $false

function Emit([string]$s) { $report.Add($s); Write-Host $s }

function Test-Online {
  try {
    $code = (& curl.exe -s -o NUL -m 8 -w '%{http_code}' 'http://connectivitycheck.gstatic.com/generate_204' 2>$null | Out-String).Trim()
    return ($code -eq '204')
  } catch { return $false }
}

# --- seed a starter queue if none exists -----------------------------------
if (-not (Test-Path $QueueFile)) {
  $seed = @(
    '# viaduct burst queue - priority|kind|url|outdir|extra',
    '# kinds: file (resumable download), page (save as html), yt (yt-dlp worst quality)',
    '# priority 1 runs first. Lines starting with # are ignored. Extra = optional filename.',
    '1|page|https://en.wikipedia.org/wiki/Main_Page|wiki',
    '2|file|https://raw.githubusercontent.com/hassan200503/viaduct/main/README.md|docs|viaduct-readme.md'
  )
  Set-Content -Path $QueueFile -Value $seed -Encoding UTF8
}

# --- parse the queue --------------------------------------------------------
$items = New-Object System.Collections.Generic.List[object]
$ln = 0
foreach ($raw in (Get-Content $QueueFile)) {
  $ln++
  $line = $raw.Trim()
  if (-not $line -or $line.StartsWith('#')) { continue }
  $p = $line -split '\|'
  if ($p.Count -lt 4) { Emit "- SKIP queue line $ln is malformed (need priority|kind|url|outdir)"; $script:skipCount++; $anyFail = $true; continue }
  $items.Add([pscustomobject]@{
    Prio = [int]($p[0].Trim()); Kind = $p[1].Trim().ToLower(); Url = $p[2].Trim(); Out = $p[3].Trim()
    Extra = $(if ($p.Count -gt 4) { $p[4].Trim() } else { '' }); Line = $ln
  })
}
$ordered = @($items | Sort-Object Prio, Line)

Emit "# Viaduct burst run - $stamp"
Emit ""
Emit "Budget: $($BudgetMB) MB / $($BudgetMin) min. Queue: $QueueFile ($($ordered.Count) items)"
Emit ""

if ($Plan) {
  foreach ($it in $ordered) { Emit "- would run [$($it.Kind)] p$($it.Prio) $($it.Url)" }
  $report | Set-Content -Path $reportPath -Encoding UTF8
  Write-Host "Plan only - nothing fetched. Report: $reportPath"
  exit 0
}

if (-not (Test-Online)) {
  Emit "**NO CONNECTIVITY** - nothing attempted. Open your data window and rerun."
  $report | Set-Content -Path $reportPath -Encoding UTF8
  exit 2
}

function Remaining-Budget-Bad {
  if ($script:bytesUsed -gt $budgetBytes) { return 'byte budget exhausted' }
  if ($sw.Elapsed.TotalSeconds -gt $budgetSec) { return 'time budget exhausted' }
  return $null
}

function Out-Dir-For([string]$sub) {
  $d = Join-Path $runDir ($sub -replace '[\\/:*?"<>|]', '_')
  New-Item -ItemType Directory -Force -Path $d | Out-Null
  return $d
}

function Fetch-File($it) {
  $dir = Out-Dir-For $it.Out
  $fname = $it.Extra
  if (-not $fname) { $fname = ($it.Url -split '/')[-1] }
  $fname = ($fname -split '\?')[0]
  if (-not $fname) { $fname = "item-$($it.Line)" }
  $target = Join-Path $dir $fname
  $remaining = $budgetBytes - $script:bytesUsed
  if ($remaining -lt 1024) { return @{ Fail = 'budget too small for any file' } }
  $out = & curl.exe -sS -L -C - --max-time ($budgetSec - [int]$sw.Elapsed.TotalSeconds) --max-filesize $remaining `
      -o $target -w '%{http_code} %{size_download}' $it.Url 2>&1 | Out-String
  $parts = $out.Trim() -split ' '
  $code = $parts[0]; $size = 0
  if ($parts.Count -gt 1) { [void][int]::TryParse($parts[$parts.Count - 1], [ref]$size) }
  if ($code -eq '200' -or $code -eq '206' -or $code -eq '416') {
    if (Test-Path $target) { $size = [Math]::Max($size, (Get-Item $target).Length) }
    return @{ Bytes = $size; Msg = "http $code" }
  }
  if ($LASTEXITCODE -eq 63) { return @{ Fail = "larger than remaining budget; rerun resumes if a partial was kept" } }
  return @{ Fail = "curl exit $LASTEXITCODE, http $code" }
}

function Fetch-Page($it) {
  $dir = Out-Dir-For $it.Out
  $fname = $it.Extra
  if (-not $fname) { $fname = ($it.Url -split '/')[-1] }
  $fname = ($fname -split '\?')[0]
  if (-not $fname) { $fname = "page-$($it.Line).html" }
  if (-not $fname.EndsWith('.html')) { $fname = "$fname.html" }
  $target = Join-Path $dir $fname
  $resp = Invoke-WebRequest -Uri $it.Url -UseBasicParsing -TimeoutSec 40 -MaximumRedirection 5
  [IO.File]::WriteAllText($target, $resp.Content, (New-Object Text.UTF8Encoding($false)))
  $len = $resp.Content.Length
  return @{ Bytes = $len; Msg = "saved $fname" }
}

function Fetch-Yt($it) {
  if (-not (Get-Command yt-dlp -ErrorAction SilentlyContinue)) { return @{ Skip = 'yt-dlp not installed' } }
  $dir = Out-Dir-For $it.Out
  $remainingMB = [int](($budgetBytes - $script:bytesUsed) / 1MB)
  if ($remainingMB -lt 5) { return @{ Skip = 'remaining budget under 5 MB' } }
  & yt-dlp -f 'worst[ext=mp4]/worst' --max-filesize "$($remainingMB)M" -o (Join-Path $dir '%(title)s.%(ext)s') $it.Url 2>&1 | Out-Null
  if ($LASTEXITCODE -ne 0) { return @{ Fail = "yt-dlp exit $LASTEXITCODE (or file over remaining budget)" } }
  $got = (Get-ChildItem $dir | Measure-Object Length -Sum).Sum
  return @{ Bytes = [int]$got; Msg = 'video saved' }
}

foreach ($it in $ordered) {
  $stop = Remaining-Budget-Bad
  if ($stop) {
    Emit "- SKIP [$($it.Kind)] p$($it.Prio) $($it.Url) ($stop)"
    $script:skipCount++
    continue
  }
  if (-not (Test-Online)) {
    $reason = 'connectivity lost (bundle expired or hotspot dropped); partial downloads are kept, rerun to resume'
    foreach ($r in @($ordered | Select-Object -Skip $ordered.IndexOf($it))) {
      Emit "- SKIP [$($r.Kind)] p$($r.Prio) $($r.Url) ($reason)"
      $script:skipCount++
    }
    break
  }
  Write-Host ">>> [$($it.Kind)] p$($it.Prio) $($it.Url)"
  $res = $null
  try {
    switch ($it.Kind) {
      'file' { $res = Fetch-File $it }
      'page' { $res = Fetch-Page $it }
      'yt'   { $res = Fetch-Yt $it }
      default { $res = @{ Skip = "unknown kind '$($it.Kind)'" } }
    }
  } catch {
    $res = @{ Fail = $_.Exception.Message }
  }
  if ($res.Skip) { Emit "- SKIP [$($it.Kind)] p$($it.Prio) $($it.Url) ($($res.Skip))"; $script:skipCount++ }
  elseif ($res.Fail) { Emit "- FAIL [$($it.Kind)] p$($it.Prio) $($it.Url) ($($res.Fail))"; $script:failCount++; $anyFail = $true }
  else {
    $script:bytesUsed += $res.Bytes
    $script:passCount++
    Emit "- PASS [$($it.Kind)] p$($it.Prio) $($it.Url) ($($res.Msg); +$([Math]::Round($res.Bytes/1KB,1)) KB)"
  }
}

Emit ""
Emit "## Summary"
Emit ""
Emit "Passed: $($script:passCount), failed: $($script:failCount), skipped: $($script:skipCount)."
Emit "Bytes used: $([Math]::Round($script:bytesUsed/1MB,2)) MB of $($BudgetMB) MB; elapsed $([int]$sw.Elapsed.TotalMinutes) min of $($BudgetMin)."
$report | Set-Content -Path $reportPath -Encoding UTF8
Write-Host ""
Write-Host "Report: $reportPath"
if ($anyFail) { exit 1 } else { exit 0 }
