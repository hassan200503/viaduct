# Viaduct study-sync - carry the campus home.
#
# The honest architecture when there is no campus device and no home
# connectivity (decision D16): the only channel into the home is the laptop
# itself. This command runs while the laptop sits on campus Wi-Fi (e.g.
# between classes) and pulls the semester's study material into a local,
# fully offline, searchable library. At home the viaduct-shelf portal serves
# everything with zero connectivity.
#
# Usage (on campus):
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\study-sync.ps1
#   powershell ... -ShelfOnly          (just serve what is already fetched)
#   powershell ... -BudgetMB 40000 -BudgetMin 480   (defaults: campus-sized)
#
# The manifest is run\study\queue.txt - same format as burst.ps1:
#   priority|kind|url|outdir|extra
#   kinds: file (resumable download), page (save as html), yt (yt-dlp)
# Edit it once with your real course URLs (LMS, portal, library links).
param(
  [int]$BudgetMB = 40000,
  [int]$BudgetMin = 480,
  [switch]$ShelfOnly,
  [int]$Port = 8790
)
$ErrorActionPreference = 'Continue'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}

$repoRoot = Split-Path -Parent $PSScriptRoot
$queue = Join-Path $repoRoot 'run\study\queue.txt'
$shelf = Join-Path $repoRoot 'dist\viaduct-shelf.exe'
$studyRoot = Join-Path $repoRoot 'run\study'
$libraryRoot = Join-Path $repoRoot 'run\burst'

if (-not (Test-Path $shelf)) {
  Write-Host "building viaduct-shelf..."
  & go build -o $shelf ./cmd/viaduct-shelf
  if ($LASTEXITCODE -ne 0) { Write-Host 'FATAL: shelf build failed'; exit 2 }
}

if (-not (Test-Path $queue)) {
  New-Item -ItemType Directory -Force -Path (Split-Path $queue) | Out-Null
  $seed = @(
    '# viaduct study manifest - priority|kind|url|outdir|extra',
    '# Fill in your REAL course URLs (LMS, e-learning, portal pages, past papers).',
    '# Lines starting with # are ignored. One command refetches everything.',
    '#',
    '# --- university sources (replace with your real links) ---',
    '1|page|https://tmu.ac.ke/|tmu-site',
    '1|page|https://student.tmu.ac.ke/|tmu-portal',
    '# 1|page|https://<your-lms>/course/<id>|course-<code>',
    '# 2|file|https://<library>/<textbook>.pdf|textbooks|<book-name>.pdf',
    '#',
    '# --- free open textbooks (already legal to keep offline) ---',
    '3|page|https://openstax.org/subjects|openstax',
    '4|page|https://wikimediafoundation.org/wiki/Wikipedia|wiki-index',
    '#',
    '# --- optional: whole reference libraries for offline study ---',
    '# (large! run when you have campus time; resumable across visits)',
    '# 8|file|https://download.kiwix.org/zim/wikipedia/wikipedia_en_100_nopic_2024-06.zim|reference|wikipedia-en-100.zim',
    '# 9|file|https://download.kiwix.org/zim/wikibooks/wikibooks_en_all_maxi_2024-05.zim|reference|wikibooks-en.zim'
  )
  Set-Content -Path $queue -Value $seed -Encoding UTF8
  Write-Host "[seeded] $queue - EDIT IT with your real course URLs, then rerun."
}

if (-not $ShelfOnly) {
  Write-Host "=== syncing study material (campus pipe, resumable, capped at $BudgetMB MB / $BudgetMin min) ==="
  & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'burst.ps1') -QueueFile $queue -BudgetMB $BudgetMB -BudgetMin $BudgetMin
}

Write-Host "=== starting the offline library portal ==="
Write-Host ("Library root : " + $libraryRoot)
Write-Host ("Open at home : http://127.0.0.1:$Port   (works with ZERO internet)")
Start-Process -FilePath $shelf -ArgumentList "-root", $libraryRoot, "-addr", "127.0.0.1:$Port" -WindowStyle Hidden
Start-Sleep -Seconds 2
try {
  $code = (& curl.exe -s -o NUL -m 5 -w '%{http_code}' "http://127.0.0.1:$Port/" 2>$null | Out-String).Trim()
  if ($code -eq '200') { Write-Host "[ok] shelf serving on http://127.0.0.1:$Port" }
  else { Write-Host "[warn] shelf answered $code - check logs" }
} catch { Write-Host "[warn] shelf probe failed: $($_.Exception.Message)" }
exit 0
