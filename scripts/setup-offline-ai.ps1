# Viaduct offline-AI kit: makes the laptop an AI workstation that works at
# home with ZERO internet. Installs Ollama, pulls a local coding model, and
# wires OpenCode to it. The multi-GB download must happen while in range of
# free/unlimited Wi-Fi (campus or an unlimited home router) - never on a
# metered hotspot.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\setup-offline-ai.ps1
#   optional: -Model qwen2.5-coder:3b   (smaller/faster, ~1.9 GB)
#
# Hardware check done 2026-12-11: 16 GB RAM, i3-N305, 35 GB free disk
# -> 7B Q4 runs at usable speed (~4-6 tok/s CPU); no GPU needed.

param(
    [string]$Model = 'qwen2.5-coder:7b'
)

$ErrorActionPreference = 'Continue'

# --- 0. sanity ---------------------------------------------------------------
$ramGB = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)
$diskFreeGB = [math]::Round((Get-PSDrive C).Free / 1GB, 1)
Write-Host ("RAM: {0} GB, free disk: {1} GB" -f $ramGB, $diskFreeGB)
if ($diskFreeGB -lt 8) { throw "Need >= 8 GB free disk for the model; found $diskFreeGB GB." }
$ssid = (netsh wlan show interfaces | Select-String '^\s*SSID').ToString()
Write-Host "Wi-Fi: $ssid  (confirm this is unlimited/campus Wi-Fi before the download)"

# --- 1. install Ollama -------------------------------------------------------
$ollama = Get-Command ollama -ErrorAction SilentlyContinue
if (-not $ollama) {
    Write-Host '== Ollama not found; downloading installer (~150 MB)...'
    $installer = Join-Path $env:TEMP 'OllamaSetup.exe'
    Invoke-WebRequest -Uri 'https://ollama.com/download/OllamaSetup.exe' -OutFile $installer -UseBasicParsing
    Write-Host '== installing Ollama (silent)...'
    $p = Start-Process -FilePath $installer -ArgumentList '/silent' -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Ollama installer exited $($p.ExitCode)" }
    $env:Path = "$env:LOCALAPPDATA\Programs\Ollama;$env:Path"
    Remove-Item $installer -ErrorAction SilentlyContinue
}
$ollama = Get-Command ollama -ErrorAction SilentlyContinue
if (-not $ollama) { throw 'ollama still not on PATH after install; reopen the shell and rerun.' }
Write-Host ("== Ollama {0} present" -f (& ollama --version))

# --- 2. make sure the server is up ------------------------------------------
$null = & ollama list 2>&1
if ($LASTEXITCODE -ne 0) {
    Start-Process -FilePath (Get-Command ollama).Source -ArgumentList 'serve' -WindowStyle Hidden
    Start-Sleep -Seconds 3
}

# --- 3. pull the model (the big step; campus/unlimited Wi-Fi only) -----------
Write-Host ("== pulling {0} (~4.7 GB for 7b, ~1.9 GB for 3b). This is the long step." -f $Model)
& ollama pull $Model
if ($LASTEXITCODE -ne 0) { throw "ollama pull failed with $LASTEXITCODE" }

# --- 4. wire OpenCode to the local model ------------------------------------
$ocDir  = Join-Path $env:USERPROFILE '.config\opencode'
$ocFile = Join-Path $ocDir 'opencode.json'
New-Item -ItemType Directory -Force -Path $ocDir | Out-Null
$cfg = $null
if (Test-Path $ocFile) {
    Copy-Item $ocFile "$ocFile.bak" -Force
    try { $cfg = Get-Content $ocFile -Raw | ConvertFrom-Json } catch { $cfg = $null }
}
if (-not $cfg) { $cfg = [pscustomobject]@{ '$schema' = 'https://opencode.ai/config.json' } }

$provider = [pscustomobject]@{
    npm     = '@ai-sdk/openai-compatible'
    name    = 'Ollama (local, offline)'
    options = [pscustomobject]@{ baseURL = 'http://localhost:11434/v1'; apiKey = 'ollama' }
    models  = [pscustomobject]@{ }
}
$provider.models | Add-Member -MemberType NoteProperty -Name $Model -Value (
    [pscustomobject]@{ name = "Qwen coder local ($Model)" }
) -Force
if ($cfg.PSObject.Properties['provider']) {
    if ($cfg.provider.PSObject.Properties['ollama']) { $cfg.provider.ollama = $provider }
    else { $cfg.provider | Add-Member -MemberType NoteProperty -Name 'ollama' -Value $provider }
} else {
    $cfg | Add-Member -MemberType NoteProperty -Name 'provider' -Value (
        [pscustomobject]@{ ollama = $provider }
    )
}
$cfg | ConvertTo-Json -Depth 12 | Set-Content -Path $ocFile -Encoding UTF8
Write-Host "== OpenCode configured: $ocFile (backup at opencode.json.bak)"

# --- 5. end-to-end verification ----------------------------------------------
Write-Host '== verifying: asking the local model to identify itself...'
& ollama run $Model 'Reply with exactly: OFFLINE-AI-READY'
if ($LASTEXITCODE -eq 0) {
    Write-Host ("`nDONE. At home with zero data: run 'opencode' and pick the ollama provider -> real AI coding, no internet.")
} else {
    Write-Host 'WARNING: model served an error; run: ollama run' $Model
}
