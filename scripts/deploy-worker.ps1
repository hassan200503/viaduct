# Build the Rust squeeze engine for wasm32, copy it into the worker, and run
# (or deploy) the Cloudflare Worker.
#
#   -Dev    run `wrangler dev` on http://127.0.0.1:8787 (no account needed)
#   default build + `wrangler deploy` to the free tier (login on first use)
#
# Run from anywhere: powershell -File viaduct-squeeze\..\scripts\deploy-worker.ps1
param(
    [switch]$Dev
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot   # repo root (scripts/ is one level down)
$sq   = Join-Path $repo 'viaduct-squeeze'
$cargo = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
if (-not (Test-Path $cargo)) { $cargo = 'cargo' }

Write-Host "== 1/3 building viaduct_squeeze.wasm (wasm32-unknown-unknown, release)"
& $cargo build --manifest-path (Join-Path $sq 'Cargo.toml') --target wasm32-unknown-unknown --release
if ($LASTEXITCODE -ne 0) { throw "cargo build failed with $LASTEXITCODE" }

$wasmSrc = Join-Path $sq 'target\wasm32-unknown-unknown\release\viaduct_squeeze.wasm'
$wasmDir = Join-Path $sq 'worker\wasm'
New-Item -ItemType Directory -Force -Path $wasmDir | Out-Null
Copy-Item $wasmSrc (Join-Path $wasmDir 'viaduct_squeeze.wasm') -Force
$size = (Get-Item (Join-Path $wasmDir 'viaduct_squeeze.wasm')).Length
Write-Host ("   wasm copied ({0:N0} bytes)" -f $size)

Write-Host "== 2/3 worker helper unit tests"
Push-Location $sq
try {
    node worker\test-worker.mjs
    if ($LASTEXITCODE -ne 0) { throw 'worker helper tests failed' }
} finally { Pop-Location }

Set-Location (Join-Path $sq 'worker')
if ($Dev) {
    Write-Host "== 3/3 wrangler dev on http://127.0.0.1:8787 (Ctrl+C to stop)"
    & npx wrangler dev --local
} else {
    Write-Host "== 3/3 wrangler deploy (free tier; browser login on first use)"
    & npx wrangler deploy
}
