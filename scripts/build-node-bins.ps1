# Builds the node-wizard download binaries into a wizard bin_dir.
# These are the files the /wizard one-click installers fetch from /bin/.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-node-bins.ps1 [-Out run\enroll\bin]
param(
    [string]$Out = (Join-Path $PSScriptRoot "..\run\enroll\bin")
)
$ErrorActionPreference = 'Stop'
$repo = Resolve-Path (Join-Path $PSScriptRoot "..")
$Out = if ([System.IO.Path]::IsPathRooted($Out)) { $Out } else { Join-Path $repo $Out }
New-Item -ItemType Directory -Force -Path $Out | Out-Null
# The phone binaries are pure Go by design: no NDK, and the Android resolver
# fix (internal/androiddns) is the non-cgo path. An inherited CGO_ENABLED=1
# would also make every cross build look for a C toolchain.
$env:CGO_ENABLED = '0'
# Keep the served downloads stripped like the dist builds: the installer
# advertises ~9 MB, and an unstripped binary is several MB larger.
$version = if (git -C $repo describe --always --dirty 2>$null) { git -C $repo describe --always --dirty 2>$null } else { 'dev' }
$commit = (git -C $repo rev-parse --short=12 HEAD 2>$null)
if (-not $commit) { $commit = 'unknown' }
$date = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$ldflags = "-s -w -X github.com/hassan200503/viaduct/internal/version.Version=$version -X github.com/hassan200503/viaduct/internal/version.Commit=$commit -X github.com/hassan200503/viaduct/internal/version.BuildDate=$date"
$targets = @(
    @{ GOOS = 'android'; GOARCH = 'arm64'; GOARM = ''; Name = 'viaduct-android-arm64' },
    @{ GOOS = 'linux';   GOARCH = 'amd64'; GOARM = ''; Name = 'viaduct-linux-amd64' },
    @{ GOOS = 'linux';   GOARCH = 'arm';   GOARM = '7'; Name = 'viaduct-linux-arm' },
    @{ GOOS = 'linux';   GOARCH = 'arm64'; GOARM = ''; Name = 'viaduct-linux-arm64' },
    @{ GOOS = 'windows'; GOARCH = 'amd64'; GOARM = ''; Name = 'viaduct-windows-amd64.exe' }
)
foreach ($t in $targets) {
    $env:GOOS = $t.GOOS
    $env:GOARCH = $t.GOARCH
    if ($t.GOARM) { $env:GOARM = $t.GOARM } else { Remove-Item Env:GOARM -ErrorAction SilentlyContinue }
    $dest = Join-Path $Out $t.Name
    go build -trimpath -ldflags $ldflags -o $dest (Join-Path $repo 'cmd\viaduct')
    if ($LASTEXITCODE -ne 0) { throw "build failed for $($t.Name)" }
    Write-Output ("built " + $t.Name)
}
Remove-Item Env:GOOS -ErrorAction SilentlyContinue
Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
Remove-Item Env:GOARM -ErrorAction SilentlyContinue
Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
Write-Output ("bin_dir ready: " + $Out)
