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
$targets = @(
    @{ GOOS = 'android'; GOARCH = 'arm64'; GOARM = ''; Name = 'viaduct-android-arm64' },
    @{ GOOS = 'linux';   GOARCH = 'amd64'; GOARM = ''; Name = 'viaduct-linux-amd64' },
    @{ GOOS = 'linux';   GOARCH = 'arm';   GOARM = '7'; Name = 'viaduct-linux-arm' },
    @{ GOOS = 'windows'; GOARCH = 'amd64'; GOARM = ''; Name = 'viaduct-windows-amd64.exe' }
)
foreach ($t in $targets) {
    $env:GOOS = $t.GOOS
    $env:GOARCH = $t.GOARCH
    if ($t.GOARM) { $env:GOARM = $t.GOARM } else { Remove-Item Env:GOARM -ErrorAction SilentlyContinue }
    $dest = Join-Path $Out $t.Name
    go build -trimpath -o $dest (Join-Path $repo 'cmd\viaduct')
    if ($LASTEXITCODE -ne 0) { throw "build failed for $($t.Name)" }
    Write-Output ("built " + $t.Name)
}
Remove-Item Env:GOOS -ErrorAction SilentlyContinue
Remove-Item Env:GOARCH -ErrorAction SilentlyContinue
Remove-Item Env:GOARM -ErrorAction SilentlyContinue
Write-Output ("bin_dir ready: " + $Out)
