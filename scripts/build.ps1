# Cross-compile Viaduct binaries for deployment targets.
# Usage: ./scripts/build.sh [version]
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root "dist"
$version = if ($args.Count -gt 0) { $args[0] } else { git -C $root describe --always --dirty 2>$null; if (-not $?) { "dev" } }
$commit = (git -C $root rev-parse --short=12 HEAD 2>$null)
if (-not $commit) { $commit = "unknown" }
$date = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

New-Item -ItemType Directory -Force -Path $out | Out-Null

$targets = @(
  @{ os = "linux";   arch = "amd64" },
  @{ os = "linux";   arch = "arm64" },
  @{ os = "linux";   arch = "arm"; goarm = "7" },
  # Phone binary: GOOS=android (PIE, e_type 3) is the ONLY ELF form Android
  # executes: fully static ET_EXEC binaries are refused ("unexpected
  # e_type: 2") and a linux PIE's glibc interp path does not exist on
  # Android. Some devices mangle argv for such binaries (the program sees
  # its own path as the first argument); the binary itself compensates for
  # that in cmd/viaduct.normalizeArgs, and the installer preflight
  # self-reports the device's argv through /install-diag.
  @{ os = "android"; arch = "arm64" },
  @{ os = "windows"; arch = "amd64" }
)

Push-Location $root
try {
  foreach ($t in $targets) {
    $env:GOOS = $t.os
    $env:GOARCH = $t.arch
    $env:GOARM = if ($t.goarm) { $t.goarm } else { "" }
    $env:CGO_ENABLED = "0"
    $ext = if ($t.os -eq "windows") { ".exe" } else { "" }
    $name = if ($t.outname) { "$($t.outname)$ext" } else { "viaduct-$($t.os)-$($t.arch)$ext" }
    $ldflags = "-s -w -X github.com/hassan200503/viaduct/internal/version.Version=$version -X github.com/hassan200503/viaduct/internal/version.Commit=$commit -X github.com/hassan200503/viaduct/internal/version.BuildDate=$date"
    go build -trimpath -ldflags $ldflags -o (Join-Path $out $name) ./cmd/viaduct
    if ($LASTEXITCODE -ne 0) { throw "go build failed for $name" }
    go build -trimpath -o (Join-Path $out "viaduct-origin-$($t.os)-$($t.arch)$ext") ./cmd/viaduct-origin
    if ($LASTEXITCODE -ne 0) { throw "go build failed for viaduct-origin ($($t.os)/$($t.arch))" }
    go build -trimpath -o (Join-Path $out "viaduct-wan-$($t.os)-$($t.arch)$ext") ./cmd/viaduct-wan
    if ($LASTEXITCODE -ne 0) { throw "go build failed for viaduct-wan ($($t.os)/$($t.arch))" }
    go build -trimpath -o (Join-Path $out "viaduct-shelf-$($t.os)-$($t.arch)$ext") ./cmd/viaduct-shelf
    if ($LASTEXITCODE -ne 0) { throw "go build failed for viaduct-shelf ($($t.os)/$($t.arch))" }
    Write-Output "built $name"
  }
} finally {
  Pop-Location
}
