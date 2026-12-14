# Build the zrok2 node transport binaries from the vendored source.
#
# The vendored source lives at run\zrok-build\_zrok2-src (git-ignored) and
# carries two Viaduct-specific patches on top of upstream:
#   1. cmd\zrok2\modifyName.go - the viaduct2 adaptation layer.
#   2. cmd\zrok2\main.go - normalizeZrokArgs: some Android exec layers insert
#      the binary path between argv[0] and the real command line, so cobra
#      sees the path as the subcommand. The shim drops that token when the
#      first argument is a path and the second is a known subcommand. This is
#      the same defense as cmd\viaduct\normalizeArgs.
#
# Target formats matter on Android: the phone build MUST be GOOS=android
# (PIE, e_type 3). A GOOS=linux static ET_EXEC is refused outright by
# Android's exec rule ("unexpected e_type: 2") - this exact failure shipped
# once and darkened every phone node. The output name keeps the -linux- form
# so installers, manifests and self-update paths stay unchanged.
#
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-zrok2.ps1
$ErrorActionPreference = "Stop"

$src = Join-Path $PSScriptRoot "..\run\zrok-build\_zrok2-src"
if (-not (Test-Path (Join-Path $src "cmd\zrok2"))) {
  throw "vendored zrok2 source not found at $src - restore it before building"
}
$sha = (git -C $src rev-parse --short=12 HEAD 2>$null)
if (-not $?) { $sha = "unknown" }

Push-Location $src
try {
  $env:CGO_ENABLED = "0"
  # Phone: GOOS=android PIE (the only ELF form Android executes).
  $env:GOOS = "android"; $env:GOARCH = "arm64"; $env:GOARM = ""
  go build -trimpath -ldflags "-s -w" -o "..\zrok2-linux-arm64" ./cmd/zrok2
  if ($LASTEXITCODE -ne 0) { throw "zrok2 android/arm64 build failed" }
  Write-Output "built zrok2-linux-arm64 (GOOS=android PIE)"
  # Server-class linux: ET_EXEC static is correct off-Android.
  $env:GOOS = "linux"; $env:GOARCH = "amd64"
  go build -trimpath -ldflags "-s -w" -o "..\zrok2-linux-amd64" ./cmd/zrok2
  if ($LASTEXITCODE -ne 0) { throw "zrok2 linux/amd64 build failed" }
  Write-Output "built zrok2-linux-amd64"
  $env:GOOS = "windows"; $env:GOARCH = "amd64"
  go build -trimpath -ldflags "-s -w" -o "..\zrok2-windows-amd64.exe" ./cmd/zrok2
  if ($LASTEXITCODE -ne 0) { throw "zrok2 windows/amd64 build failed" }
  Write-Output "built zrok2-windows-amd64.exe"
} finally {
  Pop-Location
}
Write-Output "source commit: $sha"
