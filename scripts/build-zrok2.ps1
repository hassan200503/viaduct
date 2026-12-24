# Build the zrok2 node transport binaries from the vendored source.
#
# The vendored source lives at run\zrok-build\_zrok2-src (git-ignored) and
# carries three Viaduct-specific patches on top of upstream:
#   1. cmd\zrok2\modifyName.go - the viaduct2 adaptation layer.
#   2. cmd\zrok2\main.go - normalizeZrokArgs: some Android exec layers insert
#      the binary path between argv[0] and the real command line, so cobra
#      sees the path as the subcommand. The shim drops a path-like first
#      argument or the program's own path. It deliberately does NOT use a
#      hardcoded subcommand list: the first version did, missed enable and
#      disable, and every phone install failed at "zrok2 enable --headless".
#      scripts\zrok2-main.go.txt is the pinned copy applied below, so a
#      vendored source refresh cannot silently reintroduce the list-based
#      shim. The .go.txt name keeps it out of `go vet ./...` in this repo.
#   3. cmd\zrok2\androiddns - a copy of internal\androiddns (see there for
#      licensing and protocol notes). Pure-Go Android binaries have no
#      /etc/resolv.conf, so the main shim installs the dnsproxyd resolver
#      before cobra runs. The package is copied below so the vendored tree
#      stays self-contained; re-run this script after editing it.
#
# Target formats matter on Android: the phone build MUST be GOOS=android
# (PIE, e_type 3). A GOOS=linux static ET_EXEC is refused outright by
# Android's exec rule ("unexpected e_type: 2") - this exact failure shipped
# once and darkened every Android node. The output name keeps the -linux- form
# so installers, manifests and self-update paths stay unchanged.
#
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build-zrok2.ps1
$ErrorActionPreference = "Stop"

$src = Join-Path $PSScriptRoot "..\run\zrok-build\_zrok2-src"
if (-not (Test-Path (Join-Path $src "cmd\zrok2"))) {
  throw "vendored zrok2 source not found at $src - restore it before building"
}
$pinned = Join-Path $PSScriptRoot "zrok2-main.go.txt"
if (-not (Test-Path $pinned)) {
  throw "pinned zrok2 main.go not found at $pinned"
}
Copy-Item -LiteralPath $pinned -Destination (Join-Path $src "cmd\zrok2\main.go") -Force
Write-Output "applied pinned cmd/zrok2/main.go (argv shim + android resolver)"

$dnsSrc = Join-Path $PSScriptRoot "..\internal\androiddns"
$dnsDst = Join-Path $src "cmd\zrok2\androiddns"
New-Item -ItemType Directory -Force -Path $dnsDst | Out-Null
Get-ChildItem -LiteralPath $dnsSrc -Filter "*.go" |
  Where-Object { $_.Name -notlike "*_test.go" } |
  Copy-Item -Destination $dnsDst -Force
Copy-Item -LiteralPath (Join-Path $dnsSrc "LICENSE") -Destination (Join-Path $dnsDst "LICENSE") -Force
Write-Output "copied internal/androiddns into cmd/zrok2/androiddns"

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
  # The relay serves /bin and computes manifest hashes from these files.
  $bin = Join-Path $PSScriptRoot "..\run\production\bin"
  if (Test-Path $bin) {
    foreach ($n in @('zrok2-linux-arm64', 'zrok2-linux-amd64', 'zrok2-windows-amd64.exe')) {
      Copy-Item (Join-Path (Join-Path $PSScriptRoot "..\run\zrok-build") $n) (Join-Path $bin $n) -Force
      Write-Output "installed $n into production bin"
    }
  }
} finally {
  Pop-Location
}
Write-Output "source commit: $sha"
