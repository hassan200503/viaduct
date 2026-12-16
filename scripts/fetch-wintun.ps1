# Download the signed Wintun DLL used by the optional TUN front end.
# Usage: ./scripts/fetch-wintun.ps1 [-OutDir dist] [-Force]
param(
    [string]$OutDir = "",
    [switch]$Force
)

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $root "dist" }
$OutDir = [System.IO.Path]::GetFullPath($OutDir)

$version = "0.14.1"
$url = "https://www.wintun.net/builds/wintun-$version.zip"
$sha256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"

$dest = Join-Path $OutDir "wintun.dll"
if ((Test-Path -LiteralPath $dest) -and -not $Force) {
    Write-Output "wintun.dll already present at $dest (use -Force to replace)"
    exit 0
}

$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("viaduct-wintun-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
try {
    $zip = Join-Path $tmp "wintun.zip"
    Write-Output "downloading Wintun $version..."
    $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($curl) {
        # January 2026: www.wintun.net intermittently ends the TLS stream
        # under Invoke-WebRequest; curl handles the same request reliably.
        & $curl.Source -L --fail --silent --show-error -o $zip $url
        if ($LASTEXITCODE -ne 0) { throw "curl failed with exit code $LASTEXITCODE" }
    } else {
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zip
    }

    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash.ToLowerInvariant()
    if ($actual -ne $sha256) {
        throw "wintun.zip checksum mismatch: got $actual, want $sha256"
    }

    Expand-Archive -LiteralPath $zip -DestinationPath $tmp -Force
    $dll = Get-ChildItem -Path $tmp -Filter wintun.dll -Recurse |
        Where-Object { $_.FullName -match '\\amd64\\' } |
        Select-Object -First 1
    if (-not $dll) {
        throw "wintun.dll (amd64) not found in the archive"
    }
    $license = Get-ChildItem -Path $tmp -Filter LICENSE.txt -Recurse | Select-Object -First 1

    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    Copy-Item -LiteralPath $dll.FullName -Destination $dest -Force
    if ($license) {
        Copy-Item -LiteralPath $license.FullName -Destination (Join-Path $OutDir "wintun-LICENSE.txt") -Force
    }
    Write-Output "wrote $dest"
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
