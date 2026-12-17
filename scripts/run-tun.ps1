# Run the optional Windows TUN front end, requesting elevation if needed.
#
# UDP (WebRTC media) always goes through the Viaduct tunnel. TCP goes through
# the tunnel too when the config sets "split_tcp": false (full tunnel); with
# the default it bypasses the tunnel on the physical adapter. Start the client
# first. Stop with Ctrl+C so routes and adapter settings are removed.
#
# Usage:
#   .\scripts\run-tun.ps1                         (uses run\production\tun.json if
#                                                  present, else scripts\tun.example.json)
#   .\scripts\run-tun.ps1 -Config C:\path\tun.json
param(
    [string]$Config = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "dist\viaduct-windows-amd64.exe"

if (-not $Config) {
    $prod = Join-Path $root "run\production\tun.json"
    if (Test-Path -LiteralPath $prod) {
        $Config = $prod
    } else {
        $Config = Join-Path $PSScriptRoot "tun.example.json"
    }
}
# Resolve before elevation: the elevated process may start in another directory.
$Config = [System.IO.Path]::GetFullPath($Config, (Get-Location).Path)
if (-not (Test-Path -LiteralPath $Config)) {
    throw "missing config $Config (copy scripts\tun.example.json and set proxy)"
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Output "requesting administrator rights..."
    $argList = @(
        "-NoProfile", "-ExecutionPolicy", "Bypass",
        "-File", "`"$PSCommandPath`"", "-Config", "`"$Config`""
    )
    Start-Process -FilePath "powershell.exe" -Verb RunAs -WorkingDirectory $root -ArgumentList $argList
    exit 0
}

if (-not (Test-Path -LiteralPath $exe)) {
    throw "missing $exe (run scripts/build.ps1)"
}
$wintun = Join-Path (Split-Path -Parent $exe) "wintun.dll"
if (-not (Test-Path -LiteralPath $wintun)) {
    throw "missing $wintun (run scripts/fetch-wintun.ps1)"
}
$logDir = Join-Path $root "run"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir "tun.log"

# Wintun writes progress lines (for example "Using existing driver") to
# stderr. With ErrorActionPreference=Stop, PowerShell would treat those as a
# terminating error and kill the TUN. Keep them as plain log text instead.
$ErrorActionPreference = "Continue"
& $exe tun -config $Config 2>&1 | ForEach-Object { "$_" } | Tee-Object -FilePath $log -Append
$code = $LASTEXITCODE
$ErrorActionPreference = "Stop"
exit $code
