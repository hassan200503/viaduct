# Add a Windows Wi-Fi profile for the phone's "Viaduct" hotspot so this PC can
# join it automatically when the phone hotspot is on. No administrator rights
# are needed: the profile is added for the current Windows user.
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-viaduct-wifi.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-viaduct-wifi.ps1 -Status
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-viaduct-wifi.ps1 -Remove
#
# The password is the phone hotspot password. It is asked for without echo and
# stored only in the Windows WLAN profile, never in this repository or in logs.
# Set the phone hotspot to:
#   Network name: Viaduct
#   Security:     WPA2-Personal
#   Password:     8 to 63 characters
param(
    [string]$Ssid = "Viaduct",
    [string]$Password = "",
    [switch]$Status,
    [switch]$Remove,
    [switch]$ConnectNow,
    [switch]$ValidateOnly
)
$ErrorActionPreference = "Stop"

function Get-WifiInterface {
    $out = & netsh wlan show interfaces 2>$null
    if ($LASTEXITCODE -ne 0) { return $null }
    $name = ""
    $state = ""
    $ssid = ""
    foreach ($line in $out) {
        if ($line -match '^\s*Name\s*:\s*(.+?)\s*$') { $name = $Matches[1] }
        elseif ($line -match '^\s*State\s*:\s*(.+?)\s*$') { $state = $Matches[1] }
        elseif ($line -match '^\s*SSID\s*:\s*(.+?)\s*$') { $ssid = $Matches[1] }
    }
    if (-not $name) { return $null }
    [pscustomobject]@{ Name = $name; State = $state; Ssid = $ssid }
}

function Show-WifiStatus {
    $prof = & netsh wlan show profiles name="$Ssid" 2>$null
    $hasProfile = (($LASTEXITCODE -eq 0) -and (($prof -join "`n") -match [regex]::Escape($Ssid)))
    $iface = Get-WifiInterface
    Write-Host "Wi-Fi profile '$Ssid': $(if ($hasProfile) { 'installed' } else { 'not installed' })"
    if ($iface) {
        Write-Host "Adapter: $($iface.Name)  state=$($iface.State)  connected SSID=$($iface.Ssid)"
    } else {
        Write-Host "No Wi-Fi adapter was reported by netsh."
    }
}

if ($Status) {
    Show-WifiStatus
    exit 0
}

if ($Remove) {
    & netsh wlan delete profile name="$Ssid" 2>$null | Out-Null
    Write-Host "Removed Wi-Fi profile '$Ssid' (if it existed)."
    exit 0
}

if ($Ssid -ne "Viaduct") {
    # Allowed for testing, but keep the default obvious in messages.
    Write-Host "Using custom SSID '$Ssid'."
}
if ($Ssid.Length -lt 1 -or $Ssid.Length -gt 32) {
    throw "SSID must be 1 to 32 characters."
}

if (-not $Password) {
    $sec = Read-Host "Phone hotspot password for '$Ssid'" -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try {
        $Password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}
if ($Password.Length -lt 8 -or $Password.Length -gt 63) {
    throw "WPA2 password must be 8 to 63 characters."
}
if ($Password -match '[\x00-\x1f\x7f]') {
    throw "Password contains control characters."
}

$hex = -join ([Text.Encoding]::UTF8.GetBytes($Ssid) | ForEach-Object { $_.ToString("X2") })
$xmlSsid = [Security.SecurityElement]::Escape($Ssid)
$xmlPass = [Security.SecurityElement]::Escape($Password)
$profileXml = @"
<?xml version="1.0" encoding="UTF-8"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>$xmlSsid</name>
  <SSIDConfig>
    <SSID>
      <name>$xmlSsid</name>
      <hex>$hex</hex>
    </SSID>
    <nonBroadcast>false</nonBroadcast>
  </SSIDConfig>
  <connectionType>ESS</connectionType>
  <connectionMode>auto</connectionMode>
  <autoSwitch>true</autoSwitch>
  <MSM>
    <security>
      <authEncryption>
        <authentication>WPA2PSK</authentication>
        <encryption>AES</encryption>
        <useOneX>false</useOneX>
      </authEncryption>
      <sharedKey>
        <keyType>passPhrase</keyType>
        <protected>false</protected>
        <keyMaterial>$xmlPass</keyMaterial>
      </sharedKey>
    </security>
  </MSM>
</WLANProfile>
"@

if ($ValidateOnly) {
    $doc = New-Object System.Xml.XmlDocument
    $doc.LoadXml($profileXml)
    Write-Host "Profile XML for '$Ssid' is valid (WPA2-Personal, AES, auto-connect)."
    exit 0
}

$tmp = Join-Path $env:TEMP ("viaduct-wlan-" + [Guid]::NewGuid().ToString("N") + ".xml")
try {
    [System.IO.File]::WriteAllText($tmp, $profileXml, (New-Object System.Text.UTF8Encoding($false)))
    $out = & netsh wlan add profile filename="$tmp" user=current 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "netsh wlan add profile failed: $($out -join ' ')"
    }
    # Keep auto-connect explicit even if the XML was accepted with defaults.
    & netsh wlan set profileparameter name="$Ssid" connectionmode=auto 2>&1 | Out-Null
} finally {
    Remove-Item -Force -ErrorAction SilentlyContinue $tmp
}

Write-Host "Installed Wi-Fi profile '$Ssid' with auto-connect."
Show-WifiStatus
if ($ConnectNow) {
    $res = & netsh wlan connect name="$Ssid" ssid="$Ssid" 2>&1
    Write-Host "Connect request: $($res -join ' ')"
    Write-Host "The phone hotspot must be on and in range."
}
Write-Host "If the phone hotspot is on, Windows can now join it; connect-pc.ps1 -Auto also requests it."
