# Viaduct Plan C - friend's machine on campus Wi-Fi (zero new hardware).
# Assembles two packages from the existing plan-a PKI + zrok share reservation:
#   friend-package: relay + agent + zrok share  (runs on the campus machine)
#   home-package:   zrok access + client        (runs on the home laptop)
# Prereq: scripts\plan-a-phone.ps1 has run once on this laptop (creates the
# PKI under run\plan-a-phone\secrets and reserves share 'viaduct-relay').
param(
  [string]$Stamp = (Get-Date -Format 'yyyyMMdd-HHmmss')
)
$ErrorActionPreference = 'Continue'

function Note($m) { Write-Host $m }
function Fail($m) { Write-Host "FATAL: $m" -ForegroundColor Red; exit 2 }

$repo = Split-Path $PSScriptRoot -Parent
$base = Join-Path $repo 'run\plan-c-friend'
$fpkg = Join-Path $base 'friend-package'
$hpkg = Join-Path $base 'home-package'
$secrets = Join-Path $repo 'run\plan-a-phone\secrets'
$distExe = Join-Path $repo 'dist\viaduct-windows-amd64.exe'
$zrok = Join-Path $repo 'run\tools\zrok\zrok2.exe'

foreach ($f in @((Join-Path $secrets 'relay.json'), (Join-Path $secrets 'agent.json'), (Join-Path $secrets 'client.json'), $distExe, $zrok)) {
  if (-not (Test-Path $f)) { Fail "missing $f - run scripts\plan-a-phone.ps1 first" }
}

# --- friend package (campus machine) ----------------------------------------
New-Item -ItemType Directory -Force -Path $fpkg | Out-Null
foreach ($f in @('relay.json', 'relay.pem', 'relay-key.pem', 'agent.json', 'agent.pem', 'agent-key.pem', 'ca.pem')) {
  Copy-Item (Join-Path $secrets $f) $fpkg -Force
}
Copy-Item $distExe $fpkg -Force
Copy-Item $zrok $fpkg -Force

@'
@echo off
rem Viaduct campus-side stack (relay + agent + zrok share). Idempotent.
set D=%LOCALAPPDATA%\Viaduct
if not exist "%D%" mkdir "%D%"
copy /y "%~dp0viaduct-windows-amd64.exe" "%D%\" >nul
copy /y "%~dp0zrok2.exe" "%D%\" >nul
copy /y "%~dp0relay.json" "%D%\" >nul
copy /y "%~dp0relay.pem" "%D%\" >nul
copy /y "%~dp0relay-key.pem" "%D%\" >nul
copy /y "%~dp0agent.json" "%D%\" >nul
copy /y "%~dp0agent.pem" "%D%\" >nul
copy /y "%~dp0agent-key.pem" "%D%\" >nul
copy /y "%~dp0ca.pem" "%D%\" >nul
schtasks /Create /F /SC ONLOGON /TN "ViaductCampus" /TR "\"%D%\start-campus.bat\"" >nul 2>&1
echo Installed. Starting the stack now...
call "%D%\start-campus.bat"
echo.
echo Campus stack is running. It will start automatically at every logon.
echo Health:  curl http://127.0.0.1:18083/status   (agent_connected true after zrok joins)
pause
'@ | Set-Content -Path (Join-Path $fpkg 'install-campus.bat') -Encoding ASCII

@'
@echo off
set D=%LOCALAPPDATA%\Viaduct
start "viaduct-relay" /min cmd /c """%D%\viaduct-windows-amd64.exe"" relay -config ""%D%\relay.json"" >> ""%D%\relay.log"" 2>&1"
timeout /t 2 /nobreak >nul
start "viaduct-agent" /min cmd /c """%D%\viaduct-windows-amd64.exe"" agent -config ""%D%\agent.json"" >> ""%D%\agent.log"" 2>&1"
start "viaduct-zrok" /min cmd /c """%D%\zrok2.exe"" share private --share-token viaduct-relay --headless 127.0.0.1:7443 >> ""%D%\zrok.log"" 2>&1"
'@ | Set-Content -Path (Join-Path $fpkg 'start-campus.bat') -Encoding ASCII

@'
@echo off
rem One-time: enable the zrok environment on this machine (owner's account).
set D=%LOCALAPPDATA%\Viaduct
if not exist "%D%" mkdir "%D%"
copy /y "%~dp0zrok2.exe" "%D%\" >nul
set /p TOK=Paste the zrok account token: 
"%D%\zrok2.exe" enable %TOK%
echo Done - now run install-campus.bat
pause
'@ | Set-Content -Path (Join-Path $fpkg 'enable-zrok.bat') -Encoding ASCII

@'
VIADUCT CAMPUS MACHINE - 10-MINUTE SETUP (Windows)
==================================================
This machine becomes the always-on campus side of the Viaduct tunnel.
Nothing is installed system-wide; everything lives in %LOCALAPPDATA%\Viaduct
and one scheduled task. Remove = delete that folder + the task.

 1) Copy this whole folder to this PC (USB is fine).
 2) Double-click  enable-zrok.bat  -> paste the account token (ask the owner).
    (One time only. Needs internet - campus Wi-Fi is fine.)
 3) Double-click  install-campus.bat
    - installs to %LOCALAPPDATA%\Viaduct
    - registers autostart at every logon
    - starts relay + agent + zrok share
 4) Done. Keep the PC plugged in and logged in. Verify:
       curl http://127.0.0.1:18083/status    -> agent_connected: true
    (from the owner's laptop) http://127.0.0.1:18788 -> paired: true

UNINSTALL
    schtasks /Delete /TN "ViaductCampus" /F
    rmdir /s /q %LOCALAPPDATA%\Viaduct
'@ | Set-Content -Path (Join-Path $fpkg 'README-FRIEND.txt') -Encoding ASCII

# --- home package (owner's laptop, for trickle-bundle days) -----------------
New-Item -ItemType Directory -Force -Path $hpkg | Out-Null
foreach ($f in @('client.json', 'client.pem', 'client-key.pem', 'ca.pem')) {
  Copy-Item (Join-Path $secrets $f) $hpkg -Force
}
Copy-Item $distExe $hpkg -Force
Copy-Item $zrok $hpkg -Force

@'
@echo off
rem Viaduct home side: zrok access + SOCKS client. Needs ANY internet
rem (a small phone-hotspot bundle is enough - the campus side does the rest).
set D=%LOCALAPPDATA%\Viaduct
if not exist "%D%" mkdir "%D%"
copy /y "%~dp0*.*" "%D%" >nul 2>&1
set /p TOK=Paste the zrok account token (one time): 
"%D%\zrok2.exe" enable %TOK%
start "viaduct-access" /min cmd /c """%D%\zrok2.exe"" access private viaduct-relay --bind 127.0.0.1:7443 --headless >> ""%D%\zrok-access.log"" 2>&1"
timeout /t 4 /nobreak >nul
start "viaduct-client" /min cmd /c """%D%\viaduct-windows-amd64.exe"" client -config ""%D%\client.json"" >> ""%D%\client.log"" 2>&1"
echo.
echo Tunnel is up (while this laptop has any internet).
echo   Browse via SOCKS5 127.0.0.1:11081 (remote DNS)
echo   Dashboard: http://127.0.0.1:18788   (paired: true when campus side is up)
echo Campus machine must be running (README-FRIEND.txt step 3).
pause
'@ | Set-Content -Path (Join-Path $hpkg 'start-home.bat') -Encoding ASCII

@'
VIADUCT HOME SIDE (owner's laptop)
==================================
Use on days when this laptop has ANY internet (small hotspot bundle, a
friend's phone, whatever). The campus machine carries the egress.

 1) Connect to any internet source.
 2) Double-click  start-home.bat  -> paste the zrok account token once.
 3) Browse: SOCKS5 127.0.0.1:11081 (remote DNS). Dashboard: http://127.0.0.1:18788

Data note: every byte you browse crosses THIS laptop's link. The campus side
changes who the internet sees (university IP, university bandwidth for the
far half), it does not reduce this link's usage. To stretch a small bundle,
pair this with the compression proxy (docs/plan-d-squeeze).
'@ | Set-Content -Path (Join-Path $hpkg 'README-HOME.txt') -Encoding ASCII

# --- verify configs load through the real strict loader ---------------------
$testFile = Join-Path $env:TEMP "viaduct-pkgcheck-$Stamp.go"
@'
package config

import (
	"os"
	"testing"
)

func TestThrowawayPackageConfigs(t *testing.T) {
	dir := os.Getenv("VIADUCT_PKG_DIR")
	if dir == "" {
		t.Skip("no dir")
	}
	for _, name := range []string{"relay.json", "agent.json", "client.json"} {
		p := dir + "\\" + name
		switch name {
		case "relay.json":
			if _, err := LoadRelay(p); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		case "agent.json":
			if _, err := LoadAgent(p); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		case "client.json":
			if _, err := LoadClient(p); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
	}
}
'@ | Set-Content -Path (Join-Path $repo 'internal\config\zz_throwaway_pkg_test.go') -Encoding UTF8
$env:VIADUCT_PKG_DIR = $secrets
$ok = $true
try {
  $out = & go test ./internal/config -run TestThrowawayPackageConfigs -count=1 2>&1
  Write-Host $out
  if ($LASTEXITCODE -ne 0) { $ok = $false }
} finally {
  Remove-Item (Join-Path $repo 'internal\config\zz_throwaway_pkg_test.go') -Force
  Remove-Item Env:VIADUCT_PKG_DIR -ErrorAction SilentlyContinue
}
if (-not $ok) { Fail "package configs failed strict loading" }

Note ""
Note "=== Plan C (friend machine) is prepared ==="
Note "friend-package: $fpkg   <- copy to the campus machine, follow README-FRIEND.txt"
Note "home-package  : $hpkg   <- stays with you; run start-home.bat on days with any internet"
Note "share token   : viaduct-relay (reserved; both sides reuse it)"
Note "One campus device at a time: this PKI serves exactly one agent connection."
exit 0
