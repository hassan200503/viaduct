# Install, inspect or remove the Viaduct auto-connect scheduled tasks.
#
# Tasks (current user, least privilege, no elevation needed in the normal case):
#   ViaductAutoConnect  - starts the PC client at logon and when Windows reports
#                         that a network connected (NetworkProfile event 10000).
#   ViaductProxyWatchdog - every minute, restarts the client only if the system
#                         proxy still points at Viaduct while the client is dead.
#                         A clean connect-pc.ps1 -Stop restores the proxy, so the
#                         watchdog stays quiet after a deliberate stop.
#
# The auto-started client only uses connect_policy=tunnel_fallback. It keeps
# the PC online through Viaduct when the phone is healthy, and through the PC's
# own internet when the phone or relay is unavailable.
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-autoconnect.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-autoconnect.ps1 -Status
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-autoconnect.ps1 -StartNow
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install-autoconnect.ps1 -Remove
param(
    [switch]$Remove,
    [switch]$Status,
    [switch]$StartNow,
    [string]$ConfigDir = (Join-Path $PSScriptRoot "..\run\phone-test")
)
$ErrorActionPreference = "Stop"
$autoName = "ViaductAutoConnect"
$watchName = "ViaductProxyWatchdog"

function Show-Tasks {
    Get-ScheduledTask -TaskName $autoName, $watchName -ErrorAction SilentlyContinue | ForEach-Object {
        $info = Get-ScheduledTaskInfo -TaskName $_.TaskName -ErrorAction SilentlyContinue
        [pscustomobject]@{
            Task       = $_.TaskName
            State      = $_.State
            LastRun    = if ($info) { $info.LastRunTime } else { $null }
            LastResult = if ($info) { $info.LastTaskResult } else { $null }
            NextRun    = if ($info) { $info.NextRunTime } else { $null }
        }
    } | Format-Table -AutoSize
}

if ($Remove) {
    foreach ($name in @($autoName, $watchName)) {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
    }
    Write-Host "Removed Viaduct auto-connect tasks. The running client is not stopped."
    exit 0
}

if ($Status) {
    $tasks = @(Get-ScheduledTask -TaskName $autoName, $watchName -ErrorAction SilentlyContinue)
    if ($tasks.Count -eq 0) {
        Write-Host "Viaduct auto-connect tasks are not installed."
    } else {
        Show-Tasks
    }
    exit 0
}

$ConfigDir = (Resolve-Path $ConfigDir).Path
$connectScript = (Resolve-Path (Join-Path $PSScriptRoot "connect-pc.ps1")).Path
$clientExe = Join-Path $ConfigDir "viaduct-client.exe"
$clientCfg = Join-Path $ConfigDir "client-tunnel.json"
if (-not (Test-Path $clientExe)) { throw "Client binary not found: $clientExe" }
if (-not (Test-Path $clientCfg)) { throw "Client config not found: $clientCfg" }
$cfgObj = Get-Content -Path $clientCfg -Raw | ConvertFrom-Json
if ($cfgObj.connect_policy -ne "tunnel_fallback") {
    throw "Auto-connect requires connect_policy=tunnel_fallback in $clientCfg (found '$($cfgObj.connect_policy)')."
}

$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$ps = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
$stamp = (Get-Date).ToString("yyyy-MM-ddTHH:mm:ss")
function X([string]$s) { return [System.Security.SecurityElement]::Escape($s) }

function New-TaskXml {
    param([string]$Description, [string]$TriggersXml, [string]$Arguments, [string]$TimeLimit)
    return @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>$(X $Description)</Description>
    <Author>$(X $user)</Author>
  </RegistrationInfo>
  <Triggers>
$TriggersXml
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>$(X $user)</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>$TimeLimit</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$(X $ps)</Command>
      <Arguments>$(X $Arguments)</Arguments>
      <WorkingDirectory>$(X $ConfigDir)</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"@
}

$autoArgs = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$connectScript`" -Auto -ConfigDir `"$ConfigDir`""
$autoTriggers = @"
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>$(X $user)</UserId>
      <Delay>PT5S</Delay>
    </LogonTrigger>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>&lt;QueryList&gt;&lt;Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational"&gt;&lt;Select Path="Microsoft-Windows-NetworkProfile/Operational"&gt;*[System[EventID=10000]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>
      <Delay>PT2S</Delay>
    </EventTrigger>
"@
$autoXml = New-TaskXml -Description "Start the Viaduct PC client at logon and when a network connects. Uses tunnel_fallback so the PC stays online when the phone or relay is unavailable." -TriggersXml $autoTriggers -Arguments $autoArgs -TimeLimit "PT2M"
Register-ScheduledTask -TaskName $autoName -Xml $autoXml -Force | Out-Null

$watchArgs = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$connectScript`" -Watch -ConfigDir `"$ConfigDir`""
$watchTriggers = @"
    <TimeTrigger>
      <Repetition>
        <Interval>PT1M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>$(X $stamp)</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
"@
$watchXml = New-TaskXml -Description "Recover the Viaduct PC client if the system proxy points at Viaduct while the client is not running. Does nothing after a clean stop." -TriggersXml $watchTriggers -Arguments $watchArgs -TimeLimit "PT1M"
Register-ScheduledTask -TaskName $watchName -Xml $watchXml -Force | Out-Null

Write-Host "Installed Viaduct auto-connect tasks for $user."
Show-Tasks
if ($StartNow) {
    Start-ScheduledTask -TaskName $autoName
    Write-Host "Started $autoName."
}
Write-Host "Log: $(Join-Path $ConfigDir 'autoconnect.log')"
