# Viaduct logon auto-start entry point.
#
# Windows fires viaduct-production.cmd (Startup folder) at every logon; the
# network (Wi-Fi, zrok's controller) is often not ready in the first seconds.
# This wrapper retries the idempotent production-up.ps1 until it succeeds or
# attempts run out, logging to run\production\logs\autostart.log.
#
# production-up.ps1 is single-instance mutex-guarded, so overlapping fires are
# harmless, and it exits 0 both on success and when another instance holds the
# bring-up lock.
$ErrorActionPreference = 'Continue'
$repo = Resolve-Path (Join-Path $PSScriptRoot "..")
$logDir = Join-Path $repo "run\production\logs"
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir "autostart.log"

Start-Transcript -Path $log -Append | Out-Null
Write-Output ("=== viaduct autostart " + (Get-Date).ToUniversalTime().ToString("o") + " ===")

$maxAttempts = 12
$exitCode = 1
for ($i = 1; $i -le $maxAttempts; $i++) {
    Write-Output ("attempt $i of $maxAttempts ...")
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "production-up.ps1") -SkipBuild
    if ($LASTEXITCODE -eq 0) {
        Write-Output "production-up succeeded; the stack is up."
        $exitCode = 0
        break
    }
    Write-Output ("attempt $i failed (exit $LASTEXITCODE); retrying in 30 seconds ...")
    Start-Sleep -Seconds 30
}
if ($exitCode -ne 0) {
    Write-Output "all attempts failed; giving up until the next logon."
}
Stop-Transcript | Out-Null
exit $exitCode
