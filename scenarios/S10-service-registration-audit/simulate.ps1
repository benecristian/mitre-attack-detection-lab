#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

$svc = 'detlab_s10_probe'
$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
    & sc.exe delete $svc >$null 2>&1
    Start-Sleep -Seconds 1
}
# Registered strictly with start= disabled and a non-existent placeholder path so nothing ever runs.
& sc.exe create $svc binPath= "C:\Users\Public\s10_noop_service.exe" start= disabled DisplayName= "DetLab S10 Audit Probe" | Out-Null
$rc = $LASTEXITCODE
$ErrorActionPreference = $prev
if ($rc -ne 0) { throw "sc.exe create failed (exit $rc)" }
Write-Host "[S10] Registered disabled service $svc pointing to user-writable path"
