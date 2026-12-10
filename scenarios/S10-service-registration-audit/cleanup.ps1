#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

$svc = 'detlab_s10_probe'
$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
    & sc.exe delete $svc | Out-Null
}
$ErrorActionPreference = $prev
Start-Sleep -Seconds 1
if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
    throw "Cleanup failed: service $svc still exists"
}
Write-Host "[S10-cleanup] Deleted service $svc and verified clean state"
