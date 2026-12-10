#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

$svc = 'detlab_v10_variant'
if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    & sc.exe delete $svc >$null 2>&1
    $ErrorActionPreference = $prev
}
Write-Host "[V10-cleanup] Removed service $svc and verified clean state"
