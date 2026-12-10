#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
foreach ($tn in '\detlab\detlab_s04_probe', '\detlab\detlab_s04_benign') {
    & schtasks.exe /Delete /TN $tn /F >$null 2>&1
}
$ErrorActionPreference = $prev
if (Get-ScheduledTask -TaskName 'detlab_s04_probe' -ErrorAction SilentlyContinue) {
    throw "Cleanup failed: detlab_s04_probe still exists"
}
Write-Host "[S04-cleanup] Unregistered test tasks and verified clean state"
