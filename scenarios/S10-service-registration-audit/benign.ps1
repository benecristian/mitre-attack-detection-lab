#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
& sc.exe qc Sysmon64 >$null 2>&1
$ErrorActionPreference = $prev
Write-Host "[S10-benign] Queried existing signed system service configuration"
