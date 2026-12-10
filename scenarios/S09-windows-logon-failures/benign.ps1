#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
& net.exe use \\127.0.0.1\IPC$ "HarmlessTypo_NoOp" /user:"DETLAB\s09_benign_typo" >$null 2>&1
$ErrorActionPreference = $prev
Write-Host "[S09-benign] Generated 1 isolated failed logon below spraying cardinality threshold"
