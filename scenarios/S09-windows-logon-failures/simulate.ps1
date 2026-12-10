#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

# Strictly targets loopback 127.0.0.1 with 5 synthetic non-existent usernames so real accounts
# cannot lock out while LSA records failed network logon telemetry across distinct accounts.
$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
foreach ($n in '01','02','03','04','05') {
    & net.exe use \\127.0.0.1\IPC$ "HarmlessProbe_NoOp" /user:"DETLAB\s09_fakeuser_$n" >$null 2>&1
}
$ErrorActionPreference = $prev
Write-Host "[S09] Generated 5 distinct-account failed loopback network logons"
