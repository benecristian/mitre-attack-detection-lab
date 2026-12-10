#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

& powershell.exe -NoProfile -NonInteractive -Command "Get-TimeZone | Out-Null"
Write-Host "[S02-benign] Executed standard unencoded PowerShell command"
