#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

try { [void][System.Net.Dns]::GetHostAddresses('portal.example.invalid') } catch {}
Write-Host "[S07-benign] Issued 1 standard short-label .invalid DNS lookup"
