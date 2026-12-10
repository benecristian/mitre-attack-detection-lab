#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

$u = 'detlab_s03_standard'
if (Get-LocalUser -Name $u -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $u }
New-LocalUser -Name $u -NoPassword -Disabled -Description 'DetLab S03 benign standard user' | Out-Null
Remove-LocalUser -Name $u
Write-Host "[S03-benign] Created and removed non-privileged disabled account $u"
