#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

$u = 'detlab_s03_user'
if (Get-LocalUser -Name $u -ErrorAction SilentlyContinue) {
    Remove-LocalUser -Name $u
}
# Created strictly DISABLED and with NoPassword so it can never authenticate.
New-LocalUser -Name $u -NoPassword -Disabled -Description 'DetLab S03 harmless audit probe' | Out-Null
Add-LocalGroupMember -Group 'Administrators' -Member $u
Write-Host "[S03] Created disabled local user $u and added to Administrators"
