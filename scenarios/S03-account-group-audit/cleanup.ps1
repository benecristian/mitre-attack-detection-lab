#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

foreach ($u in 'detlab_s03_user', 'detlab_s03_standard') {
    if (Get-LocalUser -Name $u -ErrorAction SilentlyContinue) {
        Remove-LocalUser -Name $u
    }
    if (Get-LocalUser -Name $u -ErrorAction SilentlyContinue) {
        throw "Cleanup failed: local user $u still exists"
    }
}
Write-Host "[S03-cleanup] Removed test accounts and verified clean state"
