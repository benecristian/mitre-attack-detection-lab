#Requires -Version 5.1
# Held-Out Variant V10 (S10 / T1543): registers a disabled service via PowerShell's
# New-Service cmdlet (instead of sc.exe) referencing C:\Windows\Temp\.
# Tests tool-agnostic Security EID 4697 detection across alternate writable folders.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

$svc = 'detlab_v10_variant'
if (Get-Service -Name $svc -ErrorAction SilentlyContinue) {
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    & sc.exe delete $svc >$null 2>&1
    $ErrorActionPreference = $prev
    Start-Sleep -Seconds 1
}
New-Service -Name $svc -BinaryPathName 'C:\Windows\Temp\v10_noop_service.exe' -DisplayName 'DetLab V10 Audit Variant' -StartupType Disabled | Out-Null
Write-Host "[V10] Registered disabled service $svc via New-Service pointing to C:\Windows\Temp\"
