#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

$tn = '\detlab\detlab_s04_benign'
$futureDate = ([datetime]::new(2099, 12, 31)).ToString((Get-Culture).DateTimeFormat.ShortDatePattern)
$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
& schtasks.exe /Create /TN $tn /TR "C:\Windows\System32\hostname.exe" /SC ONCE /SD $futureDate /ST 23:59 /F | Out-Null
& schtasks.exe /Change /TN $tn /DISABLE | Out-Null
& schtasks.exe /Delete /TN $tn /F | Out-Null
$ErrorActionPreference = $prev
Write-Host "[S04-benign] Registered and removed system-binary task $tn"
