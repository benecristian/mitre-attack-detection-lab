#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

$tn = '\detlab\detlab_s04_probe'
$futureDate = ([datetime]::new(2099, 12, 31)).ToString((Get-Culture).DateTimeFormat.ShortDatePattern)
$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
& schtasks.exe /Create /TN $tn /TR "cmd.exe /c C:\Users\Public\s04_noop.cmd" /SC ONCE /SD $futureDate /ST 23:59 /F | Out-Null
$rc1 = $LASTEXITCODE
& schtasks.exe /Change /TN $tn /DISABLE | Out-Null
$ErrorActionPreference = $prev
if ($rc1 -ne 0) { throw "schtasks /Create failed (exit $rc1)" }
Write-Host "[S04] Registered disabled scheduled task $tn referencing user-writable path"
