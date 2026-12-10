#Requires -Version 5.1
# Held-Out Variant V02 (S02 / T1059): invokes PowerShell using abbreviated CLI flags
# (-win h -ec) that powershell.exe natively parses as -WindowStyle Hidden -EncodedCommand.
# Tests whether static string rules generalize beyond full/common flag spellings.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

$plain = 'Write-Output "v02-harmless-abbreviated-probe"'
$b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($plain))
& powershell.exe -nop -noni -win h -ec $b64 | Out-Null
Write-Host "[V02] Executed harmless PowerShell probe with abbreviated flags (-win h -ec)"
