#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

# Harmless inert command encoded in UTF-16LE Base64 strictly to exercise -EncodedCommand CLI & ScriptBlock telemetry.
$plain = 'Write-Output "s02-harmless-telemetry-probe"'
$b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($plain))
& powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand $b64 | Out-Null
Write-Host "[S02] Executed harmless encoded PowerShell probe"
