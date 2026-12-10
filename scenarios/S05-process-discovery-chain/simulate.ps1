#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

# Spawns one cmd.exe parent that runs 4 built-in status binaries with output discarded to NUL.
& cmd.exe /c "whoami.exe >NUL & hostname.exe >NUL & ipconfig.exe >NUL & net.exe config workstation >NUL"
Write-Host "[S05] Executed 4-child local discovery chain under single cmd.exe parent"
