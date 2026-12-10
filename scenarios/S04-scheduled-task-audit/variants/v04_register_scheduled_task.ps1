#Requires -Version 5.1
# Held-Out Variant V04 (S04 / T1053): registers a disabled scheduled task via PowerShell's
# Register-ScheduledTask cmdlet (instead of schtasks.exe) pointing to C:\ProgramData\.
# Tests tool-agnostic OS auditing (Security EID 4698) across alternate writable folders.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

$taskName = 'detlab_v04_variant'
$taskPath = '\detlab\'
if (Get-ScheduledTask -TaskPath $taskPath -TaskName $taskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskPath $taskPath -TaskName $taskName -Confirm:$false
}
$action   = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c C:\ProgramData\v04_noop.cmd'
$trigger  = New-ScheduledTaskTrigger -Once -At ([datetime]::new(2099, 12, 31, 23, 59, 0))
$settings = New-ScheduledTaskSettingsSet -Disable
Register-ScheduledTask -TaskPath $taskPath -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings | Out-Null
Write-Host "[V04] Registered disabled scheduled task $taskPath$taskName via Register-ScheduledTask"
