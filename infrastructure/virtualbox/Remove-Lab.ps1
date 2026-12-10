<#
.SYNOPSIS
    Completely removes the detection lab VMs (and optionally local state/secrets).

.DESCRIPTION
    Safety guarantee for personal laptops:
      * ONLY deletes VMs listed in lab-config.ps1 ($DetLab.Wazuh.Name and
        $DetLab.Windows.Name) that belong to the '/detlab' group.
      * Unrelated VirtualBox VMs and VirtualBox itself are never modified.
      * Pass -PurgeState to also delete %USERPROFILE%\.detlab (SSH keys, secrets,
        cached OVA/ISO downloads, logs).
      * Pass -Force to skip the interactive confirmation prompt.
#>
[CmdletBinding()]
param(
    [switch]$PurgeState,
    [switch]$Force
)

. (Join-Path $PSScriptRoot '..\lab-config.ps1')

$targets = @($DetLab.Wazuh.Name, $DetLab.Windows.Name)

if (-not $Force) {
    $msg = "This will permanently delete lab VMs ($($targets -join ', '))"
    if ($PurgeState) { $msg += " AND remove $($DetLab.StateDir)" }
    $ans = Read-Host "$msg. Type YES to continue"
    if ($ans -ne 'YES') {
        Write-Step "Cancelled; nothing removed."
        exit 0
    }
}

foreach ($name in $targets) {
    if (-not (Test-VMExists $name)) {
        Write-Step "$name does not exist; skipping"
        continue
    }
    $info = Invoke-VBox showvminfo $name --machinereadable
    if ($info -notmatch 'groups="/detlab"') {
        throw "Refusing to delete '$name': it is not in group '$($DetLab.VMGroup)'."
    }
    if ((Get-VMState $name) -in @('running', 'paused', 'stuck')) {
        Write-Step "Powering off $name"
        Invoke-VBox controlvm $name poweroff | Out-Null
        Start-Sleep -Seconds 2
    }
    Write-Step "Unregistering and deleting $name + virtual disks"
    Invoke-VBox unregistervm $name --delete | Out-Null
}

if ($PurgeState -and (Test-Path $DetLab.StateDir)) {
    Write-Step "Removing lab state directory $($DetLab.StateDir)"
    Remove-Item -Recurse -Force $DetLab.StateDir
}

Write-Step "Teardown complete."
