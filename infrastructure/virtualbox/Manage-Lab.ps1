<#
.SYNOPSIS
    Safe lifecycle manager for the MITRE ATT&CK Detection Lab VMs.

.DESCRIPTION
    Controls ONLY VirtualBox machines inside the '/detlab' group (detlab-wazuh,
    detlab-win11). Pre-existing unrelated VirtualBox VMs are never touched.

    Actions:
      status              Show VM power states, IPs, and Windows NAT link state.
      start               Boot lab VMs headless (or GUI with -Gui for Windows).
      stop                Gracefully ACPI-shut down running lab VMs.
      snapshot            Take a 'clean-baseline' snapshot (stops VMs first for consistency).
      revert              Restore both VMs to the 'clean-baseline' snapshot.
      isolate-windows     Disconnect Windows VM NIC1 (NAT) so simulations cannot reach internet.
      restore-windows-nat Reconnect Windows VM NIC1 (NAT) for updates/setup only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('status', 'start', 'stop', 'snapshot', 'revert', 'isolate-windows', 'restore-windows-nat')]
    [string]$Action,

    [string]$SnapshotName = 'clean-baseline',
    [switch]$Gui
)

. (Join-Path $PSScriptRoot '..\lab-config.ps1')

$labVms = @($DetLab.Wazuh.Name, $DetLab.Windows.Name)

function Wait-VMStopped {
    param([string]$Name, [int]$TimeoutSec = 120)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-VMState $Name) -eq 'running') {
        if ((Get-Date) -gt $deadline) {
            Write-Step "ACPI shutdown timed out for $Name; forcing poweroff"
            Invoke-VBox controlvm $Name poweroff | Out-Null
            break
        }
        Start-Sleep -Seconds 3
    }
}

switch ($Action) {
    'status' {
        foreach ($name in $labVms) {
            if (-not (Test-VMExists $name)) {
                Write-Host "$name : NOT CREATED"
                continue
            }
            $info = Invoke-VBox showvminfo $name --machinereadable
            $state = (($info | Select-String '^VMState=') -replace 'VMState="(.*)"', '$1')
            $ram = (($info | Select-String '^memory=') -replace 'memory=', '')
            $cable1 = (($info | Select-String '^cableconnected1=') -replace 'cableconnected1="(.*)"', '$1')
            $snaps = ($info | Select-String '^SnapshotName') -join ', '
            Write-Host "$name : state=$state | ram=${ram}MB | nic1_nat_cable=$cable1"
            if ($snaps) { Write-Host "  snapshots: $snaps" }
        }
    }

    'start' {
        foreach ($name in $labVms) {
            if (-not (Test-VMExists $name)) {
                Write-Step "$name not created yet; skipping"
                continue
            }
            if ((Get-VMState $name) -ne 'running') {
                $mode = if ($Gui -and $name -eq $DetLab.Windows.Name) { 'gui' } else { 'headless' }
                Write-Step "Starting $name ($mode)"
                Invoke-VBox startvm $name --type $mode | Out-Null
            } else {
                Write-Step "$name already running"
            }
        }
    }

    'stop' {
        foreach ($name in $labVms) {
            if ((Test-VMExists $name) -and (Get-VMState $name) -eq 'running') {
                Write-Step "Shutting down $name gracefully (ACPI)"
                Invoke-VBox controlvm $name acpipowerbutton | Out-Null
                Wait-VMStopped -Name $name
            }
        }
    }

    'snapshot' {
        foreach ($name in $labVms) {
            if (-not (Test-VMExists $name)) { continue }
            if ((Get-VMState $name) -eq 'running') {
                Write-Step "Stopping $name before snapshot for disk consistency"
                Invoke-VBox controlvm $name acpipowerbutton | Out-Null
                Wait-VMStopped -Name $name
            }
            try {
                $existing = (Invoke-VBox snapshot $name list --machinereadable) -join "`n"
            } catch {
                $existing = ''
            }
            if ($existing -match [regex]::Escape("`"$SnapshotName`"")) {
                Write-Step "Replacing existing snapshot '$SnapshotName' on $name"
                Invoke-VBox snapshot $name delete $SnapshotName | Out-Null
            }
            Write-Step "Taking snapshot '$SnapshotName' on $name"
            Invoke-VBox snapshot $name take $SnapshotName --description "Verified clean baseline" | Out-Null
        }
    }

    'revert' {
        foreach ($name in $labVms) {
            if (-not (Test-VMExists $name)) { continue }
            if ((Get-VMState $name) -eq 'running') {
                Invoke-VBox controlvm $name poweroff | Out-Null
                Wait-VMStopped -Name $name
            }
            Write-Step "Restoring $name to '$SnapshotName'"
            Invoke-VBox snapshot $name restore $SnapshotName | Out-Null
        }
    }

    'isolate-windows' {
        $w = $DetLab.Windows.Name
        if (-not (Test-VMExists $w)) { throw "$w does not exist." }
        Write-Step "Disconnecting NIC1 (NAT) on $w so traffic is host-only (192.168.56.0/24)"
        if ((Get-VMState $w) -eq 'running') {
            Invoke-VBox controlvm $w setlinkstate1 off | Out-Null
        } else {
            Invoke-VBox modifyvm $w --cable-connected1 off | Out-Null
        }
    }

    'restore-windows-nat' {
        $w = $DetLab.Windows.Name
        if (-not (Test-VMExists $w)) { throw "$w does not exist." }
        Write-Step "Reconnecting NIC1 (NAT) on $w"
        if ((Get-VMState $w) -eq 'running') {
            Invoke-VBox controlvm $w setlinkstate1 on | Out-Null
        } else {
            Invoke-VBox modifyvm $w --cable-connected1 on | Out-Null
        }
    }
}
