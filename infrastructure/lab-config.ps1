<#
.SYNOPSIS
    Single source of truth for the lab's configuration and shared helper functions.

.DESCRIPTION
    Dot-source this file from the other infrastructure scripts:
        . "$PSScriptRoot\..\lab-config.ps1"

    Design rules:
      * Everything the lab creates on the host lives in ONE place ($DetLab.StateDir)
        or in VirtualBox under the '/detlab' group, so it can be removed completely
        with Remove-Lab.ps1.
      * Secrets (SSH keys, generated passwords) live in $DetLab.StateDir, never in the
        Git repository.
      * No script in this project needs administrator rights on the host.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'   # Invoke-WebRequest is ~10x slower with the progress bar

$script:DetLab = [ordered]@{
    RepoRoot       = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    VBoxManage     = Join-Path $env:ProgramFiles 'Oracle\VirtualBox\VBoxManage.exe'
    StateDir       = Join-Path $env:USERPROFILE '.detlab'
    VMGroup        = '/detlab'

    # Pre-existing VirtualBox host-only adapter (no admin rights needed to reuse it).
    HostOnlyIf     = 'VirtualBox Host-Only Ethernet Adapter'
    HostOnlyHostIp = '192.168.56.1'
    LabCidr        = '192.168.56.0/24'

    WazuhVersion   = '4.14.11'

    Wazuh = [ordered]@{
        Name      = 'detlab-wazuh'
        Hostname  = 'detlab-wazuh'
        Ip        = '192.168.56.110'
        MemoryMB  = 4352
        Cpus      = 4
        DiskGB    = 50
        # MAC addresses are fixed so that cloud-init can name interfaces deterministically.
        MacNat    = '080027DE7001'
        MacLab    = '080027DE7002'
        OvaUrl    = 'https://cloud-images.ubuntu.com/releases/noble/release/ubuntu-24.04-server-cloudimg-amd64.ova'
        SumsUrl   = 'https://cloud-images.ubuntu.com/releases/noble/release/SHA256SUMS'
        OvaName   = 'ubuntu-24.04-server-cloudimg-amd64.ova'
        SshUser   = 'detlab'
    }

    Windows = [ordered]@{
        Name          = 'detlab-win11'
        Hostname      = 'DETLAB-WIN11'
        Ip            = '192.168.56.120'
        MemoryMB      = 3328
        Cpus          = 2
        DiskGB        = 64
        MacNat        = '080027DE7101'
        MacLab        = '080027DE7102'
        # Official Microsoft Evaluation Center direct fwlink (Windows 11 Enterprise LTSC 2024 90-day Eval, x64, en-US)
        IsoUrl        = 'https://go.microsoft.com/fwlink/?linkid=2289029&clcid=0x409&culture=en-us&country=us'
        IsoName       = 'win11-enterprise-ltsc-eval-x64-en-us.iso'
        SysmonZipUrl  = 'https://download.sysinternals.com/files/Sysmon.zip'
        WazuhMsiUrl   = 'https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.11-1.msi'
        OpenSshApiUrl = 'https://api.github.com/repos/PowerShell/Win32-OpenSSH/releases/latest'
    }
}

function Get-DetLabPath {
    <# Returns (and creates) a sub-directory of the lab state directory. #>
    param([Parameter(Mandatory)][ValidateSet('downloads', 'ssh', 'seed', 'secrets', 'logs', 'evidence')][string]$Name)
    $p = Join-Path $DetLab.StateDir $Name
    if (-not (Test-Path $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
    return $p
}

function Write-Step {
    param([Parameter(Mandatory)][string]$Message)
    Write-Host "[detlab] $Message" -ForegroundColor Cyan
}

function Invoke-VBox {
    <#
    .SYNOPSIS  Runs VBoxManage and throws on a non-zero exit code.
    .EXAMPLE   Invoke-VBox showvminfo detlab-wazuh --machinereadable
    #>
    param([Parameter(ValueFromRemainingArguments)][string[]]$VBoxArgs)
    if (-not (Test-Path $DetLab.VBoxManage)) { throw "VBoxManage not found at $($DetLab.VBoxManage). Is VirtualBox installed?" }
    # Windows PowerShell 5.1 turns stderr captured via 2>&1 into ErrorRecords, which
    # terminate when ErrorActionPreference is 'Stop' even if the command succeeded.
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $DetLab.VBoxManage @VBoxArgs 2>&1 | ForEach-Object { $_.ToString() }
        $rc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    if ($rc -ne 0) {
        throw "VBoxManage $($VBoxArgs -join ' ') failed (exit $rc):`n$($out -join "`n")"
    }
    return $out
}

function Test-VMExists {
    param([Parameter(Mandatory)][string]$Name)
    $vms = Invoke-VBox list vms
    return [bool]($vms | Select-String -SimpleMatch "`"$Name`"")
}

function Get-VMState {
    param([Parameter(Mandatory)][string]$Name)
    $info = Invoke-VBox showvminfo $Name --machinereadable
    return (($info | Select-String '^VMState=') -replace 'VMState="(.*)"', '$1')
}

function Get-FileSha256 {
    param([Parameter(Mandatory)][string]$Path)
    return (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant()
}

function Test-TcpPort {
    <# Fast TCP reachability check (Test-NetConnection is slow and noisy). #>
    param([Parameter(Mandatory)][string]$HostName, [Parameter(Mandatory)][int]$Port, [int]$TimeoutMs = 1500)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $client.BeginConnect($HostName, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs)) { return $false }
        $client.EndConnect($ar)
        return $true
    } catch { return $false } finally { $client.Close() }
}

function Get-SshArgs {
    <#
    .SYNOPSIS  Common ssh/scp options. Uses a lab-private known_hosts file so that
               the user's ~/.ssh is never modified.
    #>
    $sshDir = Get-DetLabPath ssh
    return @(
        '-i', (Join-Path $sshDir 'detlab_ed25519'),
        '-o', "UserKnownHostsFile=$(Join-Path $sshDir 'known_hosts')",
        '-o', 'StrictHostKeyChecking=accept-new',
        '-o', 'IdentitiesOnly=yes',
        '-o', 'ConnectTimeout=10',
        '-o', 'LogLevel=ERROR'
    )
}

function Invoke-WazuhVMSsh {
    <#
    .SYNOPSIS  Runs a command on the Wazuh VM over SSH and throws on failure.
    #>
    param([Parameter(Mandatory)][string]$Command, [switch]$AllowFailure)
    $target = "$($DetLab.Wazuh.SshUser)@$($DetLab.Wazuh.Ip)"
    $sshArgs = Get-SshArgs
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & ssh @sshArgs $target $Command
        $rc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    if (-not $AllowFailure -and $rc -ne 0) { throw "Remote command failed (exit $rc): $Command" }
}

function Copy-ToWazuhVM {
    param([Parameter(Mandatory)][string[]]$Source, [Parameter(Mandatory)][string]$Destination)
    $sshArgs = Get-SshArgs
    $target = "$($DetLab.Wazuh.SshUser)@$($DetLab.Wazuh.Ip):$Destination"
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & scp @sshArgs -q @Source $target
        $rc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    if ($rc -ne 0) { throw "scp to $target failed (exit $rc)" }
}

function New-LabPassword {
    <#
    .SYNOPSIS  Generates a random password that satisfies both the Wazuh API policy
               (upper, lower, digit, one of @$!%*?&-_; 8-64 chars) and OpenSearch,
               while remaining safe in YAML, shell and Docker Compose .env files
               (symbols restricted to - and _ so no '$' or quote escaping is needed).
    #>
    param([int]$Length = 24)
    $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ'; $lower = 'abcdefghijkmnopqrstuvwxyz'; $digit = '23456789'; $sym = '-_'
    $all = $upper + $lower + $digit
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $pick = {
        param($set)
        $b = New-Object byte[] 4; $rng.GetBytes($b)
        $set[[BitConverter]::ToUInt32($b, 0) % $set.Length]
    }
    $chars = @((& $pick $upper), (& $pick $lower), (& $pick $digit), (& $pick $sym))
    while ($chars.Count -lt $Length) { $chars += (& $pick $all) }
    # Fisher-Yates shuffle so the required classes are not in fixed positions.
    for ($i = $chars.Count - 1; $i -gt 0; $i--) {
        $b = New-Object byte[] 4; $rng.GetBytes($b)
        $j = [BitConverter]::ToUInt32($b, 0) % ($i + 1)
        $tmp = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $tmp
    }
    # Never start with a symbol ('-' would look like a CLI flag): swap with the first letter/digit.
    if ($sym.Contains([string]$chars[0])) {
        $k = 1; while ($sym.Contains([string]$chars[$k])) { $k++ }
        $tmp = $chars[0]; $chars[0] = $chars[$k]; $chars[$k] = $tmp
    }
    return -join $chars
}
