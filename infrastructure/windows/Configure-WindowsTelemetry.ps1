<#
.SYNOPSIS
    Configures telemetry, networking, OpenSSH, Sysmon, and the Wazuh Agent inside
    the Windows 11 lab VM (DETLAB-WIN11).

.DESCRIPTION
    Must run with Administrator privileges inside the Windows 11 VM. Invoked
    automatically via autounattend.xml FirstLogonCommands (completely offline
    using pre-staged packages on the setup ISO, with online download fallbacks).
#>
[CmdletBinding()]
param(
    [string]$WazuhManagerIp = '192.168.56.110',
    [string]$WazuhVersion   = '4.14.11',
    [string]$AgentName      = 'detlab-win11',
    [string]$LabIp          = '192.168.56.120',
    [string]$LabMac         = '08-00-27-DE-71-02',
    [string]$SetupRoot      = $PSScriptRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) { throw "Run Configure-WindowsTelemetry.ps1 from an Administrator PowerShell." }

New-Item -ItemType Directory -Force -Path 'C:\detlab\logs', 'C:\detlab\tools' | Out-Null
Remove-Item -Force 'C:\detlab\logs\setup.done', 'C:\detlab\logs\setup.failed' -ErrorAction SilentlyContinue
Start-Transcript -Path 'C:\detlab\logs\configure-telemetry.log' -Append | Out-Null

try {
    Write-Host "[detlab-win] Setting timezone to UTC"
    & tzutil.exe /s "UTC"

    # ------------------------------------------------------------ 1. Host-only NIC
    Write-Host "[detlab-win] Configuring host-only static IP $LabIp/24 on MAC $LabMac"
    $labNic = $null
    for ($i = 0; $i -lt 15; $i++) {
        $labNic = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.MacAddress -eq $LabMac } | Select-Object -First 1
        if ($labNic) { break }
        Start-Sleep -Seconds 2
    }
    if (-not $labNic) { throw "Host-only NIC with MAC $LabMac not found." }
    Get-NetIPAddress -InterfaceIndex $labNic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    New-NetIPAddress -InterfaceIndex $labNic.ifIndex -IPAddress $LabIp -PrefixLength 24 | Out-Null
    try { Set-NetConnectionProfile -InterfaceIndex $labNic.ifIndex -NetworkCategory Private -ErrorAction Stop } catch {}

    # ------------------------------------------------------------ 2. Firewall (stay ON; allow SSH & SMB strictly from 192.168.56.0/24)
    Write-Host "[detlab-win] Ensuring Windows Defender Firewall is enabled"
    Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True
    Get-NetFirewallRule -DisplayName "detlab-allow-smb-lab","detlab-allow-ssh-lab" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -DisplayName "detlab-allow-smb-lab" -Direction Inbound -Protocol TCP -LocalPort 445 `
        -RemoteAddress '192.168.56.0/24' -Profile Any -Action Allow | Out-Null
    New-NetFirewallRule -DisplayName "detlab-allow-ssh-lab" -Direction Inbound -Protocol TCP -LocalPort 22 `
        -RemoteAddress '192.168.56.0/24' -Profile Any -Action Allow | Out-Null

    # ------------------------------------------------------------ 3. OpenSSH Server first (so remote diagnostics work immediately)
    $pubKeySrc = Join-Path $SetupRoot 'detlab_ed25519.pub'
    if (Test-Path $pubKeySrc) {
        Write-Host "[detlab-win] Installing and configuring OpenSSH Server (key-only)"
        $sshSvc = Get-Service -Name 'sshd' -ErrorAction SilentlyContinue
        if (-not $sshSvc) {
            $sshMsi = Join-Path $SetupRoot 'OpenSSH-Win64.msi'
            if (Test-Path $sshMsi) {
                $p = Start-Process -FilePath 'msiexec.exe' -Wait -PassThru -NoNewWindow `
                    -ArgumentList "/i `"$sshMsi`" /qn /norestart"
                if ($p.ExitCode -ne 0) { throw "OpenSSH MSI install failed (exit $($p.ExitCode))" }
            } else {
                $cap = Get-WindowsCapability -Online | Where-Object Name -like 'OpenSSH.Server*'
                if ($cap.State -ne 'Installed') { Add-WindowsCapability -Online -Name $cap.Name | Out-Null }
            }
        }
        Set-Service -Name 'sshd' -StartupType Automatic
        Start-Service -Name 'sshd'

        $sshCfg = 'C:\ProgramData\ssh\sshd_config'
        for ($i = 0; $i -lt 15 -and -not (Test-Path $sshCfg); $i++) { Start-Sleep -Seconds 1 }
        if (Test-Path $sshCfg) {
            $cfgLines = Get-Content $sshCfg
            $cfgLines = $cfgLines -replace '^\s*#?\s*PasswordAuthentication\s+.*', 'PasswordAuthentication no'
            $cfgLines = $cfgLines -replace '^\s*#?\s*PubkeyAuthentication\s+.*', 'PubkeyAuthentication yes'
            [IO.File]::WriteAllLines($sshCfg, $cfgLines, (New-Object System.Text.UTF8Encoding $false))
        }
        New-Item -ItemType Directory -Force -Path 'C:\ProgramData\ssh' | Out-Null
        $authKeys = 'C:\ProgramData\ssh\administrators_authorized_keys'
        Copy-Item -Force $pubKeySrc $authKeys
        $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        & icacls.exe $authKeys /inheritance:r /grant "*S-1-5-32-544:F" /grant "*S-1-5-18:F" | Out-Null
        $ErrorActionPreference = $prev
        Restart-Service -Name 'sshd'
    }

    # ------------------------------------------------------------ 4. Windows Advanced Audit Policy
    Write-Host "[detlab-win] Applying Advanced Audit Policy (subcategories by GUID)"
    $auditPolicies = @(
        @{ Name = 'Security State Change';          Guid = '{0CCE9210-69AE-11D9-BED3-505054503030}'; Mode = '/success:enable /failure:enable' },
        @{ Name = 'Security System Extension';      Guid = '{0CCE9211-69AE-11D9-BED3-505054503030}'; Mode = '/success:enable /failure:enable' },
        @{ Name = 'Logon';                          Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; Mode = '/success:enable /failure:enable' },
        @{ Name = 'Filtering Platform Packet Drop'; Guid = '{0CCE9225-69AE-11D9-BED3-505054503030}'; Mode = '/success:disable /failure:enable' },
        @{ Name = 'Filtering Platform Connection';  Guid = '{0CCE9226-69AE-11D9-BED3-505054503030}'; Mode = '/success:disable /failure:enable' },
        @{ Name = 'Other Object Access Events';     Guid = '{0CCE9227-69AE-11D9-BED3-505054503030}'; Mode = '/success:enable /failure:enable' },
        @{ Name = 'Process Creation';               Guid = '{0CCE922B-69AE-11D9-BED3-505054503030}'; Mode = '/success:enable /failure:disable' },
        @{ Name = 'Audit Policy Change';            Guid = '{0CCE922F-69AE-11D9-BED3-505054503030}'; Mode = '/success:enable /failure:enable' },
        @{ Name = 'User Account Management';        Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}'; Mode = '/success:enable /failure:enable' },
        @{ Name = 'Security Group Management';      Guid = '{0CCE9237-69AE-11D9-BED3-505054503030}'; Mode = '/success:enable /failure:enable' },
        @{ Name = 'Credential Validation';          Guid = '{0CCE923F-69AE-11D9-BED3-505054503030}'; Mode = '/success:enable /failure:enable' }
    )
    foreach ($p in $auditPolicies) {
        $proc = Start-Process -FilePath 'auditpol.exe' -ArgumentList "/set /subcategory:`"$($p.Guid)`" $($p.Mode)" -NoNewWindow -Wait -PassThru
        if ($proc.ExitCode -ne 0) { throw "auditpol failed for $($p.Name)" }
    }

    & wevtutil.exe sl Security /ms:268435456

    $auditKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
    New-Item -Path $auditKey -Force | Out-Null
    Set-ItemProperty -Path $auditKey -Name 'ProcessCreationIncludeCmdLine_Enabled' -Type DWord -Value 1

    # ------------------------------------------------------------ 5. PowerShell + Task Scheduler logging
    Write-Host "[detlab-win] Enabling PowerShell Script Block & Module Logging"
    $psSbKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
    New-Item -Path $psSbKey -Force | Out-Null
    Set-ItemProperty -Path $psSbKey -Name 'EnableScriptBlockLogging' -Type DWord -Value 1

    $psModKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
    New-Item -Path $psModKey -Force | Out-Null
    Set-ItemProperty -Path $psModKey -Name 'EnableModuleLogging' -Type DWord -Value 1
    New-Item -Path "$psModKey\ModuleNames" -Force | Out-Null
    Set-ItemProperty -Path "$psModKey\ModuleNames" -Name '*' -Type String -Value '*'

    & wevtutil.exe sl "Microsoft-Windows-TaskScheduler/Operational" /e:true

    # ------------------------------------------------------------ 6. Sysmon
    Write-Host "[detlab-win] Installing Sysmon"
    $sysmonDir = 'C:\detlab\tools\Sysmon'
    New-Item -ItemType Directory -Force -Path $sysmonDir | Out-Null
    $sysmonExe = Join-Path $sysmonDir 'Sysmon64.exe'
    $sysmonCfg = Join-Path $SetupRoot 'sysmon-config.xml'
    if (-not (Test-Path $sysmonCfg)) { $sysmonCfg = Join-Path $SetupRoot 'sysmon\sysmon-config.xml' }
    if (-not (Test-Path $sysmonCfg)) { throw "sysmon-config.xml not found under $SetupRoot" }

    if (-not (Test-Path $sysmonExe)) {
        $stagedZip = Join-Path $SetupRoot 'Sysmon.zip'
        if (Test-Path $stagedZip) {
            $zip = $stagedZip
        } else {
            $zip = Join-Path $env:TEMP 'Sysmon.zip'
            Invoke-WebRequest -UseBasicParsing -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $zip
        }
        Expand-Archive -Path $zip -DestinationPath $sysmonDir -Force
    }
    Copy-Item -Force $sysmonCfg (Join-Path $sysmonDir 'sysmon-config.xml')
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    if (Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue) {
        & $sysmonExe -c (Join-Path $sysmonDir 'sysmon-config.xml')
    } else {
        & $sysmonExe -accepteula -i (Join-Path $sysmonDir 'sysmon-config.xml')
    }
    $sysmonRc = $LASTEXITCODE
    $ErrorActionPreference = $prev
    if ($sysmonRc -ne 0) { throw "Sysmon installation failed (exit $sysmonRc)" }
    & wevtutil.exe sl "Microsoft-Windows-Sysmon/Operational" /ms:134217728 /e:true

    # ------------------------------------------------------------ 7. Wazuh Agent
    Write-Host "[detlab-win] Installing Wazuh Agent $WazuhVersion"
    if (-not (Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue)) {
        $stagedMsi = Join-Path $SetupRoot "wazuh-agent-$WazuhVersion-1.msi"
        if (Test-Path $stagedMsi) {
            $msi = $stagedMsi
        } else {
            $msi = Join-Path $env:TEMP "wazuh-agent-$WazuhVersion-1.msi"
            Invoke-WebRequest -UseBasicParsing -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion-1.msi" -OutFile $msi
        }
        $p = Start-Process -FilePath 'msiexec.exe' -Wait -PassThru -NoNewWindow `
            -ArgumentList "/i `"$msi`" /qn /norestart WAZUH_MANAGER=`"$WazuhManagerIp`" WAZUH_AGENT_NAME=`"$AgentName`""
        if ($p.ExitCode -ne 0) { throw "Wazuh Agent MSI install failed (exit $($p.ExitCode))" }
    }

    Stop-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue
    $agentTmpl = Join-Path $SetupRoot 'ossec-agent.conf.tmpl'
    if (Test-Path $agentTmpl) {
        $conf = (Get-Content $agentTmpl -Raw).Replace('__WAZUH_MANAGER_IP__', $WazuhManagerIp).Replace('__AGENT_NAME__', $AgentName)
        [IO.File]::WriteAllText('C:\Program Files (x86)\ossec-agent\ossec.conf', $conf, (New-Object System.Text.UTF8Encoding $false))
    }

    $keysFile = 'C:\Program Files (x86)\ossec-agent\client.keys'
    if (-not (Test-Path $keysFile) -or (Get-Item $keysFile).Length -eq 0) {
        $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        & 'C:\Program Files (x86)\ossec-agent\agent-auth.exe' -m $WazuhManagerIp -A $AgentName
        $authRc = $LASTEXITCODE
        $ErrorActionPreference = $prev
        if ($authRc -ne 0) { throw "Wazuh agent-auth failed (exit $authRc)" }
    }
    Start-Service -Name 'WazuhSvc'
    Start-Sleep -Seconds 3
    if ((Get-Service -Name 'WazuhSvc').Status -ne 'Running') {
        throw "WazuhSvc failed to remain Running; inspect C:\Program Files (x86)\ossec-agent\ossec.log"
    }

    [IO.File]::WriteAllText('C:\detlab\logs\setup.done', (Get-Date -Format 'o'))
    Write-Host "[detlab-win] Telemetry setup complete."
} catch {
    [IO.File]::WriteAllText('C:\detlab\logs\setup.failed', ($_ | Out-String))
    throw
} finally {
    Stop-Transcript | Out-Null
}
