<#
.SYNOPSIS
    Downloads prerequisites and provisions the Windows 11 Enterprise Evaluation
    lab VM (detlab-win11) 100% unattended and headless.

.DESCRIPTION
    Steps:
      1. Downloads the official Microsoft Windows 11 Enterprise LTSC Evaluation
         ISO plus Sysmon, Wazuh Agent MSI, and Win32-OpenSSH MSI into
         %USERPROFILE%\.detlab\downloads\ if not already cached.
      2. Generates random lab credentials in %USERPROFILE%\.detlab\secrets\windows-secrets.json.
      3. Builds detlab-win11-setup.iso containing autounattend.xml, telemetry
         scripts, and all installers so the guest configures completely offline.
      4. Creates detlab-win11 in VirtualBox (UEFI, Secure Boot, vTPM 2.0,
         4096 MB RAM, 2 vCPUs, 64 GB VDI, NIC1 NAT cable unplugged for air-gapped
         install, NIC2 host-only 192.168.56.120).
      5. Boots headless, sends EFI DVD boot keypresses via VBoxManage scancodes,
         waits for SSH + C:\detlab\logs\setup.done, and verifies Sysmon64 & WazuhSvc.
#>
[CmdletBinding()]
param(
    [string]$IsoPath,
    [int]$ImageIndex = 1,
    [switch]$Gui
)

. (Join-Path $PSScriptRoot '..\lab-config.ps1')
$vm = $DetLab.Windows

# ---------------------------------------------------------------- 1. Download prerequisites
$downloads = Get-DetLabPath downloads
if (-not $IsoPath) {
    $defaultIso = Join-Path $downloads $vm.IsoName
    if (-not (Test-Path $defaultIso) -or (Get-Item $defaultIso).Length -lt 4GB) {
        Write-Step "Downloading official Windows 11 Enterprise Evaluation ISO (~4.8 GiB)"
        & curl.exe -L --fail --retry 5 -C - -s -S -o $defaultIso $vm.IsoUrl
        if ($LASTEXITCODE -ne 0) { throw "Failed to download Windows 11 Evaluation ISO from $($vm.IsoUrl)" }
    }
    $IsoPath = $defaultIso
}
$IsoPath = (Resolve-Path $IsoPath).Path
Write-Step "Using Windows 11 ISO: $IsoPath"

$sysmonZip = Join-Path $downloads 'Sysmon.zip'
if (-not (Test-Path $sysmonZip)) {
    Write-Step "Caching Sysmon.zip"
    & curl.exe -L --fail -s -S -o $sysmonZip $vm.SysmonZipUrl
    if ($LASTEXITCODE -ne 0) { throw "Failed to download Sysmon.zip" }
}

$wazuhMsiName = "wazuh-agent-$($DetLab.WazuhVersion)-1.msi"
$wazuhMsi = Join-Path $downloads $wazuhMsiName
if (-not (Test-Path $wazuhMsi)) {
    Write-Step "Caching $wazuhMsiName"
    & curl.exe -L --fail -s -S -o $wazuhMsi $vm.WazuhMsiUrl
    if ($LASTEXITCODE -ne 0) { throw "Failed to download $wazuhMsiName" }
}

$opensshMsi = Join-Path $downloads 'OpenSSH-Win64.msi'
if (-not (Test-Path $opensshMsi)) {
    Write-Step "Caching Win32-OpenSSH MSI"
    $rel = Invoke-RestMethod -UseBasicParsing $vm.OpenSshApiUrl
    $asset = $rel.assets | Where-Object { $_.name -match '^OpenSSH-Win64.*\.msi$' } | Select-Object -First 1
    if (-not $asset) { throw "Could not find OpenSSH-Win64 MSI in latest GitHub release" }
    & curl.exe -L --fail -s -S -o $opensshMsi $asset.browser_download_url
    if ($LASTEXITCODE -ne 0) { throw "Failed to download OpenSSH-Win64.msi" }
}

# ---------------------------------------------------------------- 2. Pre-flight + secrets
$python = Join-Path $DetLab.RepoRoot '.venv\Scripts\python.exe'
if (-not (Test-Path $python)) { throw "Project venv missing." }
$pubKeyPath = Join-Path (Get-DetLabPath ssh) 'detlab_ed25519.pub'
if (-not (Test-Path $pubKeyPath)) { throw "Lab SSH key missing ($pubKeyPath). Run New-WazuhVM.ps1 first." }

$secretsFile = Join-Path (Get-DetLabPath secrets) 'windows-secrets.json'
if (Test-Path $secretsFile) {
    $winSecrets = Get-Content $secretsFile -Raw | ConvertFrom-Json
} else {
    $winSecrets = [pscustomobject]@{
        hostname = $vm.Hostname
        username = 'detlab'
        password = New-LabPassword
        lab_ip   = $vm.Ip
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding $false
    [IO.File]::WriteAllText($secretsFile, ($winSecrets | ConvertTo-Json -Depth 2), $utf8NoBom)
    Write-Step "Generated Windows lab credentials into $secretsFile"
}

# ---------------------------------------------------------------- 3. Build detlab-win11-setup.iso
$seedDir = Join-Path (Get-DetLabPath seed) $vm.Name
if (Test-Path $seedDir) { Remove-Item -Recurse -Force $seedDir }
New-Item -ItemType Directory -Force -Path $seedDir | Out-Null

$unattendTmpl = Get-Content (Join-Path $DetLab.RepoRoot 'infrastructure\windows\autounattend.xml.tmpl') -Raw
$escapedPw = [System.Security.SecurityElement]::Escape($winSecrets.password)
$unattend = $unattendTmpl.Replace('__HOSTNAME__', $vm.Hostname).Replace('__WIN_PASSWORD__', $escapedPw).Replace('<Value>1</Value>', "<Value>$ImageIndex</Value>")
if ($unattend -match '__[A-Z_]+__') { throw "Unrendered token in autounattend.xml: $($Matches[0])" }
[IO.File]::WriteAllText((Join-Path $seedDir 'autounattend.xml'), $unattend, (New-Object System.Text.UTF8Encoding $false))

Copy-Item -Force (Join-Path $DetLab.RepoRoot 'infrastructure\windows\Configure-WindowsTelemetry.ps1') $seedDir
Copy-Item -Force (Join-Path $DetLab.RepoRoot 'infrastructure\windows\sysmon\sysmon-config.xml') $seedDir
Copy-Item -Force (Join-Path $DetLab.RepoRoot 'infrastructure\windows\ossec-agent.conf.tmpl') $seedDir
Copy-Item -Force $pubKeyPath (Join-Path $seedDir 'detlab_ed25519.pub')
Copy-Item -Force $sysmonZip (Join-Path $seedDir 'Sysmon.zip')
Copy-Item -Force $wazuhMsi (Join-Path $seedDir $wazuhMsiName)
Copy-Item -Force $opensshMsi (Join-Path $seedDir 'OpenSSH-Win64.msi')

$setupIso = Join-Path (Get-DetLabPath seed) "$($vm.Name)-setup.iso"
Write-Step "Building offline provisioning ISO: $setupIso"
& $python (Join-Path $PSScriptRoot 'make_seed_iso.py') --out $setupIso --label 'DETLAB_WIN' --from-dir $seedDir
if ($LASTEXITCODE -ne 0) { throw "Failed to create $setupIso" }

# ---------------------------------------------------------------- 4. Create VirtualBox VM
$freshVm = -not (Test-VMExists $vm.Name)
if ($freshVm) {
    if (Test-Connection -ComputerName $vm.Ip -Count 1 -Quiet) {
        throw "Something already answers on $($vm.Ip)."
    }
    Write-Step "Creating VirtualBox VM '$($vm.Name)' (UEFI + Secure Boot + vTPM 2.0, air-gapped)"
    Invoke-VBox createvm --name $vm.Name --groups $DetLab.VMGroup --ostype Windows11_64 --register | Out-Null

    $vmInfo = Invoke-VBox showvminfo $vm.Name --machinereadable
    $cfgFile = (($vmInfo | Select-String '^CfgFile=') -replace 'CfgFile="(.*)"', '$1')
    $vmDir = Split-Path -Parent $cfgFile
    $vdiPath = Join-Path $vmDir "$($vm.Name).vdi"

    Invoke-VBox createmedium disk --filename $vdiPath --size ($vm.DiskGB * 1024) --format VDI --variant Standard | Out-Null

    Invoke-VBox modifyvm $vm.Name `
        --description "MITRE ATT&CK Detection Lab - Windows 11 Endpoint (safe to delete with Remove-Lab.ps1)" `
        --memory $vm.MemoryMB --cpus $vm.Cpus `
        --vram 128 --graphicscontroller vboxsvga --accelerate-3d off `
        --firmware efi --tpm-type 2.0 --ioapic on --rtc-use-utc on `
        --boot1 disk --boot2 dvd --boot3 none --boot4 none `
        --mouse usbtablet --keyboard usb `
        --audio-enabled off `
        --nic1 nat --nictype1 82540EM --macaddress1 $vm.MacNat --cable-connected1 off `
        --nic2 hostonly --hostonlyadapter2 $DetLab.HostOnlyIf --nictype2 82540EM --macaddress2 $vm.MacLab `
        --nic-promisc2 deny | Out-Null

    Invoke-VBox modifynvram $vm.Name inituefivarstore | Out-Null
    Invoke-VBox modifynvram $vm.Name enrollmssignatures | Out-Null
    Invoke-VBox modifynvram $vm.Name enrollorclpk | Out-Null
    Invoke-VBox modifynvram $vm.Name secureboot --enable | Out-Null

    Invoke-VBox storagectl $vm.Name --name 'SATA' --add sata --controller IntelAhci --portcount 4 --bootable on | Out-Null
    Invoke-VBox storageattach $vm.Name --storagectl 'SATA' --port 0 --device 0 --type hdd --medium $vdiPath | Out-Null
    Invoke-VBox storageattach $vm.Name --storagectl 'SATA' --port 1 --device 0 --type dvddrive --medium $IsoPath | Out-Null
    Invoke-VBox storageattach $vm.Name --storagectl 'SATA' --port 2 --device 0 --type dvddrive --medium $setupIso | Out-Null
}

# ---------------------------------------------------------------- 5. Boot + unattended wait
if ((Get-VMState $vm.Name) -ne 'running') {
    $mode = if ($Gui) { 'gui' } else { 'headless' }
    Write-Step "Starting $($vm.Name) ($mode)"
    Invoke-VBox startvm $vm.Name --type $mode | Out-Null
    if ($freshVm) {
        Write-Step "Sending EFI CD boot keypresses for initial Windows Setup entry"
        for ($k = 0; $k -lt 15; $k++) {
            Start-Sleep -Seconds 1
            try { Invoke-VBox controlvm $vm.Name keyboardputscancode 39 b9 | Out-Null } catch {}
        }
    }
}

Write-Step "Waiting for Windows Setup -> FirstLogonCommands -> OpenSSH on $($vm.Ip):22 (~12-25 min)"
$deadline = (Get-Date).AddMinutes(45)
while (-not (Test-TcpPort -HostName $vm.Ip -Port 22)) {
    if ((Get-Date) -gt $deadline) {
        throw "Timed out waiting for $($vm.Ip):22. Take a VM screenshot with VBoxManage controlvm $($vm.Name) screenshotpng to inspect."
    }
    Start-Sleep -Seconds 15
}

Write-Step "SSH is reachable on $($vm.Ip):22; waiting for Configure-WindowsTelemetry.ps1 completion"
$sshArgs = Get-SshArgs
$setupDone = $false
$probeScript = 'if (Test-Path C:\detlab\logs\setup.failed) { Write-Output FAILED; Get-Content C:\detlab\logs\setup.failed } elseif (Test-Path C:\detlab\logs\setup.done) { Write-Output DONE } else { Write-Output RUNNING }'
$probeEnc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($probeScript))
while ((Get-Date) -lt $deadline) {
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $probe = & ssh @sshArgs "detlab@$($vm.Ip)" "powershell -NoProfile -EncodedCommand $probeEnc" 2>$null
    $ErrorActionPreference = $prev
    $joined = ($probe -join "`n").Trim()
    if ($joined -match '^FAILED') {
        throw "Configure-WindowsTelemetry.ps1 failed inside guest:`n$joined"
    }
    if ($joined -eq 'DONE') {
        $setupDone = $true
        break
    }
    Start-Sleep -Seconds 5
}
if (-not $setupDone) { throw "Timed out waiting for C:\detlab\logs\setup.done" }

# Eject installation DVDs gently (ignore if locked while running).
foreach ($port in 1, 2) {
    try { Invoke-VBox storageattach $vm.Name --storagectl 'SATA' --port $port --device 0 --type dvddrive --medium emptydrive --forceunmount | Out-Null } catch {}
}

Write-Step "Windows 11 telemetry verification:"
$checkCmd = 'Get-Service sshd,Sysmon64,WazuhSvc,MpsSvc,WinDefend | Format-Table Name,Status -AutoSize; ipconfig | findstr /i "192.168.56"; tzutil /g'
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($checkCmd))
$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
try {
    & ssh @sshArgs "detlab@$($vm.Ip)" "powershell -NoProfile -EncodedCommand $enc"
} finally { $ErrorActionPreference = $prev }
