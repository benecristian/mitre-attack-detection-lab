<#
.SYNOPSIS
    Builds the Ubuntu Server 24.04 "detlab-wazuh" VM from the official Ubuntu cloud image.

.DESCRIPTION
    Fully unattended and idempotent. Steps:
      1. Pre-flight checks (VirtualBox present, host-only adapter, lab IP not in use).
      2. Generates a dedicated SSH key pair in %USERPROFILE%\.detlab\ssh (NOT ~/.ssh).
      3. Downloads the Ubuntu cloud image OVA and verifies its SHA-256 against
         Canonical's published SHA256SUMS file.
      4. Renders cloud-init templates and builds a NoCloud seed ISO.
      5. Imports the OVA, sets CPU/RAM/disk/NICs, attaches the seed ISO.
      6. Boots headless and waits until cloud-init reports completion.

    Requires: VirtualBox 7.x, Windows OpenSSH client, the project venv (.venv) with
    requirements-dev.txt installed. Does NOT require administrator rights.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File infrastructure\virtualbox\New-WazuhVM.ps1
#>
[CmdletBinding()]
param()

. (Join-Path $PSScriptRoot '..\lab-config.ps1')
$vm = $DetLab.Wazuh

# ---------------------------------------------------------------- 1. Pre-flight
Write-Step "Pre-flight checks"
if (-not (Test-Path $DetLab.VBoxManage)) { throw "VirtualBox is not installed (VBoxManage.exe missing)." }
$hostOnly = (Invoke-VBox list hostonlyifs) -join "`n"
if ($hostOnly -notmatch ("Name:\s+" + [regex]::Escape($DetLab.HostOnlyIf)) -or
    $hostOnly -notmatch [regex]::Escape($DetLab.HostOnlyHostIp)) {
    throw "Host-only adapter '$($DetLab.HostOnlyIf)' with IP $($DetLab.HostOnlyHostIp) not found. See docs/installation.md (Troubleshooting)."
}
foreach ($tool in 'ssh', 'scp', 'ssh-keygen') {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "$tool not found. Enable the Windows 'OpenSSH Client' optional feature." }
}
$python = Join-Path $DetLab.RepoRoot '.venv\Scripts\python.exe'
if (-not (Test-Path $python)) { throw "Project venv missing. Run: py -3.12 -m venv .venv; .venv\Scripts\pip install -r requirements-dev.txt" }

$vmExists = Test-VMExists $vm.Name
if (-not $vmExists -and (Test-Connection -ComputerName $vm.Ip -Count 1 -Quiet)) {
    throw "Something already answers on $($vm.Ip). Pick another IP in infrastructure\lab-config.ps1."
}

# ---------------------------------------------------------------- 2. SSH key
$sshDir = Get-DetLabPath ssh
$keyPath = Join-Path $sshDir 'detlab_ed25519'
if (-not (Test-Path $keyPath)) {
    Write-Step "Generating lab SSH key: $keyPath"
    # Start-Process with a single argument string so that the empty passphrase ("")
    # survives Windows PowerShell 5.1's native-argument quoting.
    $p = Start-Process -FilePath 'ssh-keygen' -NoNewWindow -Wait -PassThru `
        -ArgumentList "-q -t ed25519 -N `"`" -C detlab-lab-key -f `"$keyPath`""
    if ($p.ExitCode -ne 0) { throw "ssh-keygen failed (exit $($p.ExitCode))" }
}
$publicKey = (Get-Content "$keyPath.pub" -Raw).Trim()

# ---------------------------------------------------------------- 3. Image download + verification
$downloads = Get-DetLabPath downloads
$ova = Join-Path $downloads $vm.OvaName
$sums = Join-Path $downloads 'SHA256SUMS'
Write-Step "Fetching Canonical SHA256SUMS"
& curl.exe -L --fail --silent --show-error -o $sums $vm.SumsUrl
if ($LASTEXITCODE -ne 0) { throw "Could not download $($vm.SumsUrl)" }
$expected = ((Select-String -Path $sums -SimpleMatch "*$($vm.OvaName)").Line -split '\s+')[0].ToLowerInvariant()
if (-not $expected) { throw "$($vm.OvaName) not listed in SHA256SUMS" }

if (-not (Test-Path $ova) -or (Get-FileSha256 $ova) -ne $expected) {
    Write-Step "Downloading $($vm.OvaName) (~600 MB)"
    & curl.exe -L --fail --silent --show-error -o $ova $vm.OvaUrl
    if ($LASTEXITCODE -ne 0) { throw "Download failed: $($vm.OvaUrl)" }
}
$actual = Get-FileSha256 $ova
if ($actual -ne $expected) { throw "SHA-256 mismatch for $ova`n expected $expected`n actual   $actual" }
Write-Step "Image verified (SHA-256 $actual)"

# ---------------------------------------------------------------- 4. cloud-init seed ISO
$seedDir = Join-Path (Get-DetLabPath seed) $vm.Name
New-Item -ItemType Directory -Force -Path $seedDir | Out-Null
$tokens = @{
    '__HOSTNAME__'       = $vm.Hostname
    '__SSH_USER__'       = $vm.SshUser
    '__SSH_PUBLIC_KEY__' = $publicKey
    '__MAC_NAT__'        = ($vm.MacNat -replace '(..)(?!$)', '$1:').ToLowerInvariant()
    '__MAC_LAB__'        = ($vm.MacLab -replace '(..)(?!$)', '$1:').ToLowerInvariant()
    '__LAB_IP__'         = $vm.Ip
    '__INSTANCE_ID__'    = "$($vm.Name)-$(Get-Date -Format yyyyMMddHHmmss)"
}
$utf8NoBom = New-Object System.Text.UTF8Encoding $false
foreach ($name in 'user-data', 'meta-data', 'network-config') {
    $text = Get-Content (Join-Path $DetLab.RepoRoot "infrastructure\linux\cloud-init\$name.tmpl") -Raw
    foreach ($k in $tokens.Keys) { $text = $text.Replace($k, $tokens[$k]) }
    if ($text -match '__[A-Z_]+__') { throw "Unrendered token in ${name}: $($Matches[0])" }
    # cloud-init needs LF line endings and no UTF-8 BOM (a BOM hides the '#cloud-config' header).
    [IO.File]::WriteAllText((Join-Path $seedDir $name), $text.Replace("`r`n", "`n"), $utf8NoBom)
}
$seedIso = Join-Path $seedDir 'seed.iso'
& $python (Join-Path $PSScriptRoot 'make_seed_iso.py') --out $seedIso `
    --user-data (Join-Path $seedDir 'user-data') --meta-data (Join-Path $seedDir 'meta-data') `
    --network-config (Join-Path $seedDir 'network-config')
if ($LASTEXITCODE -ne 0) { throw "Seed ISO build failed" }

# ---------------------------------------------------------------- 5. Import + configure
function Get-DvdSlot {
    <# Finds an existing DVD slot (empty or seed.iso) or the first free IDE slot. #>
    $info = Invoke-VBox showvminfo $vm.Name --machinereadable
    foreach ($line in $info) {
        if ($line -match '^"(?<ctl>.+)-(?<port>\d+)-(?<dev>\d+)"="(?<med>emptydrive|.*seed\.iso)"$') {
            return @{ Controller = $Matches.ctl; Port = $Matches.port; Device = $Matches.dev }
        }
    }
    foreach ($line in $info) {
        if ($line -match '^"(?<ctl>IDE[^"]*)-(?<port>\d+)-(?<dev>\d+)"="none"$') {
            return @{ Controller = $Matches.ctl; Port = $Matches.port; Device = $Matches.dev }
        }
    }
    throw "No DVD drive or free IDE slot found on $($vm.Name)."
}

if (-not $vmExists) {
    Write-Step "Importing OVA as '$($vm.Name)' (converting disk to VDI so it can be resized)"
    # NOTE: the upstream OVA defines a *bridged* NIC, which would expose the VM on the
    # physical LAN. It is replaced by NAT + host-only below, before the VM ever boots.
    Invoke-VBox import $ova --vsys 0 --vmname $vm.Name --group $DetLab.VMGroup --ostype Ubuntu_64 `
        --cpus $vm.Cpus --memory $vm.MemoryMB --unit 9 --ignore --options importtovdi | Out-Null

    $info = Invoke-VBox showvminfo $vm.Name --machinereadable
    $diskLine = $info | Where-Object { $_ -match '^"[^"]+-\d+-\d+"="[^"]+\.vdi"$' } | Select-Object -First 1
    if (-not $diskLine) { throw "Could not find the imported VDI disk in showvminfo output." }
    $diskPath = ($diskLine -split '=', 2)[1].Trim('"')

    Write-Step "Resizing system disk to $($vm.DiskGB) GB (cloud-init grows the partition on first boot)"
    Invoke-VBox modifymedium disk $diskPath --resize ($vm.DiskGB * 1024) | Out-Null

    $consoleLog = Join-Path (Get-DetLabPath logs) "$($vm.Name)-console.log"
    Write-Step "Configuring hardware and networking"
    Invoke-VBox modifyvm $vm.Name `
        --description "MITRE ATT&CK Detection Lab - Wazuh SIEM (safe to delete with Remove-Lab.ps1)" `
        --ioapic on --rtc-use-utc on `
        --graphicscontroller vmsvga --vram 16 `
        --audio-enabled off --usb-ohci off --usb-ehci off --usb-xhci off `
        --nic1 nat --nictype1 virtio --macaddress1 $vm.MacNat `
        --nic2 hostonly --hostonlyadapter2 $DetLab.HostOnlyIf --nictype2 virtio --macaddress2 $vm.MacLab `
        --nic-promisc2 deny `
        --uart1 0x3F8 4 --uart-mode1 file $consoleLog | Out-Null
}
$dvd = Get-DvdSlot
Invoke-VBox storageattach $vm.Name --storagectl $dvd.Controller --port $dvd.Port --device $dvd.Device --type dvddrive --medium $seedIso | Out-Null

# ---------------------------------------------------------------- 6. Boot + wait for cloud-init
if ((Get-VMState $vm.Name) -ne 'running') {
    Write-Step "Starting VM headless"
    Invoke-VBox startvm $vm.Name --type headless | Out-Null
}

Write-Step "Waiting for SSH on $($vm.Ip):22 (first boot installs updates; can take 5-15 min)"
$deadline = (Get-Date).AddMinutes(20)
while (-not (Test-TcpPort -HostName $vm.Ip -Port 22)) {
    if ((Get-Date) -gt $deadline) { throw "Timed out waiting for SSH. Inspect $((Get-DetLabPath logs))\$($vm.Name)-console.log" }
    Start-Sleep -Seconds 10
}

Write-Step "SSH is up; waiting for cloud-init to finish"
$deadline = (Get-Date).AddMinutes(30)
do {
    Start-Sleep -Seconds 5
    $sshArgs = Get-SshArgs
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $status = & ssh @sshArgs "$($vm.SshUser)@$($vm.Ip)" 'cloud-init status --wait >/dev/null 2>&1; cloud-init status --format json 2>/dev/null || cloud-init status' 2>$null
        $rc = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    $sshOk = ($rc -in 0, 2)    # 2 = finished with recoverable warnings
} until ($sshOk -or (Get-Date) -gt $deadline)
if (-not $sshOk) { throw "cloud-init did not complete. Check: ssh ... 'sudo cat /var/log/cloud-init-output.log'" }
Write-Host ($status -join "`n")

# Eject the seed ISO: cloud-init already recorded the instance-id; try forceunmount, ignore if locked while running.
try {
    $dvd = Get-DvdSlot
    Invoke-VBox storageattach $vm.Name --storagectl $dvd.Controller --port $dvd.Port --device $dvd.Device --type dvddrive --medium emptydrive --forceunmount | Out-Null
} catch {
    Write-Step "Note: seed.iso stays mounted until next VM stop (leaving it attached is harmless)."
}

Write-Step "Post-install facts:"
Invoke-WazuhVMSsh -Command 'hostnamectl --static; ip -br addr show lab0; df -h / | tail -1; free -m | head -2; docker --version; docker compose version; sysctl vm.max_map_count; timedatectl show -p Timezone --value'
Write-Step "Done. SSH: ssh -i `"$keyPath`" -o UserKnownHostsFile=`"$sshDir\known_hosts`" $($vm.SshUser)@$($vm.Ip)"
