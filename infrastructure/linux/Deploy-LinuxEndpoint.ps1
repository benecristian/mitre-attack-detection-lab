<#
.SYNOPSIS
    Installs and configures the Linux endpoint telemetry (auditd, Wazuh agent)
    and builds the disposable detlab-attacker container image on detlab-wazuh.
#>
[CmdletBinding()]
param()

. (Join-Path $PSScriptRoot '..\lab-config.ps1')

$vm = $DetLab.Wazuh
if (-not (Test-VMExists $vm.Name) -or (Get-VMState $vm.Name) -ne 'running') {
    throw "$($vm.Name) is not running."
}

$staging = Join-Path (Get-DetLabPath seed) 'linux-upload'
if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
New-Item -ItemType Directory -Force -Path "$staging\linux", "$staging\attacker" | Out-Null

Copy-Item -Recurse -Force (Join-Path $DetLab.RepoRoot 'infrastructure\linux\auditd') "$staging\linux\auditd"
Copy-Item -Force (Join-Path $DetLab.RepoRoot 'infrastructure\linux\setup-linux-endpoint.sh') "$staging\linux\setup-linux-endpoint.sh"
Copy-Item -Force (Join-Path $DetLab.RepoRoot 'infrastructure\attacker\Dockerfile') "$staging\attacker\Dockerfile"

$utf8NoBom = New-Object System.Text.UTF8Encoding $false
Get-ChildItem -Path $staging -Recurse -File | ForEach-Object {
    $txt = [IO.File]::ReadAllText($_.FullName).Replace("`r`n", "`n")
    [IO.File]::WriteAllText($_.FullName, $txt, $utf8NoBom)
}

$tarPath = Join-Path (Get-DetLabPath seed) 'linux-endpoint.tar'
if (Test-Path $tarPath) { Remove-Item -Force $tarPath }
Push-Location $staging
try {
    & tar -cf $tarPath .
    if ($LASTEXITCODE -ne 0) { throw "tar failed" }
} finally {
    Pop-Location
}

Write-Step "Uploading Linux endpoint and attacker build files to $($vm.Ip):/opt/detlab"
Copy-ToWazuhVM -Source $tarPath -Destination '/tmp/linux-endpoint.tar'
Invoke-WazuhVMSsh "tar -xf /tmp/linux-endpoint.tar -C /opt/detlab && rm -f /tmp/linux-endpoint.tar && chmod +x /opt/detlab/linux/setup-linux-endpoint.sh"
Remove-Item -Recurse -Force $staging, $tarPath

Write-Step "Running setup-linux-endpoint.sh on $($vm.Name)"
Invoke-WazuhVMSsh "WAZUH_VERSION=$($DetLab.WazuhVersion) LAB_IP=$($vm.Ip) bash /opt/detlab/linux/setup-linux-endpoint.sh"
