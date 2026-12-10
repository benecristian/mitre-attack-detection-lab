<#
.SYNOPSIS
    Deploys the pinned single-node Wazuh 4.14.11 Docker stack onto detlab-wazuh.

.DESCRIPTION
    Idempotent deployment script:
      1. Generates strong, unique random passwords and a cluster key, saved to
         %USERPROFILE%\.detlab\secrets\wazuh-secrets.json (never committed to Git).
      2. Uploads infrastructure\wazuh\ configuration to /opt/detlab/wazuh on the VM.
      3. Runs remote-setup.sh on the VM (pulls images, generates TLS certs with
         192.168.56.110 SANs, hashes passwords into internal_users.yml, starts
         the Compose stack, waits for health, verifies RBAC and prints RAM usage).
      4. Fetches root-ca.pem locally to %USERPROFILE%\.detlab\secrets\root-ca.pem.
#>
[CmdletBinding()]
param()

. (Join-Path $PSScriptRoot '..\lab-config.ps1')

$vm = $DetLab.Wazuh
$remoteDir = '/opt/detlab/wazuh'
$localWazuhDir = Join-Path $DetLab.RepoRoot 'infrastructure\wazuh'

if (-not (Test-VMExists $vm.Name) -or (Get-VMState $vm.Name) -ne 'running') {
    throw "$($vm.Name) is not running. Run New-WazuhVM.ps1 first."
}
if (-not (Test-TcpPort -HostName $vm.Ip -Port 22)) {
    throw "SSH on $($vm.Ip):22 is unreachable."
}

# ---------------------------------------------------------------- 1. Secrets
$secretsDir = Get-DetLabPath secrets
$secretsFile = Join-Path $secretsDir 'wazuh-secrets.json'
if (Test-Path $secretsFile) {
    Write-Step "Reusing existing lab credentials from $secretsFile"
    $secrets = Get-Content $secretsFile -Raw | ConvertFrom-Json
} else {
    Write-Step "Generating unique lab credentials into $secretsFile"
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object byte[] 16
    $rng.GetBytes($bytes)
    $clusterKey = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    $secrets = [pscustomobject]@{
        wazuh_version      = $DetLab.WazuhVersion
        lab_ip             = $vm.Ip
        indexer_password   = New-LabPassword
        dashboard_password = New-LabPassword
        api_password       = New-LabPassword
        readall_password   = New-LabPassword
        wazuh_cluster_key  = $clusterKey
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding $false
    [IO.File]::WriteAllText($secretsFile, ($secrets | ConvertTo-Json -Depth 3), $utf8NoBom)
}

# ---------------------------------------------------------------- 2. Stage + upload
Write-Step "Syncing Wazuh Docker configuration to $($vm.Ip):$remoteDir"
$staging = Join-Path (Get-DetLabPath seed) 'wazuh-upload'
if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
Copy-Item -Recurse -Force $localWazuhDir $staging

$utf8NoBom = New-Object System.Text.UTF8Encoding $false
Get-ChildItem -Path $staging -Recurse -File -Include '*.yml','*.tmpl','*.conf','*.sh','*.xml','*.example' | ForEach-Object {
    $txt = [IO.File]::ReadAllText($_.FullName).Replace("`r`n", "`n")
    [IO.File]::WriteAllText($_.FullName, $txt, $utf8NoBom)
}

$envText = @"
WAZUH_VERSION=$($secrets.wazuh_version)
LAB_IP=$($secrets.lab_ip)
INDEXER_PASSWORD=$($secrets.indexer_password)
DASHBOARD_PASSWORD=$($secrets.dashboard_password)
API_PASSWORD=$($secrets.api_password)
READALL_PASSWORD=$($secrets.readall_password)
WAZUH_CLUSTER_KEY=$($secrets.wazuh_cluster_key)
"@.Replace("`r`n", "`n")
[IO.File]::WriteAllText((Join-Path $staging '.env'), $envText, $utf8NoBom)

$wazuhYmlTmpl = [IO.File]::ReadAllText((Join-Path $staging 'config\wazuh_dashboard\wazuh.yml.tmpl'))
$wazuhYml = $wazuhYmlTmpl.Replace('__API_PASSWORD__', $secrets.api_password)
[IO.File]::WriteAllText((Join-Path $staging 'config\wazuh_dashboard\wazuh.yml'), $wazuhYml, $utf8NoBom)

$tarPath = Join-Path (Get-DetLabPath seed) 'wazuh-config.tar'
if (Test-Path $tarPath) { Remove-Item -Force $tarPath }
Push-Location $staging
try {
    & tar -cf $tarPath .
    if ($LASTEXITCODE -ne 0) { throw "tar failed" }
} finally {
    Pop-Location
}

Invoke-WazuhVMSsh "mkdir -p $remoteDir/config/wazuh_indexer_ssl_certs"
Copy-ToWazuhVM -Source $tarPath -Destination '/tmp/wazuh-config.tar'
Invoke-WazuhVMSsh "tar -xf /tmp/wazuh-config.tar -C $remoteDir && rm -f /tmp/wazuh-config.tar && chmod +x $remoteDir/remote-setup.sh"
Remove-Item -Recurse -Force $staging, $tarPath

# ---------------------------------------------------------------- 3. Run remote setup
Write-Step "Running remote Wazuh setup (first run downloads ~2 GB of images)"
Invoke-WazuhVMSsh "bash $remoteDir/remote-setup.sh"

# ---------------------------------------------------------------- 4. Fetch root CA
$sshArgs = Get-SshArgs
$caLocal = Join-Path $secretsDir 'root-ca.pem'
$prevPref = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
try {
    & scp @sshArgs -q "$($vm.SshUser)@$($vm.Ip):$remoteDir/config/wazuh_indexer_ssl_certs/root-ca.pem" $caLocal
    if ($LASTEXITCODE -ne 0) { throw "Could not fetch root-ca.pem" }
} finally { $ErrorActionPreference = $prevPref }

Write-Step "Done. Wazuh Dashboard: https://$($vm.Ip)  (user: admin; credentials in $secretsFile)"
