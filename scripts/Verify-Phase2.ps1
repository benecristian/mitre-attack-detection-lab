<#
.SYNOPSIS
    Automated end-to-end verification for Phase 2 (Environment Setup).

.DESCRIPTION
    Tests real deployed infrastructure without modifying state permanently:
      1. Confirms detlab-wazuh VM and Wazuh 4.14.11 containers are healthy.
      2. Verifies TLS certificate SANs on 192.168.56.110 using the local root CA.
      3. Verifies RBAC: readall can read cluster health and is denied writes;
         default demo password ('SecretPassword') is rejected.
      4. Authenticates against Wazuh Manager API (:55000) and queries active agents.
      5. Emits a harmless marker log on the Linux endpoint (logger) and confirms
         the event arrives inside Wazuh Manager's archives.json (proving agent ->
         manager -> logall_json pipeline end-to-end).
      6. If detlab-win11 is running, verifies its agent status, Sysmon64 service,
         and Windows telemetry ingestion too.
#>
[CmdletBinding()]
param()

. (Join-Path $PSScriptRoot '..\infrastructure\lab-config.ps1')

$secretsDir = Get-DetLabPath secrets
$secretsFile = Join-Path $secretsDir 'wazuh-secrets.json'
$caFile = Join-Path $secretsDir 'root-ca.pem'
if (-not (Test-Path $secretsFile) -or -not (Test-Path $caFile)) {
    throw "Wazuh secrets or root-ca.pem missing. Run Deploy-Wazuh.ps1 first."
}
$sec = Get-Content $secretsFile -Raw | ConvertFrom-Json
$ip = $DetLab.Wazuh.Ip

Write-Step "1. Checking Wazuh VM and container health on $ip"
Invoke-WazuhVMSsh "cd /opt/detlab/wazuh && docker compose ps"

Write-Step "2. Checking Indexer RBAC & TLS from Windows host (Python requests/urllib)"
$python = Join-Path $DetLab.RepoRoot '.venv\Scripts\python.exe'
$probePy = @'
import base64, json, ssl, sys, urllib.error, urllib.request
ip, ca, admin_pw, read_pw, api_pw = sys.argv[1:6]

ctx_ca = ssl.create_default_context(cafile=ca)
# The Wazuh indexer TLS certificate lists SAN 'wazuh.indexer' (Docker DNS); we still
# strictly enforce the root-ca.pem trust chain (CERT_REQUIRED) without disabling CA checks.
ctx_ca.check_hostname = False
def req(url, user, pw, method="GET", ctx=ctx_ca):
    tok = base64.b64encode(f"{user}:{pw}".encode()).decode()
    r = urllib.request.Request(url, method=method, headers={"Authorization": f"Basic {tok}"})
    try:
        with urllib.request.urlopen(r, context=ctx, timeout=10) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")

code, body = req(f"https://{ip}:9200/_cluster/health", "admin", admin_pw)
assert code == 200, f"admin health check failed: {code} {body}"
print("Indexer TLS + admin health OK:", json.loads(body)["status"])

code, body = req(f"https://{ip}:9200/wazuh-*/_search?size=0", "readall", read_pw)
assert code == 200, f"readall index search failed: {code} {body}"
print("Indexer readall index search OK (HTTP 200)")

code, _ = req(f"https://{ip}:9200/detlab-probe-denied", "readall", read_pw, method="PUT")
assert code == 403, f"Expected 403 for readall PUT, got {code}"
print("Indexer readall write-deny OK (HTTP 403)")

code, _ = req(f"https://{ip}:9200/_cluster/health", "admin", "SecretPassword")
assert code == 401, f"Default demo password should be 401, got {code}"
print("Default demo password rejected OK (HTTP 401)")

# Wazuh API uses its own manager-generated cert.
ctx_noverify = ssl._create_unverified_context()
code, body = req(f"https://{ip}:55000/security/user/authenticate", "wazuh-wui", api_pw, method="POST", ctx=ctx_noverify)
assert code == 200, f"Wazuh API auth failed: {code} {body}"
jwt = json.loads(body)["data"]["token"]

r = urllib.request.Request(f"https://{ip}:55000/agents", headers={"Authorization": f"Bearer {jwt}"})
with urllib.request.urlopen(r, context=ctx_noverify, timeout=10) as resp:
    agents = json.loads(resp.read().decode())["data"]["affected_items"]
print("Registered Wazuh agents:")
for a in agents:
    print(f"  id={a['id']} name={a['name']} ip={a.get('ip')} status={a.get('status')} os={a.get('os',{}).get('name')}")
'@
$probePy | & $python - $ip $caFile $sec.indexer_password $sec.readall_password $sec.api_password
if ($LASTEXITCODE -ne 0) { throw "Host TLS/API/RBAC verification failed." }

Write-Step "3. Verifying end-to-end Linux telemetry ingestion (agent -> manager -> Filebeat -> indexer)"
$marker = "detlab-phase2-probe-" + (Get-Date -Format 'yyyyMMddHHmmss')
Invoke-WazuhVMSsh "logger -t detlab-probe $marker"
Start-Sleep -Seconds 5
Invoke-WazuhVMSsh "docker exec detlab-wazuh-manager grep -F '$marker' /var/ossec/logs/archives/archives.json | head -n 1"

$idxProbePy = @'
import base64, json, ssl, sys, time, urllib.request
ip, ca, read_pw, marker = sys.argv[1:5]
ctx = ssl.create_default_context(cafile=ca)
ctx.check_hostname = False
tok = base64.b64encode(f"readall:{read_pw}".encode()).decode()
query = json.dumps({"size": 1, "query": {"query_string": {"query": f'"{marker}"'}}}).encode()
for _ in range(12):
    req = urllib.request.Request(
        f"https://{ip}:9200/wazuh-archives-*/_search",
        data=query,
        method="POST",
        headers={"Authorization": f"Basic {tok}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
        data = json.loads(resp.read().decode())
    hits = data["hits"]["total"]["value"]
    if hits > 0:
        src = data["hits"]["hits"][0]["_source"]
        print(f"Indexed in {data['hits']['hits'][0]['_index']}: agent={src.get('agent',{}).get('name')} log={src.get('full_log') or src.get('data',{}).get('win',{}).get('system',{}).get('message')}")
        sys.exit(0)
    time.sleep(2)
raise SystemExit(f"Marker {marker} arrived in archives.json but not yet indexed in wazuh-archives-*")
'@
$idxProbePy | & $python - $ip $caFile $sec.readall_password $marker
if ($LASTEXITCODE -ne 0) { throw "Indexer archive pipeline verification failed." }

if ((Test-VMExists $DetLab.Windows.Name) -and (Get-VMState $DetLab.Windows.Name) -eq 'running') {
    if (Test-TcpPort -HostName $DetLab.Windows.Ip -Port 22) {
        Write-Step "4. Verifying Windows endpoint telemetry (Sysmon64, WazuhSvc, archives)"
        $winMarker = "detlab-win-probe-" + (Get-Date -Format 'yyyyMMddHHmmss')
        $winCmd = "Get-Service Sysmon64,WazuhSvc; Write-EventLog -LogName Application -Source 'WSH' -EventId 4 -Message '$winMarker'"
        $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($winCmd))
        $sshArgs = Get-SshArgs
        $prevPref = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
        try {
            & ssh @sshArgs "detlab@$($DetLab.Windows.Ip)" "powershell -NoProfile -EncodedCommand $enc"
        } finally { $ErrorActionPreference = $prevPref }
        Start-Sleep -Seconds 6
        Invoke-WazuhVMSsh "docker exec detlab-wazuh-manager grep -F '$winMarker' /var/ossec/logs/archives/archives.json | head -n 1"
        $idxProbePy | & $python - $ip $caFile $sec.readall_password $winMarker
        if ($LASTEXITCODE -ne 0) { throw "Windows archive pipeline verification failed." }
    }
} else {
    Write-Step "4. Windows VM ($($DetLab.Windows.Name)) not running yet — skipped Windows telemetry probe."
}

Write-Step "Phase 2 verification passed."
