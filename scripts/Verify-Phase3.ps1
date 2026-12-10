<#
.SYNOPSIS
    Executes all 10 Phase 3 controlled scenarios live, verifies exact target-channel
    telemetry arrival in Wazuh Indexer (wazuh-archives-*), runs benign twins, and
    verifies cleanup.
#>
[CmdletBinding()]
param(
    [string[]]$OnlyIds = @()
)

. (Join-Path $PSScriptRoot '..\infrastructure\lab-config.ps1')

$secretsDir = Get-DetLabPath secrets
$sec = Get-Content (Join-Path $secretsDir 'wazuh-secrets.json') -Raw | ConvertFrom-Json
$caFile = Join-Path $secretsDir 'root-ca.pem'
$python = Join-Path $DetLab.RepoRoot '.venv\Scripts\python.exe'
$sshArgs = Get-SshArgs

$fixturesDir = Join-Path $DetLab.RepoRoot 'tests\fixtures\phase3_samples'
New-Item -ItemType Directory -Force -Path $fixturesDir | Out-Null

function Invoke-GuestScript {
    param([string]$Platform, [string]$LocalScript)
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        if ($Platform -in @('linux', 'network')) {
            $txt = ([IO.File]::ReadAllText($LocalScript)).Replace("`r`n", "`n")
            $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($txt))
            & ssh @sshArgs "$($DetLab.Wazuh.SshUser)@$($DetLab.Wazuh.Ip)" "echo $b64 | base64 -d | bash -euo pipefail"
            $rc = $LASTEXITCODE
        } else {
            $txt = "`$ProgressPreference = 'SilentlyContinue'`n" + ([IO.File]::ReadAllText($LocalScript) -replace '\bWrite-Host\b', 'Write-Output')
            $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($txt))
            $out = & ssh @sshArgs "detlab@$($DetLab.Windows.Ip)" "powershell -NoProfile -NonInteractive -EncodedCommand $enc" 2>$null
            $rc = $LASTEXITCODE
            if ($out) { $out | ForEach-Object { Write-Host "  $_" } }
        }
    } finally {
        $ErrorActionPreference = $prev
    }
    if ($rc -ne 0) { throw "Guest script failed (exit $rc): $LocalScript" }
}

$manifestLoader = @'
import glob, json, os, sys, yaml
root = sys.argv[1]
items = []
for p in sorted(glob.glob(os.path.join(root, "scenarios", "*", "scenario.yaml"))):
    with open(p, encoding="utf-8") as f:
        d = yaml.safe_load(f)
    d["_dir"] = os.path.dirname(p)
    items.append(d)
print(json.dumps(items))
'@
$scenarios = ($manifestLoader | & $python - $DetLab.RepoRoot) | ConvertFrom-Json

$archiveChecker = @'
import base64, json, ssl, sys, time, urllib.request
ip, ca, read_pw, spec_b64, since_iso, out_path = sys.argv[1:7]
spec = json.loads(base64.b64decode(spec_b64).decode("utf-8"))
tel = spec["telemetry"]

ctx = ssl.create_default_context(cafile=ca)
ctx.check_hostname = False
tok = base64.b64encode(f"readall:{read_pw}".encode()).decode()

must = [
    {"match_phrase": {"agent.name": spec["target_agent"]}},
    {"range": {"timestamp": {"gte": since_iso}}},
]
if tel.get("expected_decoder"):
    must.append({"term": {"decoder.name": tel["expected_decoder"]}})
if tel.get("expected_channel"):
    must.append({"match_phrase": {"data.win.system.channel": tel["expected_channel"]}})
if tel.get("expected_event_id"):
    must.append({"term": {"data.win.system.eventID": str(tel["expected_event_id"])}})

m = tel["archive_match"]
body = {
    "size": 1,
    "sort": [{"timestamp": {"order": "desc"}}],
    "query": {
        "bool": {
            "must": must,
            "should": [
                {"query_string": {"query": f'"{m}"'}},
                {"query_string": {"query": f"*{m}*"}},
            ],
            "minimum_should_match": 1,
        }
    },
}
payload = json.dumps(body).encode()

for _ in range(18):
    req = urllib.request.Request(
        f"https://{ip}:9200/wazuh-archives-*/_search",
        data=payload,
        method="POST",
        headers={"Authorization": f"Basic {tok}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
        res = json.loads(resp.read().decode())
    hits = res.get("hits", {}).get("hits", [])
    if hits:
        sample = hits[0]["_source"]
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(sample, f, indent=2)
        dec = sample.get("decoder", {}).get("name", "none")
        win = sample.get("data", {}).get("win", {}).get("system", {})
        chan = win.get("channel") or sample.get("location", "")
        eid = win.get("eventID", "-")
        print(f"MATCH hits={res['hits']['total']['value']} decoder={dec} channel={chan} eid={eid}")
        sys.exit(0)
    time.sleep(2)

print(f"MISS agent={spec['target_agent']} match={m} since={since_iso}")
sys.exit(1)
'@

$results = @()
foreach ($sc in $scenarios) {
    if ($OnlyIds.Count -gt 0 -and $sc.id -notin $OnlyIds) { continue }
    Write-Step "=== $($sc.id) ($($sc.slug)) ==="
    $since = (Get-Date).ToUniversalTime().AddSeconds(-5).ToString('yyyy-MM-ddTHH:mm:ssZ')

    Invoke-GuestScript -Platform $sc.platform -LocalScript (Join-Path $sc._dir $sc.entrypoints.simulate)

    $sampleOut = Join-Path $fixturesDir "$($sc.id).json"
    $specJson = $sc | ConvertTo-Json -Depth 6 -Compress
    $specB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($specJson))
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $chkOut = $archiveChecker | & $python - $DetLab.Wazuh.Ip $caFile $sec.readall_password $specB64 $since $sampleOut
    $chkRc = $LASTEXITCODE
    $ErrorActionPreference = $prev
    Write-Host "  Telemetry: $chkOut"

    Invoke-GuestScript -Platform $sc.platform -LocalScript (Join-Path $sc._dir $sc.entrypoints.benign)
    Invoke-GuestScript -Platform $sc.platform -LocalScript (Join-Path $sc._dir $sc.entrypoints.cleanup)

    $results += [pscustomobject]@{
        Id       = $sc.id
        Slug     = $sc.slug
        Agent    = $sc.target_agent
        Archived = ($chkRc -eq 0)
        Detail   = ($chkOut -join ' ')
    }
}

Write-Host ""
$results | Format-Table -AutoSize
if ($results | Where-Object { -not $_.Archived }) {
    throw "One or more scenarios did not produce expected archived telemetry."
}
Write-Step "All 10 Phase 3 scenarios verified and cleaned up."
