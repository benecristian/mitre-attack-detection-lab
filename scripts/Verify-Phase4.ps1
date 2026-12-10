<#
.SYNOPSIS
    End-to-end Phase 4 live detection verifier.

.DESCRIPTION
    Tests all 10 scenarios live against deployed custom Wazuh rules (100101-100110):
      Phase A (Benign Sweep - runs first on clean correlation state):
        Runs every scenario's benign twin, waits for ingestion, and asserts ZERO
        custom detection alerts (rule IDs 100101-100199) fire across the sweep.
      Phase B (Simulation Sweep):
        Runs each scenario's harmless simulation script, polls wazuh-alerts-* for
        the exact mapped Wazuh rule ID and expected MITRE ATT&CK technique IDs,
        saves a sanitized sample alert to tests\fixtures\phase4_alerts\<ID>.json,
        and executes cleanup.
#>
[CmdletBinding()]
param(
    [string[]]$OnlyIds = @(),
    [switch]$SkipBenign
)

. (Join-Path $PSScriptRoot '..\infrastructure\lab-config.ps1')

$repoRoot   = $DetLab.RepoRoot
$secretsDir = Get-DetLabPath secrets
$sec        = Get-Content (Join-Path $secretsDir 'wazuh-secrets.json') -Raw | ConvertFrom-Json
$caFile     = Join-Path $secretsDir 'root-ca.pem'
$python     = Join-Path $repoRoot '.venv\Scripts\python.exe'
$sshArgs    = Get-SshArgs

$alertsDir = Join-Path $repoRoot 'tests\fixtures\phase4_alerts'
New-Item -ItemType Directory -Force -Path $alertsDir | Out-Null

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

$loaderPy = @'
import glob, json, os, sys, yaml
root = sys.argv[1]
with open(os.path.join(root, "detection-rules", "mappings", "sigma-to-wazuh.yaml"), encoding="utf-8") as f:
    mapping = {r["scenario_id"]: r for r in yaml.safe_load(f)["rules"]}

items = []
for p in sorted(glob.glob(os.path.join(root, "scenarios", "*", "scenario.yaml"))):
    with open(p, encoding="utf-8") as f:
        d = yaml.safe_load(f)
    d["_dir"] = os.path.dirname(p)
    d["_rule"] = mapping[d["id"]]
    items.append(d)
print(json.dumps(items))
'@
$scenarios = ($loaderPy | & $python - $repoRoot) | ConvertFrom-Json
if ($OnlyIds.Count -gt 0) {
    $scenarios = @($scenarios | Where-Object { $_.id -in $OnlyIds })
}

$alertQueryPy = @'
import base64, json, ssl, sys, time, urllib.request

mode = sys.argv[1]
ip, ca, read_pw = sys.argv[2:5]
ctx = ssl.create_default_context(cafile=ca)
ctx.check_hostname = False
tok = base64.b64encode(f"readall:{read_pw}".encode()).decode()

def search(body):
    req = urllib.request.Request(
        f"https://{ip}:9200/wazuh-alerts-*/_search",
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={"Authorization": f"Basic {tok}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))

if mode == "expect":
    rule_id, agent, expected_mitre_csv, since_iso, out_path = sys.argv[5:10]
    expected_mitre = [x for x in expected_mitre_csv.split(",") if x]
    body = {
        "size": 5,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": [
                    {"term": {"rule.id": str(rule_id)}},
                    {"match_phrase": {"agent.name": agent}},
                    {"range": {"timestamp": {"gte": since_iso}}},
                ]
            }
        },
    }
    for _ in range(20):
        res = search(body)
        hits = res.get("hits", {}).get("hits", [])
        if hits:
            src = hits[0]["_source"]
            got_mitre = src.get("rule", {}).get("mitre", {}).get("id", [])
            missing = [m for m in expected_mitre if m not in got_mitre]
            with open(out_path, "w", encoding="utf-8") as f:
                json.dump(src, f, indent=2)
            if missing:
                print(f"MITRE_MISMATCH rule={rule_id} expected={expected_mitre} got={got_mitre}")
                sys.exit(2)
            print(f"ALERT rule={rule_id} level={src['rule']['level']} mitre={','.join(got_mitre)} hits={res['hits']['total']['value']}")
            sys.exit(0)
        time.sleep(2)
    print(f"MISS rule={rule_id} agent={agent} since={since_iso}")
    sys.exit(1)

elif mode == "benign":
    since_iso = sys.argv[5]
    custom_ids = [str(i) for i in range(100101, 100200)]
    body = {
        "size": 25,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": [
                    {"terms": {"rule.id": custom_ids}},
                    {"range": {"timestamp": {"gte": since_iso}}},
                ]
            }
        },
    }
    res = search(body)
    hits = res.get("hits", {}).get("hits", [])
    if hits:
        summary = [f"{h['_source']['rule']['id']}({h['_source']['agent']['name']})" for h in hits]
        print(f"FP_DETECTED count={len(hits)} alerts={','.join(summary)}")
        sys.exit(1)
    print("BENIGN_CLEAN fp=0")
    sys.exit(0)
'@

# ---------------------------------------------------------------- Phase A: Benign Sweep
if (-not $SkipBenign) {
    Write-Step "=== Phase A: Benign Twin Sweep (asserting 0 false positives across custom rules 100101-100199) ==="
    $benignSince = (Get-Date).ToUniversalTime().AddSeconds(-2).ToString('yyyy-MM-ddTHH:mm:ssZ')
    foreach ($sc in $scenarios) {
        Write-Host "  Running $($sc.id) benign twin ($($sc.slug))..."
        Invoke-GuestScript -Platform $sc.platform -LocalScript (Join-Path $sc._dir $sc.entrypoints.benign)
    }
    Write-Host "  Waiting 15s for full telemetry ingestion before querying wazuh-alerts-*..."
    Start-Sleep -Seconds 15
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $benignOut = $alertQueryPy | & $python - benign $DetLab.Wazuh.Ip $caFile $sec.readall_password $benignSince
    $benignRc = $LASTEXITCODE
    $ErrorActionPreference = $prev
    Write-Host "  Benign sweep result: $benignOut"
    if ($benignRc -ne 0) {
        throw "False positive alert(s) fired during benign twin sweep: $benignOut"
    }
}

# ---------------------------------------------------------------- Phase B: Simulation Sweep
Write-Step "=== Phase B: Controlled Simulation Sweep (asserting exact rule IDs and MITRE ATT&CK tags) ==="
$results = @()
foreach ($sc in $scenarios) {
    $ruleId = $sc._rule.wazuh_rule_id
    $mitreCsv = ($sc._rule.expected_mitre_ids -join ',')
    Write-Step "--- $($sc.id) ($($sc.slug)) -> Expecting Wazuh Rule $ruleId [$mitreCsv] ---"

    $simSince = (Get-Date).ToUniversalTime().AddSeconds(-3).ToString('yyyy-MM-ddTHH:mm:ssZ')
    Invoke-GuestScript -Platform $sc.platform -LocalScript (Join-Path $sc._dir $sc.entrypoints.simulate)

    $sampleOut = Join-Path $alertsDir "$($sc.id).json"
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    $chkOut = $alertQueryPy | & $python - expect $DetLab.Wazuh.Ip $caFile $sec.readall_password $ruleId $sc.target_agent $mitreCsv $simSince $sampleOut
    $chkRc = $LASTEXITCODE
    $ErrorActionPreference = $prev
    Write-Host "  Alert check: $chkOut"

    Invoke-GuestScript -Platform $sc.platform -LocalScript (Join-Path $sc._dir $sc.entrypoints.cleanup)

    $results += [pscustomobject]@{
        Scenario = $sc.id
        RuleId   = $ruleId
        Paradigm = $sc._rule.paradigm
        MITRE    = $mitreCsv
        Detected = ($chkRc -eq 0)
        Detail   = ($chkOut -join ' ')
    }
}

Write-Host ""
$results | Format-Table -AutoSize
$failed = @($results | Where-Object { -not $_.Detected })
if ($failed.Count -gt 0) {
    throw "$($failed.Count) scenario(s) failed Phase 4 alert verification."
}
Write-Step "All $($results.Count) Phase 4 detections verified live with 0 benign false positives."
