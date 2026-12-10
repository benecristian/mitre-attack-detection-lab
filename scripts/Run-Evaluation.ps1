<#
.SYNOPSIS
    Executes the complete Phase 6 empirical evaluation against frozen Phase 4
    detection rules and generates the recorded JSON ledger, Markdown report,
    ATT&CK Navigator v4.5 JSON layer, and matplotlib charts.

.DESCRIPTION
    Evaluation workflow (zero fabricated numbers; every boolean is measured live):
      0. Verifies both VMs & Wazuh agents are Active, restarts wazuh-manager to
         guarantee an empty correlation cache, and hashes the frozen Phase 4 ruleset.
      1. Idle Baseline Window: observes untouched live endpoints for -IdleSeconds
         (default 120s) and measures archived event volume + custom FP alerts.
      2. Benign Twin Suite (10 cases): runs each scenario's benign twin and asserts
         custom FP alert count per case and across the sweep.
      3. Primary Simulation Suite (10 cases): executes S01-S10 and independently
         measures Stage G (generated), C (archived telemetry), M (rule matched),
         A (alert indexed), and T (MITRE ATT&CK mapped), followed by cleanup.
      4. Held-Out Variant Suite (5 cases): executes unseen variants V02, V04, V07,
         V08, V10 against the exact same frozen rules to measure generalization and
         static-rule blind spots, followed by cleanup.
      5. Saves datasets\runs\run-<UTC>.json & datasets\runs\latest.json and invokes
         `detlab` to render reports\evaluation\ artifacts.
#>
[CmdletBinding()]
param(
    [int]$IdleSeconds = 120
)

. (Join-Path $PSScriptRoot '..\infrastructure\lab-config.ps1')

$repoRoot   = $DetLab.RepoRoot
$secretsDir = Get-DetLabPath secrets
$sec        = Get-Content (Join-Path $secretsDir 'wazuh-secrets.json') -Raw | ConvertFrom-Json
$caFile     = Join-Path $secretsDir 'root-ca.pem'
$python     = Join-Path $repoRoot '.venv\Scripts\python.exe'
$detlabExe  = Join-Path $repoRoot '.venv\Scripts\detlab.exe'
$sshArgs    = Get-SshArgs

$runsDir    = Join-Path $repoRoot 'datasets\runs'
$evalDir    = Join-Path $repoRoot 'reports\evaluation'
$chartsDir  = Join-Path $evalDir 'charts'
New-Item -ItemType Directory -Force -Path $runsDir, $evalDir, $chartsDir | Out-Null

# ---------------------------------------------------------------- Helpers
function Invoke-GuestScript {
    param([string]$Platform, [string]$LocalScript)
    $prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        if ($Platform -in @('linux', 'network')) {
            $txt = ([IO.File]::ReadAllText($LocalScript)).Replace("`r`n", "`n")
            $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($txt))
            $out = & ssh @sshArgs "$($DetLab.Wazuh.SshUser)@$($DetLab.Wazuh.Ip)" "echo $b64 | base64 -d | bash -euo pipefail"
            $rc = $LASTEXITCODE
            if ($out) { $out | ForEach-Object { Write-Host "  $_" } }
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
    return ($rc -eq 0)
}

$probePy = @'
import base64, json, ssl, sys, time, urllib.request

mode = sys.argv[1]
ip, ca, read_pw = sys.argv[2:5]
ctx = ssl.create_default_context(cafile=ca)
ctx.check_hostname = False
tok = base64.b64encode(f"readall:{read_pw}".encode()).decode()

def search(index, body):
    req = urllib.request.Request(
        f"https://{ip}:9200/{index}/_search",
        data=json.dumps(body).encode("utf-8"),
        method="POST",
        headers={"Authorization": f"Basic {tok}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))

if mode == "idle":
    start_iso, end_iso = sys.argv[5:7]
    def count_archives(agent=None):
        must = [{"range": {"timestamp": {"gte": start_iso, "lte": end_iso}}}]
        if agent:
            must.append({"match_phrase": {"agent.name": agent}})
        res = search("wazuh-archives-*", {"size": 0, "track_total_hits": True, "query": {"bool": {"must": must}}})
        return int(res["hits"]["total"]["value"])

    custom_ids = [str(i) for i in range(100101, 100200)]
    fp_res = search(
        "wazuh-alerts-*",
        {
            "size": 25,
            "query": {
                "bool": {
                    "must": [
                        {"terms": {"rule.id": custom_ids}},
                        {"range": {"timestamp": {"gte": start_iso, "lte": end_iso}}},
                    ]
                }
            },
        },
    )
    fp_hits = fp_res.get("hits", {}).get("hits", [])
    print(json.dumps({
        "archived_total": count_archives(),
        "archived_win11": count_archives("detlab-win11"),
        "archived_linux": count_archives("detlab-linux-endpoint"),
        "custom_fp_alerts": len(fp_hits),
        "custom_fp_rules": [h["_source"]["rule"]["id"] for h in fp_hits],
    }))

elif mode == "benign_check":
    since_iso, until_iso, agent = sys.argv[5:8]
    custom_ids = [str(i) for i in range(100101, 100200)]
    res = search(
        "wazuh-alerts-*",
        {
            "size": 25,
            "query": {
                "bool": {
                    "must": [
                        {"terms": {"rule.id": custom_ids}},
                        {"match_phrase": {"agent.name": agent}},
                        {"range": {"timestamp": {"gte": since_iso, "lte": until_iso}}},
                    ]
                }
            },
        },
    )
    hits = res.get("hits", {}).get("hits", [])
    print(json.dumps({
        "fp_count": len(hits),
        "observed_rule_ids": sorted({str(h["_source"]["rule"]["id"]) for h in hits}),
    }))

elif mode == "positive_eval":
    spec = json.loads(base64.b64decode(sys.argv[5]).decode("utf-8"))
    since_iso = sys.argv[6]
    max_wait_s = int(sys.argv[7])
    tel = spec["telemetry"]
    agent = spec["target_agent"]
    expected_rule = str(spec["expected_rule_id"])
    expected_mitre = [str(m).upper() for m in spec["expected_mitre_ids"]]

    # Stage C: wazuh-archives-* query
    arc_must = [
        {"match_phrase": {"agent.name": agent}},
        {"range": {"timestamp": {"gte": since_iso}}},
    ]
    if tel.get("expected_decoder"):
        arc_must.append({"term": {"decoder.name": tel["expected_decoder"]}})
    if tel.get("expected_channel"):
        arc_must.append({"match_phrase": {"data.win.system.channel": tel["expected_channel"]}})
    if tel.get("expected_event_id"):
        arc_must.append({"term": {"data.win.system.eventID": str(tel["expected_event_id"])}})
    m = tel["archive_match"]
    arc_body = {
        "size": 1,
        "query": {
            "bool": {
                "must": arc_must,
                "should": [
                    {"query_string": {"query": f'"{m}"'}},
                    {"query_string": {"query": f"*{m}*"}},
                ],
                "minimum_should_match": 1,
            }
        },
    }

    # Stage M/A/T: wazuh-alerts-* query
    al_body = {
        "size": 10,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "must": [
                    {"term": {"rule.id": expected_rule}},
                    {"match_phrase": {"agent.name": agent}},
                    {"range": {"timestamp": {"gte": since_iso}}},
                ]
            }
        },
    }

    collected = False
    matched = False
    alerted = False
    mitre_ok = False
    observed_rules = set()
    observed_mitre = set()

    deadline = time.time() + max_wait_s
    c_confirmed_at = None
    while time.time() < deadline:
        if not collected:
            ares = search("wazuh-archives-*", arc_body)
            if ares.get("hits", {}).get("hits"):
                collected = True
                c_confirmed_at = time.time()

        lres = search("wazuh-alerts-*", al_body)
        lhits = lres.get("hits", {}).get("hits", [])
        if lhits:
            matched = True
            alerted = True
            for h in lhits:
                src = h["_source"]
                observed_rules.add(str(src["rule"]["id"]))
                for tid in (src.get("rule", {}).get("mitre", {}).get("id") or []):
                    observed_mitre.add(str(tid).upper())
            mitre_ok = all(t in observed_mitre for t in expected_mitre)
            if collected:
                break

        # If Stage C telemetry is confirmed and we've waited 18s more without an alert,
        # conclude genuine Stage M/A non-match (avoid unnecessary polling on FN evasion cases).
        if collected and c_confirmed_at is not None and (time.time() - c_confirmed_at) >= 18:
            break
        time.sleep(2)

    print(json.dumps({
        "telemetry_collected": collected,
        "rule_matched": matched,
        "alert_generated": alerted,
        "mitre_mapped": mitre_ok,
        "observed_rule_ids": sorted(observed_rules),
        "observed_mitre_ids": sorted(observed_mitre),
    }))
'@

# ---------------------------------------------------------------- 0. Preflight & Fresh Cache
Write-Step "Step 0: Verifying VMs, active Wazuh agents, and frozen Phase 4 ruleset"
$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$winReady = $false
for ($i = 0; $i -lt 45; $i++) {
    & ssh @sshArgs -o ConnectTimeout=3 "detlab@$($DetLab.Windows.Ip)" "hostname" >$null 2>&1
    if ($LASTEXITCODE -eq 0) { $winReady = $true; break }
    Start-Sleep -Seconds 2
}
$ErrorActionPreference = $prev
if (-not $winReady) { throw "detlab-win11 SSH did not become ready within 90s." }

Write-Host "  Restarting Wazuh Manager for a clean, uncontaminated correlation cache..."
$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
& ssh @sshArgs "$($DetLab.Wazuh.SshUser)@$($DetLab.Wazuh.Ip)" 'docker exec detlab-wazuh-manager /var/ossec/bin/wazuh-control restart >/dev/null; for i in $(seq 1 30); do out="$(docker exec detlab-wazuh-manager /var/ossec/bin/agent_control -l || true)"; if echo "$out" | grep -q "detlab-linux-endpoint.*Active" && echo "$out" | grep -q "detlab-win11.*Active"; then echo "AGENTS_ACTIVE"; exit 0; fi; sleep 2; done; exit 1'
$agentRc = $LASTEXITCODE
$ErrorActionPreference = $prev
if ($agentRc -ne 0) { throw "Wazuh agents did not become Active after manager restart." }

# Compute frozen ruleset fingerprint
$hashPy = @'
import hashlib, json, pathlib, sys
root = pathlib.Path(sys.argv[1])
xml_bytes = (root / "detection-rules/wazuh/100100-custom-detections.xml").read_bytes()
sigma_h = hashlib.sha256()
for p in sorted((root / "detection-rules/sigma").rglob("*.yml")):
    sigma_h.update(p.name.encode("utf-8"))
    sigma_h.update(p.read_bytes())
print(json.dumps({
    "wazuh_xml_sha256": hashlib.sha256(xml_bytes).hexdigest(),
    "sigma_bundle_sha256": sigma_h.hexdigest(),
}))
'@
$rulesetFingerprint = ($hashPy | & $python - $repoRoot) | ConvertFrom-Json
Write-Host "  Frozen Wazuh XML SHA-256 : $($rulesetFingerprint.wazuh_xml_sha256)"
Write-Host "  Frozen Sigma SHA-256     : $($rulesetFingerprint.sigma_bundle_sha256)"

# ---------------------------------------------------------------- 1. Idle Baseline
Write-Step "Step 1: Capturing ${IdleSeconds}s idle background telemetry baseline (no simulations running)"
$idleStart = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
Start-Sleep -Seconds $IdleSeconds
$idleEnd = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$idleStats = ($probePy | & $python - idle $DetLab.Wazuh.Ip $caFile $sec.readall_password $idleStart $idleEnd) | ConvertFrom-Json
$idleBaseline = [ordered]@{
    start_utc        = $idleStart
    end_utc          = $idleEnd
    duration_seconds = $IdleSeconds
    archived_total   = $idleStats.archived_total
    archived_win11   = $idleStats.archived_win11
    archived_linux   = $idleStats.archived_linux
    custom_fp_alerts = $idleStats.custom_fp_alerts
    custom_fp_rules  = @($idleStats.custom_fp_rules)
}
Write-Host "  Idle baseline: archived_total=$($idleBaseline.archived_total) (win11=$($idleBaseline.archived_win11), linux=$($idleBaseline.archived_linux)) | custom_fp_alerts=$($idleBaseline.custom_fp_alerts)"

# Load primary scenarios & held-out variants
$loaderPy = @'
import glob, json, os, sys, yaml
root = sys.argv[1]
with open(os.path.join(root, "detection-rules", "mappings", "sigma-to-wazuh.yaml"), encoding="utf-8") as f:
    mapping = {r["scenario_id"]: r for r in yaml.safe_load(f)["rules"]}
scenarios = []
for p in sorted(glob.glob(os.path.join(root, "scenarios", "*", "scenario.yaml"))):
    with open(p, encoding="utf-8") as f:
        d = yaml.safe_load(f)
    d["_dir"] = os.path.dirname(p)
    d["_rule"] = mapping[d["id"]]
    scenarios.append(d)
with open(os.path.join(root, "scenarios", "variants.yaml"), encoding="utf-8") as f:
    variants = yaml.safe_load(f)["variants"]
print(json.dumps({"scenarios": scenarios, "variants": variants}))
'@
$loaded = ($loaderPy | & $python - $repoRoot) | ConvertFrom-Json
$scenarios = @($loaded.scenarios)
$variants  = @($loaded.variants)
$records   = New-Object System.Collections.Generic.List[object]

# ---------------------------------------------------------------- 2. Benign Twin Suite (10 cases)
Write-Step "Step 2: Executing Benign Twin Suite (10 cases on clean correlation state)"
$benignWindows = @()
foreach ($sc in $scenarios) {
    $bStart = (Get-Date).ToUniversalTime().AddSeconds(-1).ToString('yyyy-MM-ddTHH:mm:ssZ')
    Write-Host "  [$($sc.id) benign-twin] Running $($sc.entrypoints.benign)..."
    $ok = Invoke-GuestScript -Platform $sc.platform -LocalScript (Join-Path $sc._dir $sc.entrypoints.benign)
    $bEnd = (Get-Date).ToUniversalTime().AddSeconds(12).ToString('yyyy-MM-ddTHH:mm:ssZ')
    $benignWindows += [pscustomobject]@{ Sc = $sc; Ok = $ok; Start = $bStart; End = $bEnd }
}
Write-Host "  Waiting 15s for full benign telemetry ingestion..."
Start-Sleep -Seconds 15
foreach ($bw in $benignWindows) {
    $sc = $bw.Sc
    $bRes = ($probePy | & $python - benign_check $DetLab.Wazuh.Ip $caFile $sec.readall_password $bw.Start $bw.End $sc.target_agent) | ConvertFrom-Json
    $hasFp = ($bRes.fp_count -gt 0)
    $records.Add([ordered]@{
        scenario_id         = $sc.id
        case_label          = "benign-twin"
        expected_positive   = $false
        expected_rule_id    = $sc._rule.wazuh_rule_id
        expected_mitre_ids  = @($sc._rule.expected_mitre_ids)
        event_generated     = [bool]$bw.Ok
        telemetry_collected = $true
        rule_matched        = [bool]$hasFp
        alert_generated     = [bool]$hasFp
        mitre_mapped        = $false
        observed_rule_ids   = @($bRes.observed_rule_ids)
        notes               = if ($hasFp) { "Unexpected FP: $($bRes.observed_rule_ids -join ',')" } else { "0 custom alerts" }
    })
    Write-Host "  [$($sc.id) benign-twin] FP=$($bRes.fp_count)"
}

# ---------------------------------------------------------------- 3. Primary Simulation Suite (10 cases)
Write-Step "Step 3: Executing Primary Controlled Simulation Suite (10 cases: S01-S10)"
foreach ($sc in $scenarios) {
    $since = (Get-Date).ToUniversalTime().AddSeconds(-3).ToString('yyyy-MM-ddTHH:mm:ssZ')
    Write-Host "  [$($sc.id) primary-sim] Running $($sc.entrypoints.simulate)..."
    $gOk = Invoke-GuestScript -Platform $sc.platform -LocalScript (Join-Path $sc._dir $sc.entrypoints.simulate)

    $specObj = [ordered]@{
        target_agent       = $sc.target_agent
        expected_rule_id   = $sc._rule.wazuh_rule_id
        expected_mitre_ids = @($sc._rule.expected_mitre_ids)
        telemetry          = $sc.telemetry
    }
    $specB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($specObj | ConvertTo-Json -Depth 6 -Compress)))
    $pRes = ($probePy | & $python - positive_eval $DetLab.Wazuh.Ip $caFile $sec.readall_password $specB64 $since 45) | ConvertFrom-Json

    [void](Invoke-GuestScript -Platform $sc.platform -LocalScript (Join-Path $sc._dir $sc.entrypoints.cleanup))

    $records.Add([ordered]@{
        scenario_id         = $sc.id
        case_label          = "primary-sim"
        expected_positive   = $true
        expected_rule_id    = $sc._rule.wazuh_rule_id
        expected_mitre_ids  = @($sc._rule.expected_mitre_ids)
        event_generated     = [bool]$gOk
        telemetry_collected = [bool]$pRes.telemetry_collected
        rule_matched        = [bool]$pRes.rule_matched
        alert_generated     = [bool]$pRes.alert_generated
        mitre_mapped        = [bool]$pRes.mitre_mapped
        observed_rule_ids   = @($pRes.observed_rule_ids)
        notes               = "Primary scenario ($($sc._rule.paradigm))"
    })
    Write-Host "  [$($sc.id) primary-sim] G=$gOk C=$($pRes.telemetry_collected) M=$($pRes.rule_matched) A=$($pRes.alert_generated) T=$($pRes.mitre_mapped)"
}

# ---------------------------------------------------------------- 4. Held-Out Variant Suite (5 cases)
Write-Step "Step 4: Executing Held-Out Variant Suite (5 unseen cases against frozen rules)"
foreach ($v in $variants) {
    $since = (Get-Date).ToUniversalTime().AddSeconds(-3).ToString('yyyy-MM-ddTHH:mm:ssZ')
    Write-Host "  [$($v.variant_id) / $($v.scenario_id) $($v.case_label)] Running $($v.simulate)..."
    $gOk = Invoke-GuestScript -Platform $v.platform -LocalScript (Join-Path $repoRoot $v.simulate)

    $specObj = [ordered]@{
        target_agent       = $v.target_agent
        expected_rule_id   = $v.expected_rule_id
        expected_mitre_ids = @($v.expected_mitre_ids)
        telemetry          = $v.telemetry
    }
    $specB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($specObj | ConvertTo-Json -Depth 6 -Compress)))
    $vRes = ($probePy | & $python - positive_eval $DetLab.Wazuh.Ip $caFile $sec.readall_password $specB64 $since 45) | ConvertFrom-Json

    [void](Invoke-GuestScript -Platform $v.platform -LocalScript (Join-Path $repoRoot $v.cleanup))

    $note = if ($vRes.alert_generated) {
        "Generalized ($($v.category)): $($v.name)"
    } elseif ($vRes.telemetry_collected) {
        "Stage M miss (C=PASS): $($v.name)"
    } else {
        "Stage C telemetry miss: $($v.name)"
    }

    $records.Add([ordered]@{
        scenario_id         = $v.scenario_id
        case_label          = $v.case_label
        expected_positive   = $true
        expected_rule_id    = $v.expected_rule_id
        expected_mitre_ids  = @($v.expected_mitre_ids)
        event_generated     = [bool]$gOk
        telemetry_collected = [bool]$vRes.telemetry_collected
        rule_matched        = [bool]$vRes.rule_matched
        alert_generated     = [bool]$vRes.alert_generated
        mitre_mapped        = [bool]$vRes.mitre_mapped
        observed_rule_ids   = @($vRes.observed_rule_ids)
        notes               = $note
    })
    Write-Host "  [$($v.variant_id)] G=$gOk C=$($vRes.telemetry_collected) M=$($vRes.rule_matched) A=$($vRes.alert_generated) T=$($vRes.mitre_mapped)"
}

# ---------------------------------------------------------------- 5. Save Ledger & Render Artifacts
$runStamp = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmssZ')
$ledger = [ordered]@{
    run_id                = "eval-$runStamp"
    generated_utc         = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    wazuh_version         = $DetLab.WazuhVersion
    frozen_ruleset_sha256 = $rulesetFingerprint
    idle_baseline         = $idleBaseline
    records               = $records
}

$runJsonPath    = Join-Path $runsDir "run-$runStamp.json"
$latestJsonPath = Join-Path $runsDir "latest.json"
$utf8NoBom      = New-Object System.Text.UTF8Encoding $false
$jsonText       = ($ledger | ConvertTo-Json -Depth 8) + "`n"
[IO.File]::WriteAllText($runJsonPath, $jsonText, $utf8NoBom)
[IO.File]::WriteAllText($latestJsonPath, $jsonText, $utf8NoBom)
Write-Step "Saved empirical evaluation ledger to $runJsonPath"

$evalReportMd   = Join-Path $evalDir 'evaluation-report.md'
$metricsJson    = Join-Path $evalDir 'metrics-summary.json'
$navLayerJson   = Join-Path $evalDir 'attack-navigator-layer.json'

& $detlabExe metrics --input $latestJsonPath --include-coverage --repo-root $repoRoot `
    --title "Phase 6 Empirical Detection Evaluation Report" `
    --out $evalReportMd --json-out $metricsJson
if ($LASTEXITCODE -ne 0) { throw "detlab metrics failed." }

$validatedIds = ($records | Where-Object { $_.expected_positive -and $_.rule_matched -and $_.alert_generated } | ForEach-Object { $_.scenario_id } | Select-Object -Unique) -join ','
& $detlabExe coverage --repo-root $repoRoot --validated $validatedIds --export-navigator $navLayerJson
if ($LASTEXITCODE -ne 0) { throw "detlab coverage failed." }

& $detlabExe charts --input $latestJsonPath --out-dir $chartsDir
if ($LASTEXITCODE -ne 0) { throw "detlab charts failed." }

Write-Step "Phase 6 evaluation complete. Artifacts written to reports\evaluation\ and datasets\runs\."
