<#
.SYNOPSIS
    Validates Sigma and Wazuh detection rules locally, deploys custom Wazuh XML
    rules onto detlab-wazuh, tests them with wazuh-analysisd -t, and reloads the
    Wazuh Manager cleanly.

.DESCRIPTION
    Idempotent deployment pipeline:
      1. Runs `sigma check` across detection-rules\sigma\ (must report 0 errors and 0 issues).
      2. Enforces the lab marker-ban check across detection-rules\sigma\ and detection-rules\wazuh\.
      3. Verifies XML well-formedness locally.
      4. Uploads 100100-custom-detections.xml to both the persistent Compose rules
         mount (/opt/detlab/wazuh/config/wazuh_cluster/rules/) and the live
         container (/var/ossec/etc/rules/) with root:wazuh 0660 permissions.
      5. Runs `/var/ossec/bin/wazuh-analysisd -t` (rolling back on failure).
      6. Restarts Wazuh Manager services and waits until both lab agents report Active.
#>
[CmdletBinding()]
param()

. (Join-Path $PSScriptRoot '..\infrastructure\lab-config.ps1')

$repoRoot = $DetLab.RepoRoot
$python   = Join-Path $repoRoot '.venv\Scripts\python.exe'
$sigmaExe = Join-Path $repoRoot '.venv\Scripts\sigma.exe'
$sigmaDir = Join-Path $repoRoot 'detection-rules\sigma'
$wazuhXml = Join-Path $repoRoot 'detection-rules\wazuh\100100-custom-detections.xml'

if (-not (Test-Path $sigmaExe)) {
    throw "sigma-cli not found at $sigmaExe. Install with: .\.venv\Scripts\pip install -r requirements-dev.txt"
}
if (-not (Test-Path $wazuhXml)) {
    throw "Custom Wazuh rules file not found: $wazuhXml"
}

# ---------------------------------------------------------------- 1. Local validation
Write-Step "Validating Sigma rules with sigma check"
$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$sigmaOut = & $sigmaExe check $sigmaDir 2>&1
$sigmaRc = $LASTEXITCODE
$ErrorActionPreference = $prev
$sigmaText = ($sigmaOut | Out-String)
if ($sigmaRc -ne 0 -or $sigmaText -notmatch 'Found 0 errors, 0 condition errors and 0 issues') {
    Write-Host $sigmaText
    throw "Sigma validation failed (exit=$sigmaRc)."
}
Write-Host "  sigma check: 0 errors, 0 condition errors, 0 issues."

Write-Step "Enforcing lab marker-ban across detection-rules (Sigma + Wazuh)"
$banned = @('detlab', 's01', 's02', 's03', 's04', 's05', 's06', 's07', 's08', 's09', 's10', 'probe', 'noop', 'fakeuser')
$pattern = ($banned | ForEach-Object { [regex]::Escape($_) }) -join '|'
$ruleFiles = Get-ChildItem -Path (Join-Path $repoRoot 'detection-rules\sigma'), (Join-Path $repoRoot 'detection-rules\wazuh') -Recurse -File -Include '*.yml', '*.xml'
$markerHits = $ruleFiles | Select-String -Pattern $pattern
if ($markerHits) {
    $markerHits | ForEach-Object { Write-Host "  MARKER HIT: $($_.Path):$($_.LineNumber): $($_.Line.Trim())" }
    throw "Detection rules must not reference lab markers."
}
Write-Host "  Marker-ban check clean across $($ruleFiles.Count) rule files."

Write-Step "Checking Wazuh XML well-formedness and mapping consistency"
$xmlCheckPy = @'
import sys, xml.etree.ElementTree as ET, yaml

xml_path, map_path = sys.argv[1], sys.argv[2]
tree = ET.parse(xml_path)
rule_ids = {el.attrib["id"] for el in tree.getroot().findall(".//rule")}

with open(map_path, encoding="utf-8") as f:
    mapping = yaml.safe_load(f)

missing = []
for entry in mapping["rules"]:
    if str(entry["wazuh_rule_id"]) not in rule_ids:
        missing.append(entry["wazuh_rule_id"])
    for hid in entry.get("wazuh_helper_ids", []):
        if str(hid) not in rule_ids:
            missing.append(hid)

if missing:
    print(f"MISSING rule IDs in XML: {missing}", file=sys.stderr)
    sys.exit(1)

print(f"XML parsed cleanly ({len(rule_ids)} rules); all {len(mapping['rules'])} mapped scenarios present.")
'@
$mapPath = Join-Path $repoRoot 'detection-rules\mappings\sigma-to-wazuh.yaml'
$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
$xmlOut = $xmlCheckPy | & $python - $wazuhXml $mapPath 2>&1
$xmlRc = $LASTEXITCODE
$ErrorActionPreference = $prev
if ($xmlRc -ne 0) {
    Write-Host ($xmlOut | Out-String)
    throw "XML / mapping verification failed."
}
Write-Host "  $($xmlOut -join ' ')"

# ---------------------------------------------------------------- 2. Remote deploy + validate
Write-Step "Deploying 100100-custom-detections.xml to detlab-wazuh"
$xmlNormalized = ([IO.File]::ReadAllText($wazuhXml)).Replace("`r`n", "`n")
$xmlB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($xmlNormalized))

$remoteScript = @'
set -euo pipefail
XML_B64="__XML_B64__"
HOST_DST="/opt/detlab/wazuh/config/wazuh_cluster/rules/100100-custom-detections.xml"
CONT_DST="/var/ossec/etc/rules/100100-custom-detections.xml"
TMP_NEW="/tmp/100100-custom-detections.xml.new"
CONT_BAK="/tmp/100100-custom-detections.xml.bak"

echo "$XML_B64" | base64 -d > "$TMP_NEW"

# Back up previous container rule file if present
docker exec detlab-wazuh-manager bash -c "if [ -f '$CONT_DST' ]; then cp -a '$CONT_DST' '$CONT_BAK'; fi"

# Install into container and validate BEFORE persisting or restarting
docker cp "$TMP_NEW" "detlab-wazuh-manager:$CONT_DST"
docker exec detlab-wazuh-manager chown root:wazuh "$CONT_DST"
docker exec detlab-wazuh-manager chmod 660 "$CONT_DST"

if ! docker exec detlab-wazuh-manager /var/ossec/bin/wazuh-analysisd -t; then
  echo "[detlab] ERROR: wazuh-analysisd -t rejected rule file; rolling back" >&2
  docker exec detlab-wazuh-manager bash -c "if [ -f '$CONT_BAK' ]; then mv '$CONT_BAK' '$CONT_DST'; else rm -f '$CONT_DST'; fi"
  rm -f "$TMP_NEW"
  exit 1
fi

docker exec detlab-wazuh-manager rm -f "$CONT_BAK"
install -m 0644 "$TMP_NEW" "$HOST_DST"
rm -f "$TMP_NEW"

echo "[detlab] wazuh-analysisd -t passed; restarting Wazuh manager services..."
docker exec detlab-wazuh-manager /var/ossec/bin/wazuh-control restart

# Wait up to 60s for both lab agents (001, 002) to reconnect Active
for i in $(seq 1 30); do
  OUT="$(docker exec detlab-wazuh-manager /var/ossec/bin/agent_control -l || true)"
  if echo "$OUT" | grep -q "detlab-linux-endpoint.*Active" && echo "$OUT" | grep -q "detlab-win11.*Active"; then
    echo "[detlab] Both agents Active:"
    echo "$OUT" | grep -E "detlab-(linux-endpoint|win11)"
    exit 0
  fi
  sleep 2
done

echo "[detlab] WARNING: Timed out waiting for both agents to report Active" >&2
docker exec detlab-wazuh-manager /var/ossec/bin/agent_control -l
exit 1
'@
$remoteScript = $remoteScript.Replace('__XML_B64__', $xmlB64).Replace("`r`n", "`n")
$remoteB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($remoteScript))

$sshArgs = Get-SshArgs
$prev = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
& ssh @sshArgs "$($DetLab.Wazuh.SshUser)@$($DetLab.Wazuh.Ip)" "echo $remoteB64 | base64 -d | bash"
$deployRc = $LASTEXITCODE
$ErrorActionPreference = $prev
if ($deployRc -ne 0) {
    throw "Remote Wazuh rule deployment failed (exit=$deployRc)."
}

Write-Step "Custom Wazuh rules deployed and active."
