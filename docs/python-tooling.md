# Python Detection Engineering Automation (`detlab`)

The `detlab` package under [`src/detlab/`](../src/detlab/) automates the detection engineering lifecycle: telemetry normalization, rule metadata and policy validation, offline Sigma evaluation, live Wazuh querying, MITRE ATT&CK coverage and Navigator export, validation metrics calculation, and Markdown report generation.

---

## 1. Package Architecture

| Module | Responsibility |
|---|---|
| [`src/detlab/config.py`](../src/detlab/config.py) | Repository root discovery, structured logging configuration, and credential loading from `%USERPROFILE%\.detlab\secrets\` (never committed to Git; passwords excluded from `repr`). |
| [`src/detlab/models.py`](../src/detlab/models.py) | Frozen, strictly typed dataclasses (`NormalizedEvent`, `SigmaRuleMetadata`, `ValidationReport`, `SigmaEvalMatch`, `ScenarioValidationRecord`, `MetricsSummary`, `AttackTechniqueCoverage`). |
| [`src/detlab/exceptions.py`](../src/detlab/exceptions.py) | Explicit exception hierarchy (`ConfigError`, `ParseError`, `RuleValidationError`, `UnsupportedSigmaFeatureError`, `CollectorError`). |
| [`src/detlab/collectors/wazuh.py`](../src/detlab/collectors/wazuh.py) | Stdlib HTTPS client (`urllib.request` + `ssl` verified against `root-ca.pem`) querying Wazuh Indexer (`:9200` via read-only `readall` RBAC user) and Wazuh Manager API (`:55000` via JWT). |
| [`src/detlab/parsers/normalizer.py`](../src/detlab/parsers/normalizer.py) | Parses Wazuh JSON / NDJSON archives and alerts (Windows EventChannel Sysmon/Security, Linux `sshd`, Linux `auditd`), unescapes EventChannel doubled backslashes and XML entities, and maps fields to canonical Sigma taxonomy names. |
| [`src/detlab/detection/validator.py`](../src/detlab/detection/validator.py) | Enforces required Sigma metadata, RFC 4122 UUID uniqueness, hyphenated ATT&CK tactic tags, strict lab marker-ban policy across Sigma & Wazuh files, XML well-formedness, and `sigma-to-wazuh.yaml` cross-consistency. |
| [`src/detlab/detection/evaluator.py`](../src/detlab/detection/evaluator.py) | Offline Sigma rule & correlation evaluator supporting `contains`, `startswith`, `endswith`, `re`, `all`, `cased`, boolean conditions (`and`/`or`/`not`/`()`/`1 of`/`all of`), and `event_count`, `value_count`, and `temporal_ordered` correlations. **Explicitly raises `UnsupportedSigmaFeatureError`** on any unsupported modifier, operator, or correlation type rather than returning a silent non-match. |
| [`src/detlab/mitre_mapping/attack.py`](../src/detlab/mitre_mapping/attack.py) | Maps live alerts and Sigma tags to MITRE ATT&CK techniques/tactics, tracks **Mapped vs. Empirically Validated** coverage, and exports MITRE ATT&CK Navigator v4.5 JSON layers. |
| [`src/detlab/reporting/metrics.py`](../src/detlab/reporting/metrics.py) | Computes TP, FN, FP, Precision, Recall, F1-score, and 5-stage pipeline pass rates (`G/C/M/A/T`) strictly from recorded validation JSON ledgers, omitting ill-defined continuous-stream Accuracy/TN. |
| [`src/detlab/reporting/markdown.py`](../src/detlab/reporting/markdown.py) | Renders GitHub-ready Markdown evaluation reports and pre-populated SOC incident investigation report drafts from captured Wazuh alerts. |
| [`src/detlab/cli.py`](../src/detlab/cli.py) | Entry point installed as `detlab` with six subcommands. |

### Dependency Discipline

Runtime dependencies in [`requirements.txt`](../requirements.txt) are deliberately limited to `PyYAML` — networking, TLS, JSON, XML, regular expressions, dataclasses, logging, and CLI parsing all rely strictly on the Python 3.12 standard library. Development and validation tools (`pytest`, `sigma-cli`, `pycdlib`) are isolated in [`requirements-dev.txt`](../requirements-dev.txt) and installed exclusively inside the repository `.venv`.

---

## 2. Installation (Inside `.venv`)

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\pip install -r requirements-dev.txt
.\.venv\Scripts\pip install -e .
```

---

## 3. CLI Usage Examples

```powershell
# 1. Validate Sigma metadata, lab marker ban, Wazuh XML, and sigma-to-wazuh mapping
.\.venv\Scripts\detlab validate-rules

# 2. Evaluate a Sigma rule offline against a captured Wazuh JSON/NDJSON sample
.\.venv\Scripts\detlab eval-rule `
    --rule detection-rules\sigma\execution\win_powershell_hidden_encoded_command.yml `
    --events tests\fixtures\phase3_samples\S02.json

# 3. Inspect MITRE ATT&CK coverage and export an ATT&CK Navigator v4.5 JSON layer
.\.venv\Scripts\detlab coverage --from-alerts-dir tests\fixtures\phase4_alerts `
    --export-navigator reports\evaluation\attack-navigator-layer.json

# 4. Query recent live custom alerts (100101-100110) from Wazuh Indexer
.\.venv\Scripts\detlab query-alerts --minutes 120 `
    --rule-ids 100101,100102,100103,100104,100105,100106,100107,100108,100109,100110

# 5. Compute Precision / Recall / F1 and render Markdown from a recorded Phase 6 run ledger
.\.venv\Scripts\detlab metrics --input datasets\runs\latest.json --include-coverage `
    --out reports\evaluation\evaluation-report.md

# 6. Draft a structured SOC incident investigation report from a real captured alert
.\.venv\Scripts\detlab incident-draft --alert tests\fixtures\phase4_alerts\S03.json `
    --scenario S03 --incident-id INC-2026-001
```

---

## 4. Testing & CI Verification

The test suite splits cleanly into offline tests (suitable for GitHub Actions CI in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)) and `@pytest.mark.live` integration tests against the running Wazuh stack:

```powershell
# Run everything (unit + offline integration + live Wazuh integration)
.\.venv\Scripts\pytest

# Run offline CI suite only (works with VMs powered off)
.\.venv\Scripts\pytest -m "not live"
```
