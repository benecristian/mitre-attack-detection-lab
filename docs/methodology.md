# Detection Validation & Evaluation Methodology

This document defines the repeatable experimental methodology used to evaluate custom detection rules in the **MITRE ATT&CK-Based Detection Engineering Lab**.

---

## 1. Five-Stage Pipeline Model (`G / C / M / A / T`)

A binary "alert fired / did not fire" check cannot distinguish a broken log forwarder from a flawed regex. Every positive test case is therefore scored across five sequential pipeline stages:

| Stage | Name | Empirical Evidence Checked | Failure Diagnosis |
|---|---|---|---|
| **G** | Event Generated | Simulation script exits `0` on target VM (`detlab-win11` or `detlab-wazuh`). | Lab script or host prerequisite error. |
| **C** | Telemetry Collected | Raw event arrives in `wazuh-archives-*` (`<logall_json>yes</logall_json>`) matching target agent, decoder/channel, and Event ID. | Endpoint audit policy, Sysmon config, `auditd` watch, or Wazuh agent forwarding failure (**visibility gap**). |
| **M** | Rule Matched | Expected custom Wazuh rule ID (`100101`–`100110`) fires for the event/window. | Static regex, threshold, field mapping, or correlation logic gap (**detection gap**). |
| **A** | Alert Generated | Alert document is indexed in `wazuh-alerts-*` at alerting level (`>= 3`). | Alert suppression, `log_alert_level`, or Filebeat/OpenSearch ingestion issue. |
| **T** | ATT&CK Mapped | Alert `rule.mitre.id` contains all expected MITRE ATT&CK technique IDs. | Missing or mismatched `<mitre><id>` rule metadata. |

Because `<logall_json>yes</logall_json>` archives all telemetry before rule evaluation, **Stage C = PASS paired with Stage M = FAIL** unambiguously isolates a detection-logic blind spot rather than a telemetry gap.

---

## 2. Experimental Protocol (Frozen Ruleset & Four Evaluation Phases)

Executed automatically by [`scripts/Run-Evaluation.ps1`](../scripts/Run-Evaluation.ps1):

1. **Frozen Ruleset Fingerprinting:** Before testing, SHA-256 hashes of `detection-rules/wazuh/100100-custom-detections.xml` and the Sigma rule bundle are recorded in the run ledger (`datasets/runs/run-<UTC>.json`). Rules are **never edited** to fit held-out variants during evaluation.
2. **Clean Correlation State:** Wazuh Manager is restarted cleanly prior to testing so stateful frequency and `value_count` caches start empty.
3. **Idle Background Noise Baseline (`120s`):** Untouched live VMs run for two minutes with zero simulations active; total archived event volume and custom false-positive alerts (`100101`–`100199`) are recorded.
4. **Benign Twin Suite (`n = 10`):** Every scenario's harmless administrative counterpart (e.g., single typo logon, standard PowerShell, non-privileged account creation, read-only `visudo -c`) runs first on clean state to measure False Positives (`FP`) without cross-contamination from prior attacks.
5. **Primary Controlled Suite (`n = 10`, `S01`–`S10`):** Runs all 10 scenarios sequentially, records `G/C/M/A/T`, and executes cleanup.
6. **Held-Out Variant Suite (`n = 5`, `V02`, `V04`, `V07`, `V08`, `V10`):** Defined in [`scenarios/variants.yaml`](../scenarios/variants.yaml). Tests two distinct generalization axes against the exact same frozen rules:
   - **Tool Substitution (`V04`, `V08`, `V10`):** Replaces `schtasks.exe` with `Register-ScheduledTask`, `install` with `sudo tee`, and `sc.exe` with `New-Service` (plus alternate user-writable folders `C:\ProgramData\` and `C:\Windows\Temp\`).
   - **Static Evasion Boundaries (`V02`, `V07`):** Uses abbreviated PowerShell CLI flags (`-nop -noni -win h -ec`) and shorter 24-character hex DNS labels (`< 32` chars).

---

## 3. Metric Definitions

Computed strictly from recorded test ledgers by [`src/detlab/reporting/metrics.py`](../src/detlab/reporting/metrics.py):

- **True Positive (`TP`):** Positive simulation or variant where `M = True` and `A = True`.
- **False Negative (`FN`):** Positive simulation or variant where `M = False` or `A = False`.
- **False Positive (`FP`):** Benign twin (or idle baseline) producing an alert in custom rule range `100101`–`100199`.
- **Precision:** $\text{Precision} = \frac{TP}{TP + FP}$
- **Recall (Detection Rate):** $\text{Recall} = \frac{TP}{TP + FN}$
- **F1-Score:** $F_1 = \frac{2 \cdot \text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}}$
- **MITRE ATT&CK Coverage:** Reported separately as **Mapped Rules** vs. **Empirically Validated Techniques** (exported to ATT&CK Navigator v4.5 JSON in [`reports/evaluation/attack-navigator-layer.json`](../reports/evaluation/attack-navigator-layer.json)).

---

## 4. Summary of Measured Phase 6 Results (`run-20261210-143242Z`)

Full recorded report: [`reports/evaluation/evaluation-report.md`](../reports/evaluation/evaluation-report.md) (raw ledger: [`datasets/runs/latest.json`](../datasets/runs/latest.json)).

- **Idle Baseline (`120s`):** `88` raw archived events (`45` Windows, `40` Linux), **`0` custom FP alerts**.
- **Primary Scenarios (`n = 10`) + Benign Twins (`n = 10`):** `TP = 10`, `FN = 0`, `FP = 0` -> Precision `100.0%`, Recall `100.0%`, F1 `100.0%`.
- **Held-Out Variants (`n = 5`) + Benign Twins (`n = 10`):** `TP = 3` (`V04`, `V08`, `V10` generalized), `FN = 2` (`V02`, `V07` evaded static boundaries while passing Stage C `100%`), `FP = 0` -> Precision `100.0%`, Recall `60.0%`, F1 `75.0%`.
- **Combined Suite (`n = 15` positives, `n = 10` benign twins):** `TP = 13`, `FN = 2`, `FP = 0`, **Stage C = `100.0%`**, Precision `100.0%`, Recall `86.7%`, F1 `92.9%`.

![Five-Stage Pipeline Funnel](../reports/evaluation/charts/stage_pipeline_funnel.png)

![Suite Metrics Comparison](../reports/evaluation/charts/suite_metrics_comparison.png)

---

## 5. Reproducing the Evaluation

```powershell
# Ensure both VMs are running and Phase 4 rules are deployed, then execute:
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Run-Evaluation.ps1 -IdleSeconds 120
```
