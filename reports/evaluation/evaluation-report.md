# Phase 6 Empirical Detection Evaluation Report

- **Generated (UTC):** `2026-12-10 14:32:42Z`
- **Positive Simulation Cases:** `15`
- **Benign Twin / Negative Cases:** `10`
- **Frozen Wazuh Ruleset SHA-256:** `351d9bba93ee4bbc...`

## 1. Aggregate Detection Metrics

| Metric | Value |
|---|---:|
| True Positives (TP) | 13 |
| False Negatives (FN) | 2 |
| False Positives (FP) | 0 |
| Benign Cases Passing (0 FP) | 10 / 10 |
| Precision (`TP / (TP + FP)`) | 100.0% |
| Recall (`TP / (TP + FN)`) | 86.7% |
| F1-Score | 92.9% |

### Suite Breakdown (Primary Scenarios vs. Held-Out Variants)

| Suite | Positives | TP | FN | FP | Precision | Recall | F1-Score |
|---|---:|---:|---:|---:|---:|---:|---:|
| Primary Scenarios (`S01`–`S10`) + Benign Twins | 10 | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| Held-Out Variants (`V02`, `V04`, `V07`, `V08`, `V10`) + Benign Twins | 5 | 3 | 2 | 0 | 100.0% | 60.0% | 75.0% |
| **Combined Evaluation Suite** | **15** | **13** | **2** | **0** | **100.0%** | **86.7%** | **92.9%** |

### Idle Background Noise Baseline

| Baseline Metric | Measured Value |
|---|---:|
| Observation Window (UTC) | `2026-12-10T14:25:43Z` to `2026-12-10T14:27:43Z` (`120s`) |
| Total Archived Telemetry Events (`wazuh-archives-*`) | 88 |
| Archived Events — `detlab-win11` | 45 |
| Archived Events — `detlab-linux-endpoint` | 40 |
| Custom Rule False Positives (`100101`–`100199`) | **0** |

## 2. Five-Stage Pipeline Pass Rates (Positive Cases)

| Pipeline Stage | Pass Rate |
|---|---:|
| Stage G — Event Generated | 100.0% |
| Stage C — Telemetry Collected (`wazuh-archives-*`) | 100.0% |
| Stage M — Detection Rule Matched | 86.7% |
| Stage A — Alert Generated (`wazuh-alerts-*`) | 86.7% |
| Stage T — MITRE ATT&CK Mapped | 86.7% |

## 3. Per-Case Validation Ledger

| Scenario | Case | Expected | Rule | G | C | M | A | T | Outcome | Notes |
|---|---|---|---|---|---|---|---|---|---|---|
| `S01` | `benign-twin` | Benign | `100101` | PASS | PASS | FAIL | FAIL | FAIL | **TN_BENIGN** | 0 custom alerts |
| `S02` | `benign-twin` | Benign | `100102` | PASS | PASS | FAIL | FAIL | FAIL | **TN_BENIGN** | 0 custom alerts |
| `S03` | `benign-twin` | Benign | `100103` | PASS | PASS | FAIL | FAIL | FAIL | **TN_BENIGN** | 0 custom alerts |
| `S04` | `benign-twin` | Benign | `100104` | PASS | PASS | FAIL | FAIL | FAIL | **TN_BENIGN** | 0 custom alerts |
| `S05` | `benign-twin` | Benign | `100105` | PASS | PASS | FAIL | FAIL | FAIL | **TN_BENIGN** | 0 custom alerts |
| `S06` | `benign-twin` | Benign | `100106` | PASS | PASS | FAIL | FAIL | FAIL | **TN_BENIGN** | 0 custom alerts |
| `S07` | `benign-twin` | Benign | `100107` | PASS | PASS | FAIL | FAIL | FAIL | **TN_BENIGN** | 0 custom alerts |
| `S08` | `benign-twin` | Benign | `100108` | PASS | PASS | FAIL | FAIL | FAIL | **TN_BENIGN** | 0 custom alerts |
| `S09` | `benign-twin` | Benign | `100109` | PASS | PASS | FAIL | FAIL | FAIL | **TN_BENIGN** | 0 custom alerts |
| `S10` | `benign-twin` | Benign | `100110` | PASS | PASS | FAIL | FAIL | FAIL | **TN_BENIGN** | 0 custom alerts |
| `S01` | `primary-sim` | Positive | `100101` | PASS | PASS | PASS | PASS | PASS | **TP** | Primary scenario (threshold) |
| `S02` | `primary-sim` | Positive | `100102` | PASS | PASS | PASS | PASS | PASS | **TP** | Primary scenario (behaviour) |
| `S03` | `primary-sim` | Positive | `100103` | PASS | PASS | PASS | PASS | PASS | **TP** | Primary scenario (correlation) |
| `S04` | `primary-sim` | Positive | `100104` | PASS | PASS | PASS | PASS | PASS | **TP** | Primary scenario (behaviour) |
| `S05` | `primary-sim` | Positive | `100105` | PASS | PASS | PASS | PASS | PASS | **TP** | Primary scenario (correlation) |
| `S06` | `primary-sim` | Positive | `100106` | PASS | PASS | PASS | PASS | PASS | **TP** | Primary scenario (correlation) |
| `S07` | `primary-sim` | Positive | `100107` | PASS | PASS | PASS | PASS | PASS | **TP** | Primary scenario (behaviour) |
| `S08` | `primary-sim` | Positive | `100108` | PASS | PASS | PASS | PASS | PASS | **TP** | Primary scenario (signature) |
| `S09` | `primary-sim` | Positive | `100109` | PASS | PASS | PASS | PASS | PASS | **TP** | Primary scenario (correlation) |
| `S10` | `primary-sim` | Positive | `100110` | PASS | PASS | PASS | PASS | PASS | **TP** | Primary scenario (behaviour) |
| `S02` | `variant-abbreviated-flags` | Positive | `100102` | PASS | PASS | FAIL | FAIL | FAIL | **FN** | Stage M miss (C=PASS): PowerShell Hidden + Encoded Using Abbreviated Flags (-win h -ec) |
| `S04` | `variant-register-scheduled-task` | Positive | `100104` | PASS | PASS | PASS | PASS | PASS | **TP** | Generalized (tool_substitution): Scheduled Task via Register-ScheduledTask Pointing to C:\ProgramData |
| `S07` | `variant-24char-hex-dns` | Positive | `100107` | PASS | PASS | FAIL | FAIL | FAIL | **FN** | Stage M miss (C=PASS): High-Entropy 24-Char Hex Subdomain DNS Queries (.invalid) |
| `S08` | `variant-sudo-tee-dropin` | Positive | `100108` | PASS | PASS | PASS | PASS | PASS | **TP** | Generalized (tool_substitution): Sudoers Drop-In Written via sudo tee Instead of install |
| `S10` | `variant-new-service-cmdlet` | Positive | `100110` | PASS | PASS | PASS | PASS | PASS | **TP** | Generalized (tool_substitution): Service Registered via New-Service Pointing to C:\Windows\Temp |

## 4. MITRE ATT&CK Technique Coverage

- **Mapped Techniques:** `10` / `10`
- **Empirically Validated Techniques:** `10` / `10`

| Technique | Name | Tactics | Status | Validated Scenarios |
|---|---|---|---|---|
| `T1046` | Network Service Discovery | discovery | `validated` | S06 |
| `T1053` | Scheduled Task/Job | execution, persistence, privilege-escalation | `validated` | S04 |
| `T1059` | Command and Scripting Interpreter | execution | `validated` | S02 |
| `T1071` | Application Layer Protocol | command-and-control | `validated` | S07 |
| `T1082` | System Information Discovery | discovery | `validated` | S05 |
| `T1098` | Account Manipulation | persistence, privilege-escalation | `validated` | S03 |
| `T1110` | Brute Force | credential-access | `validated` | S01, S09 |
| `T1136` | Create Account | persistence | `validated` | S03 |
| `T1543` | Create or Modify System Process | persistence, privilege-escalation | `validated` | S10 |
| `T1548` | Abuse Elevation Control Mechanism | privilege-escalation, defense-evasion | `validated` | S08 |

## 5. Metric Limitations & Methodological Caveats

- Small controlled sample size (n=10 primary scenarios): single misses shift Recall by 10 percentage points.
- Author-bias caveat: rules validated only against author-written simulations overestimate real-world recall; held-out variants are required to test generalization.
- True Negatives (TN) and overall Accuracy are intentionally omitted: on continuous SIEM event streams, benign background events are unbounded and inflate Accuracy toward 99.99% even when Recall is poor.
- False-positive counts reflect controlled benign twins and idle lab baselines, not enterprise workstation diversity.
