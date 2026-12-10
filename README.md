# MITRE ATT&CK-Based Detection Engineering Lab

[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![Wazuh 4.14.11](https://img.shields.io/badge/SIEM-Wazuh%204.14.11-00A9E0)](infrastructure/wazuh/docker-compose.yml)
[![Sigma](https://img.shields.io/badge/Rules-Sigma%20%2B%20Wazuh%20XML-1b5e20)](detection-rules/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

An end-to-end, reproducible **detection engineering laboratory** demonstrating how real adversary behaviours are translated into portable **Sigma** rules, native **Wazuh 4.14.11** detections, automated **Python** validation and **MITRE ATT&CK** mapping, empirical **Precision / Recall / F1** measurements against unseen held-out variants, and professional **SOC incident investigation reports** — engineered to run cleanly on a single 16 GB laptop without modifying host security settings or enabling Hyper-V/WSL2.

---

## Table of Contents

1. [Project Objectives](#1-project-objectives)
2. [Architecture](#2-architecture)
3. [Technology Stack](#3-technology-stack)
4. [Installation & Reproduction](#4-installation--reproduction)
5. [Live CLI & Validation Demonstration](#5-live-cli--validation-demonstration)
6. [Detection Scenarios & Held-Out Variants](#6-detection-scenarios--held-out-variants)
7. [MITRE ATT&CK Coverage](#7-mitre-attck-coverage)
8. [Empirical Evaluation Results](#8-empirical-evaluation-results)
9. [SOC Incident Investigation Reports](#9-soc-incident-investigation-reports)
10. [Visual Evidence & Screenshots](#10-visual-evidence--screenshots)
11. [Limitations & Academic Research Value](#11-limitations--academic-research-value)
12. [Future Improvements](#12-future-improvements)
13. [Repository Structure](#13-repository-structure)

---

## 1. Project Objectives

This lab implements the complete detection engineering lifecycle end to end:

1. **Controlled Telemetry Generation:** Execute 10 harmless, host-guarded attack simulations (`S01`–`S10`), 10 realistic benign twins, 5 unseen held-out variants (`V02`, `V04`, `V07`, `V08`, `V10`), and automated rollback scripts inside an isolated VirtualBox subnet (`192.168.56.0/24`).
2. **High-Signal Endpoint Telemetry:** Collect Windows **Sysmon v15** (schema `4.90`), **Windows Advanced Audit Policy**, **PowerShell `4104`**, **Windows Defender Firewall WFP drops**, and Linux **`sshd` (`journald`) + `auditd`** logs, archived raw via `<logall_json>yes</logall_json>`.
3. **Original Detection Engineering:** Author 10 original Sigma rules (spanning **Signature**, **Behaviour**, **Threshold**, and **Correlation** paradigms) plus mapped Wazuh XML rules (`100101`–`100119`) under a strict **lab marker-ban policy** (`detlab`, `s01`–`s10`, `probe`, `noop`, `fakeuser` are forbidden in all rule files).
4. **Automated Python Workflow (`detlab`):** Normalize raw Wazuh telemetry, validate Sigma metadata & Wazuh mappings, evaluate Sigma rules and correlations offline, query live OpenSearch (`readall` RBAC + CA TLS), compute metrics, export **MITRE ATT&CK Navigator v4.5** layers, and draft Markdown reports.
5. **Honest Empirical Measurement:** Freeze Phase 4 rules, execute a 5-stage (`G / C / M / A / T`) evaluation across a `120s` idle baseline, benign twins, primary scenarios, and unseen held-out variants, reporting real measured Precision, Recall, F1-score, and genuine Stage-M evasion misses.
6. **SOC Triage & Academic Rigor:** Produce 4 forensic SOC incident reports from real captured alerts and analyze static-rule blind spots, false-positive engineering, ATT&CK mapping challenges, and 4 Master's thesis research questions.

---

## 2. Architecture

Full component rationale, resource footprints, and VirtualBox-over-Docker-Desktop ADR live in [docs/architecture.md](docs/architecture.md) and [ADR-001](docs/adr/001-virtualbox-over-docker-desktop.md) (standalone diagram source: [architecture/diagrams/lab-architecture.mmd](architecture/diagrams/lab-architecture.mmd)).

```mermaid
flowchart LR
    subgraph HOST["Laptop Host: Windows 10/11 (192.168.56.1)"]
        PY["detlab Python CLI + pytest + sigma-cli"]
        BR["Analyst Browser (Wazuh Dashboard)"]
    end

    subgraph LAB["VirtualBox Host-Only Network: 192.168.56.0/24"]
        subgraph VM1["VM1: detlab-wazuh — Ubuntu 24.04 (192.168.56.110, 4352 MB RAM)"]
            subgraph DOC["Docker Engine"]
                MGR["wazuh.manager 4.14.11<br/>1514/tcp, 1515/tcp, 55000/tcp<br/>Custom Rules 100101-100119"]
                IDX["wazuh.indexer 4.14.11<br/>OpenSearch :9200 (1 GB heap)<br/>wazuh-archives-* + wazuh-alerts-*"]
                DSH["wazuh.dashboard 4.14.11<br/>HTTPS :443"]
            end
            LAGT["wazuh-agent 4.14.11<br/>(detlab-linux-endpoint)"]
            LSRC["sshd (journald) + auditd"]
        end

        subgraph VM2["VM2: detlab-win11 — Windows 11 Eval (192.168.56.120, 3328 MB RAM)"]
            SIM["Safe Probes + Benign Twins + Cleanup"]
            SYS["Sysmon v15 (Schema 4.90)"]
            AUD["Advanced Audit Policy + PowerShell 4104"]
            WFP["Windows Defender Firewall (WFP Drops)"]
            WAGT["wazuh-agent 4.14.11<br/>(detlab-win11)"]
        end
    end

    NAT["VirtualBox NAT (Setup Only; Disconnected on Windows)"]

    SIM --> SYS --> WAGT
    SIM --> AUD --> WAGT
    WFP --> AUD
    LSRC --> LAGT
    WAGT -- "1514/tcp AES" --> MGR
    LAGT -- "1514/tcp AES" --> MGR
    MGR -- "Filebeat TLS" --> IDX
    DSH --> IDX
    BR -- "443/tcp HTTPS" --> DSH
    PY -- "55000/tcp JWT API" --> MGR
    PY -- "9200/tcp readall + CA" --> IDX
    VM1 -.-> NAT
    VM2 -. "cable off" .-> NAT
```

### Security & Personal-Laptop Hygiene Controls

- **Zero host intrusion:** No Docker Desktop, WSL2, or Hyper-V (`HypervisorPresent: False`), no host admin privileges required, no changes to host Windows Defender, firewall, or `~/.ssh`.
- **Network isolation:** All Wazuh ports (`443`, `1514`, `1515`, `9200`, `55000`) bind strictly to `192.168.56.110`; `detlab-win11` NAT cable is disconnected (`cableconnected1="off"`) after provisioning.
- **Secrets outside Git:** Generated passwords, Ed25519 SSH keys, and `root-ca.pem` live exclusively under `%USERPROFILE%\.detlab\`. See [SECURITY.md](SECURITY.md).

---

## 3. Technology Stack

| Layer | Technology | Role |
|---|---|---|
| Virtualization | VirtualBox 7.2 (`VBoxManage`) | Isolated 2-VM lab (`detlab-wazuh` 4.35 GB + `detlab-win11` 3.33 GB RAM) with `clean-baseline` snapshots |
| SIEM / Indexer | Wazuh `4.14.11` (Docker Compose) | Centralized analysis (`wazuh-analysisd`), raw archiving (`wazuh-archives-*`), alerting (`wazuh-alerts-*`), Dashboard |
| Windows Telemetry | Sysmon v15 (`4.90`), Security Audit Policy, PowerShell `4104`, WFP | Process creation, DNS, account/group/task/service auditing, firewall packet drops |
| Linux Telemetry | `auditd`, `sshd` (`journald`), Wazuh Linux Agent | Kernel VFS syscall watches (`/etc/sudoers*`) and SSH authentication telemetry |
| Portable Detections | Sigma (`sigma-cli 4.1.2` / `pySigma 2.4.0`) | Vendor-neutral base and correlation rules (`event_count`, `value_count`, `temporal_ordered`) |
| Automation & Testing | Python `3.12` (`detlab`), `PyYAML`, `pytest`, `matplotlib` | Normalization, validation, offline Sigma evaluation, ATT&CK Navigator export, metrics & charts |
| CI/CD | GitHub Actions ([ci.yml](.github/workflows/ci.yml)) | Automated `sigma check`, `detlab validate-rules`, and offline `pytest` suite on every push/PR |

---

## 4. Installation & Reproduction

Detailed step-by-step instructions are documented in [docs/installation.md](docs/installation.md) and [docs/troubleshooting.md](docs/troubleshooting.md).

### Quick Start — Offline Validation & Tests (No VMs Required)

Works immediately on any Windows, Linux, or macOS workstation with Python 3.11+:

```powershell
git clone https://github.com/benecristian/mitre-attack-detection-lab.git
cd mitre-attack-detection-lab

py -3.12 -m venv .venv
.\.venv\Scripts\pip install -r requirements-dev.txt
.\.venv\Scripts\pip install -e .

# Validate Sigma syntax, metadata, marker ban, Wazuh XML, and mapping
.\.venv\Scripts\sigma check detection-rules\sigma
.\.venv\Scripts\detlab validate-rules

# Run all 21 offline unit & integration tests (same suite as GitHub Actions CI)
.\.venv\Scripts\pytest -m "not live"
```

### Full Live Lab Deployment (VirtualBox, 16 GB RAM Host)

```powershell
# 1. Provision Ubuntu 24.04 SIEM VM, deploy Wazuh 4.14.11 stack, and configure Linux endpoint
powershell -NoProfile -ExecutionPolicy Bypass -File infrastructure\virtualbox\New-WazuhVM.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File infrastructure\wazuh\Deploy-Wazuh.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File infrastructure\linux\Deploy-LinuxEndpoint.ps1

# 2. Provision Windows 11 Eval VM (unattended), enroll agent, install Sysmon/audit policies, disconnect NAT
powershell -NoProfile -ExecutionPolicy Bypass -File infrastructure\virtualbox\New-WindowsVM.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File infrastructure\windows\Configure-WindowsTelemetry.ps1

# 3. Verify telemetry, deploy custom Wazuh rules, and run live Phase 6 evaluation
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Verify-Phase2.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Deploy-DetectionRules.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Run-Evaluation.ps1 -IdleSeconds 120
```

> **Lifecycle helpers:** Stop/start VMs anytime with `infrastructure\virtualbox\Manage-Lab.ps1 -Action stop|start|status|snapshot`, or tear down the entire lab cleanly with `infrastructure\virtualbox\Remove-Lab.ps1`.

---

## 5. Live CLI & Validation Demonstration

```text
$ .\.venv\Scripts\sigma check detection-rules\sigma
Found 0 errors, 0 condition errors and 0 issues.

$ .\.venv\Scripts\detlab validate-rules
Checked 12 files (16 Sigma docs): 0 error(s), 0 warning(s).

$ .\.venv\Scripts\detlab eval-rule `
    --rule detection-rules\sigma\execution\win_powershell_hidden_encoded_command.yml `
    --events tests\fixtures\phase3_samples\S02.json
Evaluated 1 normalized event(s) against win_powershell_hidden_encoded_command.yml: 1 match(es).
  MATCH id=7a1d5e10-9c41-4a8e-9b11-020202020102 level=high mitre=T1059 events=1

$ .\.venv\Scripts\pytest
======================= 23 passed in 2.38s =======================
```

See [docs/python-tooling.md](docs/python-tooling.md) for all six `detlab` CLI subcommands (`validate-rules`, `eval-rule`, `coverage`, `query-alerts`, `metrics`, `charts`, `incident-draft`).

---

## 6. Detection Scenarios & Held-Out Variants

Full technical rationale and line-by-line rule walkthroughs: [docs/scenarios.md](docs/scenarios.md) and [docs/detection-engineering.md](docs/detection-engineering.md).

### Primary Controlled Scenarios (`S01`–`S10`)

| ID | Behaviour Simulated (Harmless Probe) | Endpoint | Telemetry | Paradigm | Wazuh Rule (Lvl) | MITRE ATT&CK |
|---|---|---|---|---|---|---|
| `S01` | 6 synthetic `sshd` auth failures from single source | `detlab-linux-endpoint` | `journald` (`sshd`) | Threshold (`event_count >= 5`) | `100101` (`10`) | `T1110` |
| `S02` | Hidden-window Base64-encoded PowerShell execution | `detlab-win11` | Sysmon EID `1` + PS `4104` | Behaviour | `100102` (`10`) | `T1059` |
| `S03` | Disabled local account creation -> `Administrators` elevation | `detlab-win11` | Security `4720` -> `4732` | Correlation (`temporal_ordered`) | `100103` (`12`) | `T1136`, `T1098` |
| `S04` | Disabled scheduled task referencing `C:\Users\Public\` | `detlab-win11` | Security `4698` | Behaviour | `100104` (`10`) | `T1053` |
| `S05` | 4 distinct discovery utilities under one `cmd.exe` parent | `detlab-win11` | Sysmon EID `1` | Correlation (`value_count >= 4`) | `100105` (`10`) | `T1082` |
| `S06` | Inbound TCP probes across 8 closed Windows ports | `detlab-win11` | Security `5152` (WFP) | Correlation (`value_count >= 6`) | `100106` (`8`) | `T1046` |
| `S07` | High-length (40-char) `.invalid` DNS subdomain queries | `detlab-win11` | Sysmon EID `22` | Behaviour (regex + filter) | `100107` (`8`) | `T1071` |
| `S08` | Comment-only drop-in write under `/etc/sudoers.d/` | `detlab-linux-endpoint` | Linux `auditd` `SYSCALL` | Signature | `100108` (`12`) | `T1548` |
| `S09` | Failed Type-3 loopback logons across 5 distinct accounts | `detlab-win11` | Security `4625` | Correlation (`value_count >= 4`) | `100109` (`10`) | `T1110` |
| `S10` | Disabled service installed with binary in `C:\Users\Public\` | `detlab-win11` | Security `4697` | Behaviour | `100110` (`10`) | `T1543` |

### Unseen Held-Out Variants Evaluated Against Frozen Rules (`scenarios/variants.yaml`)

| Variant | Parent | Test Axis | Description | Stage C (Telemetry) | Stage M (Frozen Rule) | Outcome |
|---|---|---|---|---|---|---|
| `V02` | `S02` | Evasion boundary | PowerShell abbreviated flags (`-nop -noni -win h -ec`) | `PASS` | `FAIL` | **FN** |
| `V04` | `S04` | Tool substitution | `Register-ScheduledTask` cmdlet -> `C:\ProgramData\` | `PASS` | `PASS` | **TP** |
| `V07` | `S07` | Evasion boundary | 24-char hex `.invalid` DNS label (`< 32`-char regex cutoff) | `PASS` | `FAIL` | **FN** |
| `V08` | `S08` | Tool substitution | `sudo tee` -> `/etc/sudoers.d/` instead of `install` | `PASS` | `PASS` | **TP** |
| `V10` | `S10` | Tool substitution | `New-Service` cmdlet -> `C:\Windows\Temp\` instead of `sc.exe` | `PASS` | `PASS` | **TP** |

---

## 7. MITRE ATT&CK Coverage

All **10 target parent techniques** across **6 Enterprise tactics** are both mapped and empirically validated live (`attack-navigator-layer.json` imports directly into [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)):

![MITRE ATT&CK Coverage and Held-Out Variant Resilience](screenshots/attack-coverage-matrix.png)

- **Navigator Layer Export:** [reports/evaluation/attack-navigator-layer.json](reports/evaluation/attack-navigator-layer.json)
- **Rule Mapping Specification:** [detection-rules/mappings/sigma-to-wazuh.yaml](detection-rules/mappings/sigma-to-wazuh.yaml)

---

## 8. Empirical Evaluation Results

Recorded live in [`datasets/runs/run-20261210-143242Z.json`](datasets/runs/run-20261210-143242Z.json) against frozen Phase 4 rules (Wazuh XML SHA-256 `351d9bba93ee4bbc...`). Full ledger and analysis: [reports/evaluation/evaluation-report.md](reports/evaluation/evaluation-report.md) and [docs/methodology.md](docs/methodology.md).

| Evaluation Suite | Positive Cases | TP | FN | FP | Precision | Recall | F1-Score |
|---|---:|---:|---:|---:|---:|---:|---:|
| Primary Controlled Scenarios (`S01`–`S10`) + Benign Twins (`n=10`) | 10 | 10 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| Held-Out Unseen Variants (`V02`, `V04`, `V07`, `V08`, `V10`) + Benign Twins | 5 | 3 | 2 | 0 | 100.0% | 60.0% | 75.0% |
| **Combined Suite (25 Active Cases)** | **15** | **13** | **2** | **0** | **100.0%** | **86.7%** | **92.9%** |
| **120s Idle Background Noise Baseline** | — | — | — | **0** | *(88 raw archived events: 45 Windows, 40 Linux)* | — | — |

**Key Empirical Finding:** Stage `C` telemetry collection achieved **`100.0%` (`15/15`)** across every primary scenario and unseen variant. OS-auditing behaviour/signature rules (`V04`, `V08`, `V10`) generalized `100%` across tool substitutions, whereas static CLI string matching (`V02`) and fixed DNS length cutoffs (`V07`) failed at Stage `M` — quantifying both static-rule brittleness and author bias honestly.

![Five-Stage Pipeline Pass Rates](screenshots/stage_pipeline_funnel.png)

![Suite Metrics Comparison](screenshots/suite_metrics_comparison.png)

---

## 9. SOC Incident Investigation Reports

Four detailed SOC incident reports constructed strictly from real captured timestamps, Event Record IDs, Process GUIDs, SIDs, SHA-256 hashes, and Linux kernel syscall IDs:

| Incident ID | Scenario / Rule | Severity | MITRE ATT&CK | Key Forensic Artifact |
|---|---|---|---|---|
| [INC-2026-001](reports/incidents/INC-2026-001-local-account-elevation.md) | `S03` / `100103` | Critical (`12`) | `T1136`, `T1098` | `4720` -> `4732` (`S-1-5-32-544`) in `155 ms` inside Logon ID `0x30148a` |
| [INC-2026-002](reports/incidents/INC-2026-002-hidden-encoded-powershell.md) | `S02` / `100102` | High (`10`) | `T1059` | Sysmon EID `1` UTF-16LE Base64 payload + `SHA256`/`IMPHASH` + `V02` hardening lesson |
| [INC-2026-003](reports/incidents/INC-2026-003-linux-sudoers-modification.md) | `S08` / `100108` | Critical (`12`) | `T1548` | Kernel `auditd` `openat`/`fchownat`/`fchmodat` (`257`/`260`/`268`) in `8 ms`, `auid=1000 -> uid=0` |
| [INC-2026-004](reports/incidents/INC-2026-004-windows-discovery-burst.md) | `S05` / `100105` | High (`10`) | `T1082` | 4 distinct discovery binaries (`whoami`, `hostname`, `ipconfig`, `net`) under one `cmd.exe` in `114 ms` |

---

## 10. Visual Evidence & Screenshots

![Verified Live Custom Wazuh Detections Summary](screenshots/wazuh-custom-alerts-summary.png)

See [screenshots/README.md](screenshots/README.md) for the complete visual gallery and Wazuh Dashboard (`https://192.168.56.110`) filter instructions.

---

## 11. Limitations & Academic Research Value

- **Limitations & Threats to Validity ([docs/limitations.md](docs/limitations.md)):** Covers small-$n$ confidence interval width, empirically demonstrated author bias (`100% -> 60%` Recall drop on held-out variants), why True Negatives (`TN`) and Accuracy are omitted on continuous SIEM event streams, single-host noise diversity vs. enterprise fleets, and parent-technique vs. sub-technique granularity.
- **Academic Research Analysis ([docs/research.md](docs/research.md)):** Explores behaviour-based vs. static detection trade-offs, false-positive reduction architecture, Mapped vs. Validated vs. Resilient coverage tiers, SIEM alerts vs. malicious intent, ATT&CK mapping & taxonomy drift, and **4 Master's thesis research questions** backed by authoritative MITRE, SigmaHQ, Wazuh, Microsoft Learn, and NIST SP 800-92 citations.

---

## 12. Future Improvements

1. **Close Phase 6 Evasion Blind Spots (Post-Baseline Rule v2):** Add prefix-aware PowerShell flag matching + PowerShell `4104` AST/API rules (`V02`) and Shannon-entropy + beacon-periodicity DNS scoring (`V07`) inside `detlab`.
2. **Multi-Backend Sigma Compilation:** Benchmark identical Sigma correlation rules compiled to Wazuh XML, OpenSearch Security Analytics, and Elastic EQL to quantify cross-SIEM translation fidelity.
3. **Cross-Field Entity Joins & Deduplication:** Extend `detlab` with an alert-graph enricher linking `4720.targetSid == 4732.memberSid` (`S03`) and collapsing rapid multi-syscall `auditd` bursts (`S08`).
4. **Expanded Realistic Enterprise Noise Baseline:** Replay multi-hour benign administrative workloads (software updates, scheduled inventory scripts, SSH automation) to quantify precision under enterprise-like variance.

---

## 13. Repository Structure

```text
mitre-attack-detection-lab/
├── .github/workflows/ci.yml        # Automated CI: sigma check, detlab validate-rules, pytest
├── architecture/diagrams/          # Standalone Mermaid architecture source
├── datasets/runs/                  # Recorded empirical Phase 6 evaluation ledgers (JSON)
├── detection-rules/
│   ├── mappings/                   # Authoritative Sigma <-> Wazuh <-> ATT&CK mapping YAML
│   ├── sigma/                      # 10 original Sigma detection & correlation rules
│   └── wazuh/                      # 100100-custom-detections.xml (rules 100101-100119)
├── docs/                           # Architecture, install, telemetry, detection, methodology, limitations, research
├── infrastructure/                 # VirtualBox, cloud-init, Wazuh Docker Compose, Linux & Windows telemetry configs
├── reports/
│   ├── evaluation/                 # Phase 6 Markdown report, metrics JSON, ATT&CK Navigator layer, charts
│   └── incidents/                  # 4 detailed SOC incident investigation reports (INC-2026-001..004)
├── scenarios/                      # S01-S10 safe probes, benign twins, cleanup scripts, + 5 held-out variants
├── screenshots/                    # Verified data-driven visual evidence & dashboard capture guide
├── scripts/                        # Deploy-DetectionRules.ps1, Verify-Phase2/3/4.ps1, Run-Evaluation.ps1
├── src/detlab/                     # Modular Python 3.12 package (collectors, parsers, detection, mitre_mapping, reporting, cli)
├── tests/                          # 23 pytest unit, offline integration, and live Wazuh tests + golden fixtures
├── CONTRIBUTING.md                 # Contribution standards & safety guardrails
├── SECURITY.md                     # Scope, rules of engagement & personal laptop hygiene guarantees
├── pyproject.toml                  # Package metadata & pytest configuration
├── requirements.txt                # Minimal runtime dependencies (PyYAML)
├── requirements-dev.txt            # Dev/testing/eval dependencies (.venv only)
└── LICENSE                         # MIT License
```

---

## License & Safety Disclaimer

Released under the [MIT License](LICENSE). All simulations are harmless, defensive telemetry probes strictly scoped to isolated private virtual machines owned by the operator. See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).
