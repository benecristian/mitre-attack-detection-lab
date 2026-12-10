# Research Perspective & Academic Analysis

Beyond engineering a reproducible SOC laboratory, this project investigates foundational scientific questions in **detection engineering** — specifically how well static, behavioural, threshold, and correlation rules translate adversary TTPs (Tactics, Techniques, and Procedures) into reliable security alerts.

---

## 1. Effectiveness of Behaviour-Based Detection

In David Bianco's *Pyramid of Pain*, adversary indicators form a hierarchy from trivial-to-change artifacts (file hashes, IP addresses, domain names) up to **Tools** and **TTPs** [6]. Our empirical Phase 6 evaluation (`run-20261210-143242Z`) provided direct experimental support for anchoring detections near OS-level behavioural invariants rather than userland tool invocations:

- **Tool-Agnostic OS Auditing Generalized (`3/3` TP on tool-substitution variants):**
  - `V04` replaced `schtasks.exe` with PowerShell's CIM/WMI cmdlet `Register-ScheduledTask` and shifted the target path from `C:\Users\Public\` to `C:\ProgramData\`. Rule `100104` (inspecting Windows Security Event `4698` `TaskContent`) detected it immediately (`TP`).
  - `V08` replaced `/usr/bin/install` with `/usr/bin/tee` writing to `/etc/sudoers.d/`. Rule `100108` (inspecting Linux kernel `auditd` `SYSCALL` on `/etc/sudoers*`) detected it identically (`TP`).
  - `V10` replaced `sc.exe create` with PowerShell's `New-Service` cmdlet pointing to `C:\Windows\Temp\`. Rule `100110` (inspecting Windows Security Event `4697` `ServiceFileName`) detected it cleanly (`TP`).

In all three cases, observing the **privileged OS state transition** (Task Scheduler service registration, Service Control Manager installation, kernel VFS write syscall) proved invariant to which userland binary the operator chose.

---

## 2. Limitations of Static Detection Rules

Conversely, Phase 6 exposed two concrete static-rule blind spots while proving via `<logall_json>yes</logall_json>` that **100% of raw telemetry was collected (`Stage C = PASS`)**:

1. **CLI Syntax & Flag-Abbreviation Brittleness (`V02` — Stage M Miss):** Windows PowerShell accepts unambiguous unique prefixes for every command-line parameter (`-win h -ec` is parsed identically to `-WindowStyle Hidden -EncodedCommand`). Our frozen Phase 4 rule (`100102`) enumerated common spellings (`-WindowStyle Hidden`, `-w hid`, `-enc`, `-e`), missing `-win h -ec`. Static string enumerations cannot exhaustively track interpreter parsing quirks (e.g., caret insertion in `cmd.exe`, mixed `/` and `-` switches, Unicode homoglyphs, or environment-variable expansion).
2. **Fixed Parametric Threshold Boundaries (`V07` — Stage M Miss):** Rule `100107` matched DNS labels matching `^[A-Za-z0-9_-]{32,}\.`. Reducing the encoded hex chunk size from `40` characters (`S07`) to `24` characters (`V07`) evaded detection without meaningfully degrading covert channel throughput. Any fixed scalar cutoff (length `>= 32`, `frequency >= 5` in `120s`, `value_count >= 4` in `60s`) introduces a sharp cliff vulnerable to **low-and-slow pacing** or **chunk-size tuning**.

These two false negatives reduced combined Recall from `100.0%` (primary author-written suite) to `86.7%` (`60.0%` on held-out variants), empirically quantifying both **static brittleness** and **author evaluation bias**.

---

## 3. False-Positive Reduction Engineering

A detection rule with high Recall but high False-Positive Rate (FPR) fails operationally because alert fatigue causes SOC analysts to ignore genuine incidents. Our lab applied four systematic false-positive controls:

1. **Tiered Stateful Feeders (`level="2"` below `log_alert_level=3`):** Single SSH failures (`100111`), single discovery commands (`100115`), single WFP drops (`100116`), and single failed Type-3 logons (`100119`) are retained in `wazuh-analysisd`'s correlation cache without generating SOC alerts.
2. **Distinct-Value Cardinality (`value_count` / `<different_field>`):** Distinguishing *diverse* behaviour (4 distinct discovery binaries in `100105`, 6 distinct destination ports in `100106`, 4 distinct targeted accounts in `100109`) from *repetitive* benign noise (e.g., a monitoring script polling `hostname.exe` or retrying one expired service account) prevents volume spikes on a single entity from alerting.
3. **Domain-Specific Exclusions:** Excluding `._domainkey.`, `.in-addr.arpa`, and `.ip6.arpa` in `100107` eliminates known benign high-length DNS selectors before they reach analysts.
4. **Benign-Twin & Idle Baseline Regression Testing:** Pairing every attack simulation with a realistic benign twin and a `120s` untouched baseline (`88` archived events, `0` custom FPs) turns false-positive avoidance into an automated regression gate rather than guesswork.

---

## 4. Detection Coverage: Mapped vs. Validated vs. Resilient

Security teams frequently display MITRE ATT&CK heatmaps shaded green wherever a single rule carries an `attack.tXXXX` tag. Our lab demonstrates why **coverage must be stratified into at least three tiers**:

| Coverage Tier | Definition | Lab Example (`T1059` / `T1071`) |
|---|---|---|
| **1. Mapped Coverage** | A rule exists and declares an ATT&CK technique tag. | `10/10` techniques mapped in Sigma & Wazuh. |
| **2. Empirically Validated Coverage** | End-to-end live telemetry & alert verification passed Stages `G -> C -> M -> A -> T`. | `10/10` techniques validated on primary scenarios (`attack-navigator-layer.json`). |
| **3. Variant-Resilient Coverage** | Frozen detections continue firing under realistic tool substitutions, parameter obfuscation, or pacing shifts. | `V04`, `V08`, `V10` passed (`T1053`, `T1548`, `T1543`); `V02` (`T1059`) and `V07` (`T1071`) failed Stage `M`. |

A green cell on a standard ATT&CK Navigator layer only proves Tier 1 or Tier 2 — never Tier 3. Furthermore, parent techniques such as `T1059` (*Command and Scripting Interpreter*) encompass numerous sub-techniques (PowerShell, `cmd.exe`, Python, VBScript, Unix shells) whose telemetry sources differ fundamentally [1].

---

## 5. SIEM Alerts vs. Actual Malicious Behaviour

A SIEM alert is **not** proof of compromise; it is a probabilistic hypothesis that an observed sequence of OS events departs from expected baseline behaviour. Every high-severity rule in this lab has legitimate administrative twins in real enterprises:

- Creating a local administrator (`100103`, `T1136`/`T1098`) occurs legitimately during workstation imaging and emergency break-glass provisioning.
- Registering a scheduled task under `AppData` (`100104`, `T1053`) occurs legitimately in consumer/browser per-user updaters.
- Running `whoami`, `hostname`, `ipconfig`, and `net` rapidly (`100105`, `T1082`) occurs legitimately inside helpdesk diagnostic scripts.
- Editing `/etc/sudoers.d/` (`100108`, `T1548`) occurs legitimately during Ansible/Puppet configuration runs.

Bridging the gap from **alert** to **confirmed malicious incident** requires contextual enrichment (asset role, change-management ticket correlation, parent process lineage, user peer-group baselines, and cross-host lateral correlation) — precisely what our SOC investigation reports ([`reports/incidents/`](../reports/incidents/)) model.

---

## 6. Challenges in Mapping Telemetry to MITRE ATT&CK

MITRE ATT&CK models **adversary intent and operational objectives**, whereas OS logs record **low-level technical mechanisms** [1, 2]. Bridging those two layers surfaces four recurring challenges observed directly in this project:

1. **Intent-to-Mechanism Gap:** Windows Event `4720` records that an account was created — not whether the actor intended Persistence (`T1136`), Defense Evasion, or authorized IT onboarding.
2. **Many-to-Many Technique/Tactic Overlap:** Several techniques span multiple tactics (e.g., `T1053` spans Execution, Persistence, and Privilege Escalation; `T1548` spans Privilege Escalation and Defense Evasion). Static rule tags cannot disambiguate tactic context without surrounding kill-chain events.
3. **Telemetry Granularity vs. Sub-Technique Precision:** Mapping at parent technique level (`T1110`, `T1059`) preserves accuracy when logs lack distinguishing context, whereas overly aggressive sub-technique tagging (e.g., labelling `S01` strictly as `T1110.001` Password Guessing vs. `T1110.003` Password Spraying) can misclassify real attacks if username diversity is not inspected.
4. **Taxonomy Drift Across Tooling Ecosystems:** During Phase 4 validation, `pySigma 2.4.0` rejected `attack.defense-evasion` while accepting `attack.stealth` / `attack.defense-impairment` (reflecting ATT&CK taxonomy updates) whereas Wazuh `4.14.11`'s embedded MITRE database still maps `T1548` to `Privilege Escalation` and `Defense Evasion`. Maintaining synchronized ATT&CK versions across Sigma linters, SIEM engines, and Navigator layers is an ongoing engineering challenge.

---

## 7. Proposed Master's Thesis Research Questions

The architecture, five-stage pipeline (`G/C/M/A/T`), offline Sigma evaluator, and held-out variant framework built in this project can be expanded directly into a Master's thesis along any of the following four research questions:

### RQ1 — Measuring Variant Resilience of Portable Sigma Rules Across SIEM Backends
> *To what extent do semantic translation gaps between portable Sigma correlation specifications (`event_count`, `value_count`, `temporal_ordered`) and native SIEM rule engines (Wazuh, OpenSearch Security Analytics, Elastic EQL) degrade Recall under adversarial tool substitution and CLI obfuscation?*

- **Experimental Design:** Build a benchmark corpus of primary ATT&CK procedures paired with systematically mutated variants (flag abbreviations, LOLBin substitution, encoding wrappers, pacing delays). Compile identical Sigma rules to multiple SIEM backends and compare Stage `M` differential pass rates and false-positive drift against multi-week enterprise-like synthetic workloads.

### RQ2 — Hybrid Static-Behavioural and Statistical Anomaly Detection for Evasive DNS & CLI Telemetry
> *Can lightweight, interpretable statistical features (e.g., Shannon entropy, character-bigram perplexity, inter-arrival periodicity for DNS `T1071`; AST token normalization for PowerShell `4104` `T1059`) recover the held-out Recall lost by static Sigma regexes (such as `V02` and `V07`) while keeping false-positive rates below `0.1%` on realistic workstation baselines?*

- **Experimental Design:** Augment the Phase 4 static baseline with an explainable feature-scoring stage inside `detlab`, evaluate precision-recall trade-offs across varying chunk lengths (`12–63` chars) and obfuscated PowerShell corpora, and quantify compute overhead on resource-constrained SIEM nodes.

### RQ3 — Automated Continuous Detection Validation and Regression Drift Detection
> *How can a five-stage pipeline (`G/C/M/A/T`) combined with immutable ruleset fingerprinting and automated benign-twin execution detect silent visibility regressions (telemetry schema changes, Windows updates, audit-policy drift) before adversary coverage degrades in production SOCs?*

- **Experimental Design:** Introduce controlled telemetry faults (Sysmon schema upgrades, disabled audit subcategories, Wazuh decoder changes, built-in rule shadowing) into a CI-driven ephemeral lab and measure mean-time-to-detect (MTTD) of broken detections vs. traditional unit-test-only detection pipelines.

### RQ4 — Quantifying Context-Aware Alert Deduplication and Cross-Event Entity Graphs for SOC Triage
> *Does enriching single-host SIEM alerts with short-horizon entity graphs (linking `ProcessGuid`, `LogonId`, `SubjectUserSid`, and Linux `auid` across `[-15m, +15m]`) measurably reduce analyst triage volume and false-positive escalations compared to standalone threshold and signature rules?*

- **Experimental Design:** Replay mixed benign-enterprise and red-team multi-stage attack chains through Wazuh + a Python graph correlator extending `detlab`, measuring alert compression ratio, attack-chain reconstruction completeness, and triage precision.

---

## 8. Authoritative References

1. MITRE Corporation, *MITRE ATT&CK Enterprise Matrix*, https://attack.mitre.org/
2. B. E. Strom, A. Applebaum, D. P. Miller, K. C. Nickels, A. G. Pennington, and C. B. Thomas, *MITRE ATT&CK: Design and Philosophy*, MITRE Technical Paper, March 2020, https://attack.mitre.org/docs/ATTACK_Design_and_Philosophy_March_2020.pdf
3. SigmaHQ, *Sigma Generic Signature Format & Correlation Specification*, https://sigmahq.io/docs/
4. Wazuh Documentation, *Wazuh Ruleset XML Syntax & Log Analysis Engine (`v4.14`)*, https://documentation.wazuh.com/current/user-manual/ruleset/
5. Microsoft Learn, *Sysmon (System Monitor)* & *Windows Security Auditing Events*, https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon and https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/basic-security-audit-policies
6. D. Bianco, *The Pyramid of Pain*, Enterprise Detection & Response, 2013, https://detect-respond.blogspot.com/2013/03/the-pyramid-of-pain.html
7. K. Kent and M. Souppaya, *Guide to Computer Security Log Management (NIST Special Publication 800-92)*, National Institute of Standards and Technology, 2006, https://csrc.nist.gov/publications/detail/sp/800-92/final
