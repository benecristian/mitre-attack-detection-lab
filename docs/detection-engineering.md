# Detection Engineering Architecture & Rule Design

This document explains how adversary behaviours from our 10 controlled lab scenarios ([scenarios.md](scenarios.md)) are translated into portable **Sigma** detection rules, mapped to **MITRE ATT&CK**, compiled into native **Wazuh 4.14.11** XML rules, and verified live against both benign twins and controlled simulations.

---

## 1. Detection Engineering Principles in This Lab

1. **Telemetry-First Authoring:** Every rule was written directly from the decoded fields observed in Phase 3 golden Wazuh archive captures ([`tests/fixtures/phase3_samples/`](../tests/fixtures/phase3_samples/)) rather than copied from public rule repositories.
2. **Strict Lab Marker Ban:** No Sigma rule or Wazuh XML rule is permitted to match on lab-specific artifacts (`detlab`, `s01`–`s10`, `probe`, `noop`, `fakeuser`, or custom `audit.key` names). Enforced automatically by [`scripts/Deploy-DetectionRules.ps1`](../scripts/Deploy-DetectionRules.ps1) so detections reflect genuine adversary mechanics and can be tested honestly against unseen variants in Phase 6.
3. **Zero Benign-Twin Alerting:** Every rule is paired with a realistic benign twin (e.g., single typo login, standard unencoded PowerShell command, non-privileged account creation, read-only `visudo -c`). Thresholds and behavioural filters are tuned so benign twins produce zero custom alerts.

---

## 2. The Four Detection Paradigms (With Lab Examples)

Modern SOC detection engineering combines four complementary paradigms. Relying on only one leaves blind spots or floods analysts with noise.

| Paradigm | What It Inspects | Strengths | Weaknesses | Lab Rules |
|---|---|---|---|---|
| **Signature-Based** | Exact static artifact, path, SID, hash, or syscall target | High precision, low compute cost, fast triage | Brittle to trivial renaming or alternate paths | `S08` (`100108`), `S03` base (`S-1-5-32-544`) |
| **Behaviour-Based** | Suspicious combinations of process traits, flags, paths, or structural anomalies | Survives payload/filename changes; captures TTP intent | Requires careful filtering against legitimate admin tools | `S02` (`100102`), `S04` (`100104`), `S07` (`100107`), `S10` (`100110`) |
| **Threshold-Based** | Event volume (`event_count`) of a single event class over a sliding time window | Separates automated attacks from isolated human typos | Evadable by "low-and-slow" pacing below window limits | `S01` (`100101`) |
| **Correlation-Based** | Relationships across *multiple distinct values* (`value_count`) or *ordered multi-stage events* (`temporal_ordered`) linked by a shared entity | High-fidelity detection of multi-step chains and lateral/recon bursts | Stateful memory cost; sensitive to clock skew and log ingestion delays | `S03` (`100103`), `S05` (`100105`), `S06` (`100106`), `S09` (`100109`) |

### 2.1 Signature-Based Example — `S08` Linux Sudoers Write (`100108`, `T1548`)

In [`lnx_auditd_sudoers_modification.yml`](../detection-rules/sigma/privilege_escalation/lnx_auditd_sudoers_modification.yml), any successful kernel `SYSCALL` modifying `/etc/sudoers` or `/etc/sudoers.d/*` is inherently high-signal:

```yaml
detection:
    selection:
        type: 'SYSCALL'
        success: 'yes'
        name|startswith:
            - '/etc/sudoers'
    condition: selection
```

**Line-by-line rationale:**
- `type: 'SYSCALL'` + `success: 'yes'` restricts matches to completed kernel system calls (filtering out failed attempts or daemon status logs).
- `name|startswith: '/etc/sudoers'` matches both `/etc/sudoers` and drop-in files under `/etc/sudoers.d/` without relying on the lab's custom `audit.key` label (`detlab_sudoers`).
- Read-only verification (`sudo visudo -c`, `S08/benign.sh`) generates no write/attribute syscall (`-p wa`), yielding zero false positives.

### 2.2 Behaviour-Based Example — `S02` Hidden + Encoded PowerShell (`100102`, `T1059`)

In [`win_powershell_hidden_encoded_command.yml`](../detection-rules/sigma/execution/win_powershell_hidden_encoded_command.yml), neither `powershell.exe` nor `-EncodedCommand` alone is rare enough on managed workstations (even our own automation harness uses `-EncodedCommand` visibly). Combining **process identity** (`Image` OR `OriginalFileName` to survive binary renaming) with **both** window-concealment and Base64-encoding flags isolates suspicious execution behaviour:

```yaml
detection:
    selection_img:
        - Image|endswith: ['\powershell.exe', '\pwsh.exe']
        - OriginalFileName: ['PowerShell.EXE', 'pwsh.dll']
    selection_hidden:
        CommandLine|contains: ['-WindowStyle Hidden', '-WindowStyle hid', '-w Hidden', '-w hid', '/w Hidden']
    selection_encoded:
        CommandLine|contains: [' -EncodedCommand ', ' -enc ', ' -enco ', ' -e ', ' /EncodedCommand ', ' /enc ']
    condition: selection_img and selection_hidden and selection_encoded
```

### 2.3 Threshold-Based Example — `S01` Repeated SSH Failures (`100101`, `T1110`)

In [`lnx_sshd_repeated_auth_failures.yml`](../detection-rules/sigma/credential_access/lnx_sshd_repeated_auth_failures.yml), a multi-document Sigma rule pairs a low-severity base rule (`lnx_sshd_single_auth_failure`) with an `event_count` correlation rule:

```yaml
correlation:
    type: event_count
    rules:
        - lnx_sshd_single_auth_failure
    group-by:
        - SourceIp
    timespan: 2m
    condition:
        gte: 5
```

A single mistyped SSH login (`S01/benign.sh`) matches only the `level="2"` Wazuh feeder rule (`100111`), remaining below `<log_alert_level>3</log_alert_level>`. Once 5 failures arrive from the same `srcip` within 120 seconds, rule `100101` fires at `level="10"`.

### 2.4 Correlation-Based Examples — `S03` Temporal Chain (`100103`) & `S05` Value-Count Burst (`100105`)

- **Ordered Cross-Event Correlation (`S03`, [`win_local_account_created_and_elevated.yml`](../detection-rules/sigma/persistence/win_local_account_created_and_elevated.yml)):** Uses Sigma `type: temporal_ordered` to chain Event `4720` (local account creation) followed within 5 minutes by Event `4732` targeting the built-in local Administrators SID (`S-1-5-32-544`), grouped by `SubjectUserName`. Creating a non-privileged local user (`S03/benign.ps1`) triggers only `4720` and never fires `100103`.
- **Distinct-Value Cardinality Correlation (`S05`, [`win_rapid_discovery_process_chain.yml`](../detection-rules/sigma/discovery/win_rapid_discovery_process_chain.yml)):** Uses Sigma `type: value_count` (`field: Image`, `gte: 4`, `group-by: ParentProcessGuid`, `timespan: 1m`). Running a single `hostname.exe` (`S05/benign.ps1`) — or even running `hostname.exe` repeatedly — does not trigger; spawning 4 *distinct* reconnaissance utilities under one parent process does. The same `value_count` pattern powers `S06` (`DestPort` >= 6 per `SourceAddress`) and `S09` (`TargetUserName` >= 4 per `IpAddress`).

---

## 3. Complete Rule Catalogue & Sigma-to-Wazuh Mapping

The machine-readable mapping lives in [`detection-rules/mappings/sigma-to-wazuh.yaml`](../detection-rules/mappings/sigma-to-wazuh.yaml); all Wazuh XML rules live in [`detection-rules/wazuh/100100-custom-detections.xml`](../detection-rules/wazuh/100100-custom-detections.xml).

| Scenario | Sigma Rule | Paradigm | Wazuh Rule (Helpers) | Level | MITRE ATT&CK |
|---|---|---|---|---|---|
| `S01` | [`lnx_sshd_repeated_auth_failures.yml`](../detection-rules/sigma/credential_access/lnx_sshd_repeated_auth_failures.yml) | Threshold (`event_count`) | `100101` (`100111`) | `10` | `T1110` |
| `S02` | [`win_powershell_hidden_encoded_command.yml`](../detection-rules/sigma/execution/win_powershell_hidden_encoded_command.yml) | Behaviour | `100102` (`100112`, `100113`) | `10` | `T1059` |
| `S03` | [`win_local_account_created_and_elevated.yml`](../detection-rules/sigma/persistence/win_local_account_created_and_elevated.yml) | Correlation (`temporal_ordered`) | `100103` | `12` | `T1136`, `T1098` |
| `S04` | [`win_scheduled_task_user_writable_path.yml`](../detection-rules/sigma/persistence/win_scheduled_task_user_writable_path.yml) | Behaviour | `100104` | `10` | `T1053` |
| `S05` | [`win_rapid_discovery_process_chain.yml`](../detection-rules/sigma/discovery/win_rapid_discovery_process_chain.yml) | Correlation (`value_count`) | `100105` (`100115`) | `10` | `T1082` |
| `S06` | [`win_wfp_multiport_inbound_drop_scan.yml`](../detection-rules/sigma/discovery/win_wfp_multiport_inbound_drop_scan.yml) | Correlation (`value_count`) | `100106` (`100116`) | `8` | `T1046` |
| `S07` | [`win_dns_high_length_subdomain_query.yml`](../detection-rules/sigma/command_and_control/win_dns_high_length_subdomain_query.yml) | Behaviour (regex + filter) | `100107` | `8` | `T1071` |
| `S08` | [`lnx_auditd_sudoers_modification.yml`](../detection-rules/sigma/privilege_escalation/lnx_auditd_sudoers_modification.yml) | Signature | `100108` | `12` | `T1548` |
| `S09` | [`win_multiple_account_failed_logon_spray.yml`](../detection-rules/sigma/credential_access/win_multiple_account_failed_logon_spray.yml) | Correlation (`value_count`) | `100109` (`100119`) | `10` | `T1110` |
| `S10` | [`win_service_installed_user_writable_path.yml`](../detection-rules/sigma/persistence/win_service_installed_user_writable_path.yml) | Behaviour | `100110` | `10` | `T1543` |

---

## 4. Empirical Wazuh 4.14.11 Translation Nuances

Translating portable Sigma rules into production Wazuh XML revealed five engine-specific behaviours verified empirically against Wazuh `4.14.11`:

1. **Built-In Sibling Rule Shadowing:** Wazuh evaluates child rules in tree order and stops at the deepest matching branch. Built-in Sysmon rules (`92057`, `92080`) inherit from `61603` (`sysmon_event1`) and assign group `sysmon_eid1_detections`, while built-in `60154` inherits from `60144` (`4732` on `S-1-5-32-544`). Writing custom rules against `<if_sid>61603</if_sid>` or `<if_sid>60144</if_sid>` causes silent shadowing. Using `<if_group>sysmon_event1|sysmon_eid1_detections</if_group>` (for `S02`/`S05`) and `<if_sid>60154</if_sid>` + `<field name="win.system.eventID">^4732$</field>` (for `S03`, preventing `4733` group-removal matches) eliminates shadowing cleanly.
2. **Windows EventChannel Backslash Escaping:** Wazuh's `windows_eventchannel` decoder double-escapes backslashes in decoded JSON strings (e.g., `C:\\Users\\Public\\...`). PCRE2 expressions use `\\+` to match both single-backslash raw strings and EventChannel-escaped paths reliably.
3. **Stateful Correlation Cache & `level="2"` Feeders:** `wazuh-analysisd` does not retain `level="0"` events in its `<if_matched_sid>` frequency cache. Feeder rules (`100111`, `100115`, `100116`, `100119`) therefore use `level="2"` — retained in stateful correlation memory while remaining strictly below `<log_alert_level>3</log_alert_level>` so isolated benign events never generate alert noise.
4. **Exact `frequency` & `<different_field>` Semantics:** Unlike legacy OSSEC (`frequency + 2`), Wazuh `4.14.11` triggers `frequency="N"` on the exact `N`-th event (confirmed via `wazuh-logtest` on `S01` and live standalone testing on `S03`). Combining `<same_field>` with `<different_field>` implements Sigma `value_count` cardinality directly in `wazuh-analysisd` (`S05`, `S06`, `S09`).
5. **Sigma ATT&CK Tag Format (`pySigma 2.4.0`):** Multi-word ATT&CK tactic tags in Sigma require hyphens rather than underscores (`attack.credential-access`, `attack.privilege-escalation`, `attack.command-and-control`), validated strictly by `sigma check`.

---

## 5. Validation Workflow & Verified Phase 4 Results

### 5.1 Automated Validation Pipeline

```powershell
# 1. Validate Sigma schema (0 errors / 0 issues), marker ban, XML syntax,
#    wazuh-analysisd -t, deploy rules, and reload Wazuh Manager:
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Deploy-DetectionRules.ps1

# 2. Run live Phase A (all 10 benign twins -> 0 FPs) and Phase B (all 10 simulations -> 10/10 alerts):
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Verify-Phase4.ps1
```

### 5.2 Measured Phase 4 Verification Output

Executed live on `2026-12-10` against `detlab-wazuh` (`192.168.56.110`) and `detlab-win11` (`192.168.56.120`):

- **Static Validation:** `sigma check detection-rules\sigma` -> **0 errors, 0 condition errors, 0 issues** (`sigma-cli 4.1.2` / `pySigma 2.4.0`); marker-ban check clean across all 11 rule files; `/var/ossec/bin/wazuh-analysisd -t` exit code `0`.
- **Phase A (Benign Twin Sweep):** All 10 benign twins executed on a clean correlation state -> **`0` false-positive alerts** in custom rule range `100101–100199`.
- **Phase B (Simulation Sweep):** **`10/10`** expected custom rules (`100101–100110`) fired in `wazuh-alerts-*` with exact expected `rule.mitre.id` mappings; verified alert JSON samples archived in [`tests/fixtures/phase4_alerts/`](../tests/fixtures/phase4_alerts/).
- **Standalone Correlation Check (`S03`):** Verified `100103` independently after a full `wazuh-control restart` (empty correlation cache) with `-SkipBenign` to confirm a single `4720` followed by `4732` triggers `100103` without relying on prior benign events.

> **Scope note:** Passing all 10 author-written scenarios with `0` benign-twin false positives confirms functional rule correctness, not real-world generalization. Held-out attack variants, idle background noise measurement, and formal precision/recall/F1 evaluation are conducted in Phase 6 after freezing Phase 4 rules.

---

## 6. Authoritative References

- SigmaHQ, *Sigma Generic Signature Format & Correlation Specification*: https://sigmahq.io/docs/
- MITRE Corporation, *MITRE ATT&CK Enterprise Matrix*: https://attack.mitre.org/
- Wazuh Documentation, *Rules Syntax and Custom Ruleset (`v4.14`)*: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
- Microsoft Learn, *Windows Security Auditing Events (`4625`, `4697`, `4698`, `4720`, `4732`, `5152`)*: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/basic-security-audit-policies
- Microsoft Sysinternals, *Sysmon Documentation*: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
