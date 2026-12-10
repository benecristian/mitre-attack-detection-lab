# SOC Incident Investigation Report — INC-2026-001

**Classification:** Simulated Lab Exercise (Controlled Telemetry Validation — `S03`)  
**Status:** Closed — Verified Benign Lab Simulation & Rollback Complete  
**Severity:** Critical (Wazuh Level `12`)  
**Analyst:** Cristian  
**Date (UTC):** `2026-12-10`

---

## 1. Initial Alert

| Field | Value |
|---|---|
| Alert ID | `1796902376.7283662` ([`S03.json`](../../tests/fixtures/phase4_alerts/S03.json)) |
| Alert Timestamp (UTC) | `2026-12-10T11:32:56.860Z` (Event time: `2026-12-10T11:32:48.957Z`) |
| Wazuh Rule | `100103` (Level `12`, `frequency=2`, `timeframe=300s`) |
| Rule Description | Local user account created and member added to local Administrators group within 5 minutes by same actor. |
| Sigma Reference | [`win_local_account_created_and_elevated.yml`](../../detection-rules/sigma/persistence/win_local_account_created_and_elevated.yml) (`7a1d5e10-9c41-4a8e-9b11-030303030103`) |
| Affected Endpoint | `detlab-win11` (`agent.id: 002`, IP `192.168.56.120`, OS: Windows 11 Enterprise LTSC) |
| Telemetry Source | Windows `Security` EventChannel (`EventID 4720` -> `EventID 4732`) |

---

## 2. Relevant Event Timeline (Correlated from `wazuh-archives-*` and `wazuh-alerts-*`)

| Timestamp (UTC) | Event ID | Record ID | Wazuh Rule | Logon ID | Summary |
|---|---:|---:|---|---|---|
| `2026-12-10T11:32:48.802Z` | `4720` | `5099` | `60109` (Lvl 8) | `0x30148a` | Actor `DETLAB-WIN11\detlab` (`S-1-5-21-...-1000`) created local account `detlab_s03_user` (`S-1-5-21-2888294611-541083196-66925966-1009`). |
| `2026-12-10T11:32:48.957Z` | `4732` | `5102` | **`100103` (Lvl 12)** | `0x30148a` | **155 ms later**, same actor and logon session added `memberSid S-1-5-21-2888294611-541083196-66925966-1009` to built-in `Administrators` (`S-1-5-32-544`). Triggered temporal correlation alert. |
| `2026-12-10T11:33:00.335Z` | `4733` | `5128` | `60154` (Lvl 12) | `0x32179a` | Cleanup rollback removed `S-1-5-21-...-1009` from `Administrators` (note: `100103` properly ignored `4733`). |
| `2026-12-10T11:33:00.336Z` | `4726` | `5129` | `60111` (Lvl 8) | `0x32179a` | Cleanup rollback deleted local account `detlab_s03_user`. |

---

## 3. Suspicious Indicators

- **Acting Account / SID:** `DETLAB-WIN11\detlab` (`S-1-5-21-2888294611-541083196-66925966-1000`), Logon Session `0x30148a`
- **Created Account / SID:** `detlab_s03_user` (`S-1-5-21-2888294611-541083196-66925966-1009`)
- **Target Privileged Group:** `Builtin\Administrators` (`S-1-5-32-544`)
- **Elapsed Time Between Provisioning and Elevation:** `155 milliseconds` (indicative of scripted/automated execution rather than interactive GUI administration)

---

## 4. Investigation Procedure

1. **Confirm Correlated Account Creation & Group Modification:** Pivot in `wazuh-archives-*` by `agent.name: "detlab-win11"` and `data.win.eventdata.subjectLogonId: "0x30148a"` over `[11:30:00Z, 11:35:00Z]` to confirm whether the SID created in `4720` (`targetSid`) matches the `memberSid` elevated in `4732`.
2. **Inspect Account Control Flags:** Verify `userAccountControl` flags on Event `4720` (`newUacValue: 0x15` = account disabled + password not required) and check whether any Event `4722` (account enabled) or `4624` (successful logon by `detlab_s03_user`) followed.
3. **Trace Process Lineage:** Correlate `subjectLogonId: "0x30148a"` against Sysmon Event ID `1` (`ProcessCreate`) and PowerShell `4104` to identify the originating binary/script (`New-LocalUser` + `Add-LocalGroupMember`).
4. **Verify Change Authorization & Host State:** Confirm via `Get-LocalUser` and `Get-LocalGroupMember -Group Administrators` that no unauthorized account remains on the endpoint.

---

## 5. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Evidence |
|---|---|---|---|
| Persistence | `T1136` | Create Account | Windows Security Event `4720` creating local account `detlab_s03_user` (`...-1009`). |
| Persistence / Privilege Escalation | `T1098` | Account Manipulation | Windows Security Event `4732` adding `...-1009` to local `Administrators` (`S-1-5-32-544`). |

---

## 6. Analyst Findings

- **True Positive (Controlled Simulation):** Rule `100103` accurately correlated two distinct Windows Security audit events (`4720` followed 155 ms later by `4732` targeting `S-1-5-32-544`) performed by the same acting account (`detlab`) inside a single logon session (`0x30148a`).
- **Safety Verification:** The newly created account carried `Disabled` UAC flags, generated zero logon events (`4624`/`4625`), and was completely removed from `Administrators` (`4733`) and deleted (`4726`) within 12 seconds.
- **False-Positive Check:** Creating a standard non-privileged local user (`S03/benign.ps1`, `4720` only) did not fire `100103`, nor did the subsequent `4733` removal event during cleanup.

---

## 7. Severity Assessment

- **Assigned Severity:** **Critical (`12`)** in a production environment. Immediate creation and elevation of a local administrator account establishes resilient local persistence and full host control, warranting Tier-2/IR immediate triage unless linked to an approved imaging workflow.

---

## 8. Recommended Response (Production Playbook)

1. **Containment:** Isolate the host if the acting account (`subjectUserName`) is not an authorized IT administrator or automated provisioning service principal; terminate active remote sessions linked to `subjectLogonId`.
2. **Eradication:** Remove the unauthorized SID from `Administrators`, disable and delete the rogue local account, and rotate credentials for the acting account (`detlab`) and local Administrator (`LAPS`).
3. **Recovery & Hunting:** Audit all endpoints in the subnet for Events `4720` and `4732` (`S-1-5-32-544`) from the same source IP or acting identity over the preceding 30 days.

---

## 9. Lessons Learned

- **Strength of Cross-Event Temporal Correlation:** Alerting on every `4720` alone creates noise during onboarding; correlating `4720 -> 4732 (S-1-5-32-544)` by `subjectUserName` elevated fidelity dramatically while eliminating standard-user noise.
- **Hardening Opportunity:** In Wazuh `100103`, `<same_field>win.eventdata.subjectUserName</same_field>` correlates the *actor* rather than verifying `4720.targetSid == 4732.memberSid` (Wazuh does not natively support cross-field equality joins). Enriching `100103` with a downstream SIEM/SOAR join comparing `targetSid` against `memberSid` and also covering Event `4722` (enabling a dormant built-in account) would further reduce false positives during multi-user IT provisioning batches.
