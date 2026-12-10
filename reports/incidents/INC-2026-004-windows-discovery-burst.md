# SOC Incident Investigation Report — INC-2026-004

**Classification:** Simulated Lab Exercise (Controlled Telemetry Validation — `S05`)  
**Status:** Closed — Verified Benign Lab Simulation  
**Severity:** High (Wazuh Level `10`)  
**Analyst:** Cristian  
**Date (UTC):** `2026-12-10`

---

## 1. Initial Alert

| Field | Value |
|---|---|
| Alert ID | `1796902201.3495832` ([`S05.json`](../../tests/fixtures/phase4_alerts/S05.json)) |
| Alert Timestamp (UTC) | `2026-12-10T11:30:01.399Z` (4th child start: `2026-12-10T11:29:56.214Z`) |
| Wazuh Rule | `100105` (Level `10`, `frequency=4`, `timeframe=60s`, `<same_field>parentProcessGuid</same_field>`, `<different_field>image</different_field>`) |
| Rule Description | Rapid burst of 4+ distinct Windows discovery utilities spawned from single parent process within 60s. |
| Sigma Reference | [`win_rapid_discovery_process_chain.yml`](../../detection-rules/sigma/discovery/win_rapid_discovery_process_chain.yml) (`7a1d5e10-9c41-4a8e-9b11-050505050105`) |
| Affected Endpoint | `detlab-win11` (`agent.id: 002`, IP `192.168.56.120`) |
| Telemetry Source | `Microsoft-Windows-Sysmon/Operational` (`EventID 1` — Process Creation) |

---

## 2. Relevant Event Timeline (Reconstructed from Alert `previous_output` & Triggering Event)

All four distinct Windows discovery binaries were spawned by the **exact same parent process** (`C:\Windows\System32\cmd.exe`, PID `572`, `ParentProcessGuid {6fcfc54b-8d34-6b1a-5e01-000000000400}`) within **`114 milliseconds`**:

| Timestamp (UTC) | Child Image | Command Line | Parent Process GUID | Wazuh Rule |
|---|---|---|---|---|
| `2026-12-10T11:29:56.100Z` | `C:\Windows\System32\whoami.exe` | `whoami.exe` | `{6fcfc54b-8d34-6b1a-5e01-000000000400}` | `100115` (Lvl 2 feeder) |
| `2026-12-10T11:29:56.139Z` | `C:\Windows\System32\HOSTNAME.EXE` | `hostname.exe` | `{6fcfc54b-8d34-6b1a-5e01-000000000400}` | `100115` (Lvl 2 feeder) |
| `2026-12-10T11:29:56.171Z` | `C:\Windows\System32\ipconfig.exe` | `ipconfig.exe` | `{6fcfc54b-8d34-6b1a-5e01-000000000400}` | `100115` (Lvl 2 feeder) |
| `2026-12-10T11:29:56.214Z` | `C:\Windows\System32\net.exe` | `net.exe config workstation` | `{6fcfc54b-8d34-6b1a-5e01-000000000400}` | **`100105` (Lvl 10 ALERT)** |

---

## 3. Suspicious Indicators

- **Parent Process:** `C:\Windows\System32\cmd.exe` (PID `572`, `ParentProcessGuid {6fcfc54b-8d34-6b1a-5e01-000000000400}`)
- **Parent Command Line:** `"C:\WINDOWS\system32\cmd.exe" /c "whoami.exe >NUL & hostname.exe >NUL & ipconfig.exe >NUL & net.exe config workstation >NUL"`
- **4th Triggering Process:** `C:\Windows\System32\net.exe` (PID `4476`, `ProcessGuid {6fcfc54b-8d34-6b1a-6201-000000000400}`, `SHA256=3BFE5126FA138291696C4551077D007650425B0BF399FD94363E9E9C7BE73ED5`)
- **Acting User / Logon Session:** `DETLAB-WIN11\detlab` (`IntegrityLevel High`, `LogonId 0x116fe6`)
- **Burst Cadence:** 4 distinct discovery utilities in `114 ms` (`~35 processes/sec`, incompatible with human typing speed)

---

## 4. Investigation Procedure

1. **Inspect Parent Process Tree:** Pivot in `wazuh-archives-*` on `data.win.eventdata.processGuid: "{6fcfc54b-8d34-6b1a-5e01-000000000400}"` to identify the grandparent process that launched `cmd.exe` (e.g., compromised web server, Office document, RMM tool, or SSH session).
2. **Check Output Redirection / Staging:** Review the parent command line and Sysmon EID `11` (`FileCreate`) events for output redirected into temporary files (`C:\Users\Public\*.txt`, `%TEMP%\*.out`) that often precede collection/exfiltration.
3. **Inspect Follow-On Activity Within `LogonId 0x116fe6`:** Search Sysmon EID `1` and `3` for subsequent credential access, lateral movement (`psexec`, `winrm`, `net use`), or persistence commands executed in the same session.
4. **Validate Against Known IT Diagnostics:** Cross-check `parentImage` and `parentCommandLine` against approved enterprise helpdesk/inventory scripts.

---

## 5. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Evidence |
|---|---|---|---|
| Discovery | `T1082` | System Information Discovery | Automated 4-command reconnaissance burst (`whoami`, `hostname`, `ipconfig`, `net config workstation`) under one `cmd.exe` parent within `114 ms`. |

---

## 6. Analyst Findings

- **True Positive (Controlled Simulation):** Cardinality correlation rule `100105` cleanly distinguished an automated 4-utility reconnaissance burst from routine single-command administration (`S05/benign.ps1` running `hostname.exe` matched only `level="2"` feeder `100115` and produced zero alerts).
- **Wazuh `previous_output` Forensic Value:** Because `100115` did not set `no_full_log`, Wazuh automatically bundled all three preceding Sysmon EID `1` records inside `100105`'s `previous_output` field, allowing immediate timeline reconstruction directly from the single alert JSON.

---

## 7. Severity Assessment

- **Assigned Severity:** **High (`10`)**. Post-access host discovery bursts rarely cause damage on their own, but they are a strong early indicator of hands-on-keyboard compromise or implant check-in — providing a high-value intervention window before credential theft or lateral movement begins.

---

## 8. Recommended Response (Production Playbook)

1. **Immediate Triage:** Inspect grandparent process lineage (`cmd.exe` <- grandparent). If spawned by a browser, Office app (`winword.exe`, `excel.exe`), web server (`w3wp.exe`), or unsigned binary in `C:\Users\`, escalate immediately to Critical and isolate the endpoint.
2. **Session Audit:** Review all commands, network connections, and newly created files/tasks tied to `LogonId 0x116fe6`.
3. **Tuning:** If triggered by an approved IT inventory tool, add a scoped exclusion on the signed parent binary path + digital signature rather than weakening the cardinality threshold.

---

## 9. Lessons Learned

- **Cardinality (`value_count`) Beats Raw Volume (`event_count`):** Using `<different_field>win.eventdata.image</different_field>` ensures a noisy health-check loop running `hostname.exe` 10 times per minute never false-positives, while a diverse reconnaissance sequence triggers reliably.
- **Hardening Opportunity:** Adversaries can evade `100105` either by pacing commands beyond the `60s` window (low-and-slow discovery) or by querying WMI/Win32 APIs directly inside PowerShell (`Get-ComputerInfo`, `Get-NetIPAddress`) without spawning native `.exe` binaries. Extending coverage with longer session-level correlation (keyed on `LogonId` across `15m`) and PowerShell `4104` discovery cmdlet rules closes both gaps.
