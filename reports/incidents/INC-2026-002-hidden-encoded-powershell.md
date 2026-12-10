# SOC Incident Investigation Report — INC-2026-002

**Classification:** Simulated Lab Exercise (Controlled Telemetry Validation — `S02`)  
**Status:** Closed — Verified Benign Lab Simulation  
**Severity:** High (Wazuh Level `10`)  
**Analyst:** Cristian  
**Date (UTC):** `2026-12-10`

---

## 1. Initial Alert

| Field | Value |
|---|---|
| Alert ID | `1796902163.2542865` ([`S02.json`](../../tests/fixtures/phase4_alerts/S02.json)) |
| Alert Timestamp (UTC) | `2026-12-10T11:29:23.654Z` (Process start: `2026-12-10T11:29:18.490Z`) |
| Wazuh Rule | `100102` (Level `10`, consolidated from Image/OriginalFileName helpers `100112`/`100113`) |
| Rule Description | Hidden-window PowerShell execution with Base64-encoded command flags. |
| Sigma Reference | [`win_powershell_hidden_encoded_command.yml`](../../detection-rules/sigma/execution/win_powershell_hidden_encoded_command.yml) (`7a1d5e10-9c41-4a8e-9b11-020202020102`) |
| Affected Endpoint | `detlab-win11` (`agent.id: 002`, IP `192.168.56.120`) |
| Telemetry Source | `Microsoft-Windows-Sysmon/Operational` (`EventID 1` — Process Creation) |

---

## 2. Relevant Event Timeline

| Timestamp (UTC) | Source / EID | Record ID | PID / PPID | Summary |
|---|---:|---:|---|---|
| `2026-12-10T11:29:18.000Z` | Sysmon EID `1` | `5731` | `1748` | Parent `powershell.exe` (`ProcessGuid {6fcfc54b-8d0d-6b1a-2801-000000000400}`) launched under SSH automation session `LogonId 0xf3160` (`DETLAB-WIN11\detlab`, Integrity `High`). Note: parent lacked `-WindowStyle Hidden`, so `100102` did **not** false-positive on the orchestration shell. |
| `2026-12-10T11:29:18.490Z` | Sysmon EID `1` | `5732` | `2752` / `1748` | Child `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` invoked with `-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAHMAMAAyAC0AaABhAHIAbQBsAGUAcwBzAC0AdABlAGwAZQBtAGUAdAByAHkALQBwAHIAbwBiAGUAIgA=`. **Rule `100102` fired (`Level 10`).** |
| `2026-12-10T11:29:18.5xxZ` | PowerShell `4104` | — | `2752` | PowerShell Script Block Logging recorded decoded script text (`Write-Output "s02-harmless-telemetry-probe"`). |

---

## 3. Suspicious Indicators

- **Image / OriginalFileName:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` (`PowerShell.EXE`, signed Microsoft Corporation `10.0.26100.1`)
- **Hashes:** `SHA256=D3B4B97C2BF97D70E5655FF4C4CA1D8CEF9DED51685CFD764247CFDA98EE68DF`, `IMPHASH=AFACF6DC9041114B198160AAB4D0AE77`
- **Process / Parent GUIDs:** `{6fcfc54b-8d0e-6b1a-2901-000000000400}` / `{6fcfc54b-8d0d-6b1a-2801-000000000400}`
- **User / Integrity Level:** `DETLAB-WIN11\detlab` (`High` integrity, `TerminalSessionId 0`)
- **Encoded Payload (UTF-16LE Base64):** `VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAHMAMAAyAC0AaABhAHIAbQBsAGUAcwBzAC0AdABlAGwAZQBtAGUAdAByAHkALQBwAHIAbwBiAGUAIgA=`
- **Decoded Payload:** `Write-Output "s02-harmless-telemetry-probe"`

---

## 4. Investigation Procedure

1. **Decode the Base64 Command Safely (Offline):** Decode UTF-16LE Base64 locally without executing (`[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b64))`). Verify whether the payload downloads external stages, invokes AMSI bypasses, or touches credential stores.
2. **Correlate Script Block Telemetry (`4104`):** Query `wazuh-archives-*` for `data.win.system.channel: "Microsoft-Windows-PowerShell/Operational"` and `eventID: 4104` around `11:29:18Z` to inspect any second-stage dynamically evaluated code (`IEX` / `[ScriptBlock]::Create`).
3. **Check Child Processes & Network Connections:** Pivot on `data.win.eventdata.parentProcessGuid: "{6fcfc54b-8d0e-6b1a-2901-000000000400}"` (Sysmon EID `1`) and `processGuid` across Sysmon EID `3` (NetworkConnect), EID `11` (FileCreate), and EID `22` (DnsQuery) to verify zero outbound connections or dropped files.
4. **Inspect Parent Context:** Examine `parentProcessGuid` (`PID 1748`) and `logonId` (`0xf3160`) to determine initial access vector (interactive desktop, Office macro, scheduled task, or SSH/WinRM session).

---

## 5. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Evidence |
|---|---|---|---|
| Execution | `T1059` | Command and Scripting Interpreter | `powershell.exe` invoked with `-WindowStyle Hidden` and `-EncodedCommand` Base64 script payload. |

---

## 6. Analyst Findings

- **True Positive (Controlled Simulation):** Behavioural rule `100102` accurately isolated the combination of hidden-window concealment and Base64 command encoding, while remaining completely silent on both `S02/benign.ps1` (plain `-Command`) and the SSH test runner's visible `-EncodedCommand` wrapper.
- **No Post-Execution Impact:** Decoded payload performed only `Write-Output` with zero child processes, file writes, registry edits, or network connections.

---

## 7. Severity Assessment

- **Assigned Severity:** **High (`10`)**. Hidden + encoded PowerShell is heavily associated with initial stagers, phishing macros, and lateral-movement frameworks, though legitimate endpoint management agents occasionally wrap scripts similarly — requiring immediate payload decoding before escalating to Critical.

---

## 8. Recommended Response (Production Playbook)

1. **Triage & Containment:** Decode payload immediately; if malicious (e.g., download cradle, reflective loader, credential dump), isolate host via EDR/firewall and terminate process tree anchored at `parentProcessGuid`.
2. **Eradication:** Remove any dropped files/tasks/registry keys referenced by the decoded script and revoke tokens associated with `LogonId 0xf3160`.
3. **Recovery:** Hunt across fleet Sysmon EID `1` and `4104` for matching Base64 fragments, decoded URLs, or parent command lines.

---

## 9. Lessons Learned

- **Phase 6 Blind Spot Exposed (`V02`):** During Phase 6 held-out testing against the frozen Phase 4 rule, invoking `powershell.exe -nop -noni -win h -ec <b64>` was captured cleanly by Sysmon EID `1` (**Stage C = PASS**) but **missed by `100102` (Stage M = FAIL)** because PowerShell accepts arbitrary unique parameter prefixes (`-win h`, `-ec`, `-en`, `-encodedc`).
- **Concrete Rule Hardening Follow-Up:** Expand the PCRE2 match in a future rule revision to recognize valid PowerShell prefix abbreviations (`[-/]w(?:in(?:d(?:o(?:w(?:s(?:t(?:y(?:l(?:e)?)?)?)?)?)?)?)?)?\s+h(?:i(?:d(?:d(?:e(?:n)?)?)?)?)?` and `[-/]e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?|[-/]ec`), and pair Sysmon EID `1` with PowerShell `4104` suspicious-API detections so flag obfuscation alone cannot blind the SOC.
