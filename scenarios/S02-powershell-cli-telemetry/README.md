# S02 — Encoded PowerShell Command Execution

- **MITRE ATT&CK:** Execution — `T1059` (Command and Scripting Interpreter)
- **Detection Paradigm:** Behaviour-based (CLI flag pattern + script block logging)
- **Target:** `detlab-win11` (`192.168.56.120`)

## Behaviour & Safe Telemetry Procedure

Adversaries pass Base64-encoded commands and hidden-window flags to `powershell.exe` to avoid shell quoting issues and casual command-line inspection. `simulate.ps1` encodes a harmless `Write-Output` string and invokes `powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand <b64>`. `benign.ps1` runs an unencoded administrative `Get-TimeZone` command.

- **Prerequisites:** Sysmon process creation and PowerShell Script Block Logging enabled on `detlab-win11`.
- **Expected Telemetry:** Process creation records capturing `-EncodedCommand` / `-WindowStyle Hidden` arguments alongside decoded PowerShell Script Block text in `wazuh-archives-*`.
- **False-Positive Considerations:** Configuration-management agents or remote orchestration wrappers using `-EncodedCommand` legitimately (including SSH orchestration).
- **Investigation Steps:** Decode the Base64 `CommandLine`, correlate with the decoded Script Block payload and `ParentImage`, and inspect child network or file activity.
- **Cleanup & Evidence:** Stateless (`cleanup.ps1`). Save archived process-creation and script-block JSON events.
