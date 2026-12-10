# S05 — Rapid Local System Discovery Process Chain

- **MITRE ATT&CK:** Discovery — `T1082` (System Information Discovery)
- **Detection Paradigm:** Correlation (`value_count` of distinct discovery children per parent process)
- **Target:** `detlab-win11` (`192.168.56.120`)

## Behaviour & Safe Telemetry Procedure

Post-access hands-on-keyboard or scripted triage typically runs a rapid burst of built-in discovery utilities (`whoami`, `hostname`, `ipconfig`, `net`) from one shell parent. `simulate.ps1` invokes those four built-in commands from a single `cmd.exe` parent while discarding output to `NUL` so no host data is stored. `benign.ps1` runs `hostname.exe` once.

- **Prerequisites:** Sysmon process creation (`ParentProcessGuid`, `ParentImage`, `Image`) enabled.
- **Expected Telemetry:** Four Sysmon process-creation events sharing one `cmd.exe` `ParentProcessGuid` within a short time window.
- **False-Positive Considerations:** Login scripts or endpoint inventory scripts running multiple diagnostic binaries sequentially.
- **Investigation Steps:** Pivot on `ParentProcessGuid` (and grandparent process, noting `sshd.exe` when triggered via lab SSH orchestration), inspect user session origin, and review subsequent commands.
- **Cleanup & Evidence:** Stateless (`cleanup.ps1`). Save archived parent/child process-lineage records.
