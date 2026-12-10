# S04 — Scheduled Task Referencing User-Writable Path

- **MITRE ATT&CK:** Persistence — `T1053` (Scheduled Task/Job)
- **Detection Paradigm:** Behaviour-based (task registration targeting user-writable directory)
- **Target:** `detlab-win11` (`192.168.56.120`)

## Behaviour & Safe Telemetry Procedure

Adversaries register scheduled tasks pointing to scripts or binaries inside user-writable paths (`C:\Users\Public\`, `\AppData\`, `\Temp\`). `simulate.ps1` registers `\detlab\detlab_s04_probe` dated `2099-12-31` and immediately disables it (`/DISABLE`) so nothing executes while task-creation telemetry is emitted. `benign.ps1` registers and deletes a task pointing to `C:\Windows\System32\hostname.exe`.

- **Prerequisites:** Windows Object Access task auditing, `Microsoft-Windows-TaskScheduler/Operational`, and Sysmon enabled.
- **Expected Telemetry:** Security task-creation event, Task Scheduler registration event, and Sysmon process creation (`schtasks.exe /Create`).
- **False-Positive Considerations:** Developer or vendor updaters registering per-user tasks under `AppData`.
- **Investigation Steps:** Inspect the task XML `<Command>` / `<Arguments>`, verify binary signature and path permissions, and check `Author` / `SubjectUserName`.
- **Cleanup & Evidence:** `cleanup.ps1` deletes `\detlab\detlab_s04_probe` and asserts absence via `Get-ScheduledTask`.
