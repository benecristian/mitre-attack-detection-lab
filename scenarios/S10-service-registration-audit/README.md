# S10 — Windows Service Installed with User-Writable ImagePath

- **MITRE ATT&CK:** Persistence, Privilege Escalation — `T1543` (Create or Modify System Process)
- **Detection Paradigm:** Behaviour-based (service registration whose `ImagePath` resides in a user-writable directory)
- **Target:** `detlab-win11` (`192.168.56.120`)

## Behaviour & Safe Telemetry Procedure

Adversaries register Windows services pointing to executables inside writable directories (`C:\Users\Public\`, `\Temp\`, `\AppData\`) to execute with `SYSTEM` privileges or hijack unquoted/writable paths. `simulate.ps1` registers `detlab_s10_probe` with `start= disabled` and a non-existent binary path (`C:\Users\Public\s10_noop_service.exe`) so SCM never executes anything while service-installation telemetry is generated. `benign.ps1` performs a read-only `sc.exe qc Sysmon64` check.

- **Prerequisites:** Windows System log, Security System Extension auditing, and Sysmon Registry monitoring enabled.
- **Expected Telemetry:** System service-installation record, Security service-creation record, and Sysmon registry `ImagePath` modification under `CurrentControlSet\Services\`.
- **False-Positive Considerations:** Developer tooling or third-party agents installing helper services outside `C:\Program Files\`.
- **Investigation Steps:** Inspect service `ImagePath` / `ServiceFileName`, `StartType`, `ServiceAccount`, binary signature, and creator `SubjectUserName`.
- **Cleanup & Evidence:** `cleanup.ps1` deletes `detlab_s10_probe` via `sc.exe delete` and asserts removal.
