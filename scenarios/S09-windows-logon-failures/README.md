# S09 — Repeated Failed Windows Logons Across Distinct Accounts

- **MITRE ATT&CK:** Credential Access — `T1110` (Brute Force)
- **Detection Paradigm:** Threshold / Cardinality (`value_count` of distinct target usernames per source)
- **Target:** `detlab-win11` (`192.168.56.120`)

## Behaviour & Safe Telemetry Procedure

Password spraying tests one credential across many distinct accounts to stay beneath per-user lockout thresholds — contrasting with S01 (many attempts against one user). `simulate.ps1` issues 5 failed SMB `IPC$` logon requests strictly against loopback (`127.0.0.1`) using nonexistent synthetic usernames (`s09_fakeuser_01..05`), avoiding any real-account lockout or external traffic. `benign.ps1` generates a single failure.

- **Prerequisites:** Windows Logon failure and Credential Validation auditing enabled.
- **Expected Telemetry:** Windows Security failed network logon records (`TargetUserName = s09_fakeuser_01..05`) forwarded to `wazuh-archives-*`.
- **False-Positive Considerations:** Misconfigured scanner/inventory service accounts failing across a small number of targets.
- **Investigation Steps:** Aggregate failed logons by `IpAddress` / `WorkstationName` counting distinct `TargetUserName`, check sub-status codes (nonexistent user vs bad password), and check for any subsequent logon success (`4624`).
- **Cleanup & Evidence:** `cleanup.ps1` clears any `IPC$` session entry. Save archived failed-logon JSON events.
