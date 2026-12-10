# S03 — Local Account Creation and Privileged Group Addition

- **MITRE ATT&CK:** Persistence, Privilege Escalation — `T1136` (Create Account), `T1098` (Account Manipulation)
- **Detection Paradigm:** Signature + Temporal Correlation
- **Target:** `detlab-win11` (`192.168.56.120`)

## Behaviour & Safe Telemetry Procedure

Adversaries provision local accounts and immediately add them to local `Administrators` for persistent elevated access. `simulate.ps1` creates a **disabled, passwordless** local user (`detlab_s03_user`) so authentication is impossible, then adds it to `Administrators`. `benign.ps1` provisions and removes a standard disabled account without privileged group elevation.

- **Prerequisites:** Windows User Account Management and Security Group Management auditing enabled.
- **Expected Telemetry:** Windows Security account-creation and local-group-addition events forwarded to `wazuh-archives-*`.
- **False-Positive Considerations:** IT helpdesk onboarding or local break-glass account provisioning workflows.
- **Investigation Steps:** Check `SubjectUserName` (who created and elevated the account), confirm change ticket authorization, and check for subsequent logons by the new SID.
- **Cleanup & Evidence:** `cleanup.ps1` deletes `detlab_s03_user` and asserts removal. Save correlated account-creation and group-membership JSON events.
