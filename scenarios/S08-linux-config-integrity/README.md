# S08 — Unauthorized Sudoers Configuration Modification

- **MITRE ATT&CK:** Privilege Escalation, Defense Evasion — `T1548` (Abuse Elevation Control Mechanism)
- **Detection Paradigm:** Signature / File Integrity Monitoring (`syscheck` + `auditd`)
- **Target:** `detlab-linux-endpoint` (`detlab-wazuh`, `192.168.56.110`)

## Behaviour & Safe Telemetry Procedure

Adversaries modify `/etc/sudoers` or drop files into `/etc/sudoers.d/` to persist elevated access. `simulate.sh` stages a comment-only file (`# detlab S08 harmless FIM integrity probe`), validates syntax with `visudo -cf`, and installs it at `/etc/sudoers.d/99-detlab-s08-probe` (`0440`) so zero OS privileges change while `auditd` (`detlab_sudoers`) and Wazuh FIM (`whodata`) record the write.

- **Prerequisites:** `auditd` rule on `/etc/sudoers.d` and Wazuh `<syscheck>` `whodata="yes"` enabled.
- **Expected Telemetry:** Linux `auditd` `SYSCALL`/`PATH` record (`key="detlab_sudoers"`) and Wazuh FIM `added`/`modified` event containing acting user/process attribution.
- **False-Positive Considerations:** Approved configuration-management runs (Ansible, Puppet, package upgrades).
- **Investigation Steps:** Inspect FIM diff / `whodata` process and audit UID, verify change-management approval, and review file contents before deletion.
- **Cleanup & Evidence:** `cleanup.sh` removes `/etc/sudoers.d/99-detlab-s08-probe` and asserts absence. Save FIM `whodata` and `auditd` archive records.
