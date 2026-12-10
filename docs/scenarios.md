# Controlled Telemetry Scenarios Catalogue

All 10 scenarios live under [`scenarios/`](../scenarios/) as self-contained packages containing a machine-readable manifest (`scenario.yaml`), a harmless telemetry generator (`simulate`), a benign twin (`benign`), a verified rollback script (`cleanup`), and documentation (`README.md`).

## Safety Controls

- **Inert probes only:** No real malware, no exploit payloads, no credential harvesting, and no active persistent backdoors. Accounts are created `-Disabled -NoPassword`; tasks and services are registered disabled with non-executing paths; sudoers integrity checks write comment-only lines validated via `visudo -cf`; DNS checks use RFC 6761 `.invalid` labels offline.
- **Host execution guards:** Every script verifies `hostname` (`detlab-wazuh` or `DETLAB-WIN11`) and aborts immediately if invoked on any other machine.
- **Allowlisted networking:** Network-facing probes restrict targets strictly to `127.0.0.1` or `192.168.56.0/24` while `detlab-win11`'s NAT interface remains disconnected.

## Scenario Summary

| ID | Scenario Folder | High-Level Tactic(s) | Parent Technique(s) | Target Endpoint | Detection Paradigm |
|---|---|---|---|---|---|
| `S01` | [`S01-linux-auth-failures`](../scenarios/S01-linux-auth-failures/) | Credential Access | `T1110` Brute Force | `detlab-linux-endpoint` | Threshold (`event_count`) |
| `S02` | [`S02-powershell-cli-telemetry`](../scenarios/S02-powershell-cli-telemetry/) | Execution | `T1059` Command & Scripting Interpreter | `detlab-win11` | Behaviour |
| `S03` | [`S03-account-group-audit`](../scenarios/S03-account-group-audit/) | Persistence, Privilege Escalation | `T1136` Create Account, `T1098` Account Manipulation | `detlab-win11` | Signature + Correlation |
| `S04` | [`S04-scheduled-task-audit`](../scenarios/S04-scheduled-task-audit/) | Persistence | `T1053` Scheduled Task/Job | `detlab-win11` | Behaviour |
| `S05` | [`S05-process-discovery-chain`](../scenarios/S05-process-discovery-chain/) | Discovery | `T1082` System Information Discovery | `detlab-win11` | Correlation (`value_count`) |
| `S06` | [`S06-network-port-probe`](../scenarios/S06-network-port-probe/) | Discovery | `T1046` Network Service Discovery | `detlab-win11` | Threshold (`value_count`) |
| `S07` | [`S07-dns-query-telemetry`](../scenarios/S07-dns-query-telemetry/) | Command and Control | `T1071` Application Layer Protocol | `detlab-win11` | Behaviour + Threshold |
| `S08` | [`S08-linux-config-integrity`](../scenarios/S08-linux-config-integrity/) | Privilege Escalation, Defense Evasion | `T1548` Abuse Elevation Control Mechanism | `detlab-linux-endpoint` | Signature (FIM `whodata`) |
| `S09` | [`S09-windows-logon-failures`](../scenarios/S09-windows-logon-failures/) | Credential Access | `T1110` Brute Force | `detlab-win11` | Threshold (`value_count`) |
| `S10` | [`S10-service-registration-audit`](../scenarios/S10-service-registration-audit/) | Persistence, Privilege Escalation | `T1543` Create or Modify System Process | `detlab-win11` | Behaviour |

## Reproducing Telemetry Verification

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\Verify-Phase3.ps1
```
