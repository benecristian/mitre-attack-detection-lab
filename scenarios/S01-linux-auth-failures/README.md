# S01 — Repeated Linux SSH Authentication Failures

- **MITRE ATT&CK:** Credential Access — `T1110` (Brute Force)
- **Detection Paradigm:** Threshold-based (`event_count` over sliding window)
- **Target:** `detlab-linux-endpoint` (`detlab-wazuh`, `192.168.56.110`)

## Behaviour & Safe Telemetry Procedure

Repeated authentication failures against `sshd` from a single source within a short window indicate automated credential guessing. Rather than running password-guessing tools, `simulate.sh` writes 6 synthetic `sshd` failure lines to the local `auth` syslog facility via `logger`. `benign.sh` emits a single isolated typo event to verify threshold rules do not alert on occasional user mistakes.

- **Prerequisites:** `wazuh-agent` active on `detlab-wazuh` collecting `journald` / `auth` logs.
- **Expected Telemetry:** Linux `journald` `sshd` failure entries forwarded to `wazuh-archives-*` and decoded by Wazuh's `sshd` decoder.
- **False-Positive Considerations:** Legitimate administrators mistyping a password once or stale SSH automation retrying slowly.
- **Investigation Steps:** Group `sshd` failures by source IP and target username, check whether a successful login followed from the same source, and inspect account validity.
- **Cleanup & Evidence:** Stateless (`cleanup.sh` verifies no `detlab_s01_probe` account exists). Save archived JSON hits and threshold alert output for evaluation.
