# SOC Incident Investigation Report — INC-2026-003

**Classification:** Simulated Lab Exercise (Controlled Telemetry Validation — `S08`)  
**Status:** Closed — Verified Comment-Only Lab Integrity Check & Rollback Complete  
**Severity:** Critical (Wazuh Level `12`)  
**Analyst:** Cristian  
**Date (UTC):** `2026-12-10`

---

## 1. Initial Alert

| Field | Value |
|---|---|
| Alert ID | `1796902226.3894585` ([`S08.json`](../../tests/fixtures/phase4_alerts/S08.json)) |
| Alert Timestamp (UTC) | `2026-12-10T11:30:26.019Z` (Correlated Phase 6 burst: `2026-12-10T14:30:12.950Z–14:30:12.958Z`) |
| Wazuh Rule | `100108` (Level `12`) |
| Rule Description | Linux sudoers configuration write or attribute modification recorded by auditd. |
| Sigma Reference | [`lnx_auditd_sudoers_modification.yml`](../../detection-rules/sigma/privilege_escalation/lnx_auditd_sudoers_modification.yml) (`7a1d5e10-9c41-4a8e-9b11-080808080108`) |
| Affected Endpoint | `detlab-linux-endpoint` (`agent.id: 001`, host `detlab-wazuh`, IP `192.168.56.110`, Ubuntu 24.04) |
| Telemetry Source | Linux Kernel Audit (`auditd`, `/var/log/audit/audit.log`, `type=SYSCALL`) |

---

## 2. Relevant Event Timeline (Correlated Kernel Audit Syscalls from Phase 6 Run)

| Timestamp (UTC) | Audit ID | x86-64 Syscall | Executable | `auid` -> `uid` | Target Path & Action |
|---|---:|---|---|---|---|
| `2026-12-10T14:30:12.950Z` | `1283` | `257` (`openat`) | `/usr/bin/install` | `1000` -> `0` | Created `/etc/sudoers.d/99-detlab-s08-probe` with write access (`success=yes`). **Rule `100108` fired.** |
| `2026-12-10T14:30:12.955Z` | `1285` | `260` (`fchownat`) | `/usr/bin/install` | `1000` -> `0` | Set ownership `root:root` on `/etc/sudoers.d/99-detlab-s08-probe`. **Rule `100108` fired.** |
| `2026-12-10T14:30:12.958Z` | `1286` | `268` (`fchmodat`) | `/usr/bin/install` | `1000` -> `0` | Set file permissions (`0440`) on `/etc/sudoers.d/99-detlab-s08-probe`. **Rule `100108` fired.** |
| `2026-12-10T14:30:24.939Z` | `1308` | `263` (`unlinkat`) | `/usr/bin/rm` | `1000` -> `0` | Rollback cleanup removed `/etc/sudoers.d/99-detlab-s08-probe`. **Rule `100108` fired.** |

---

## 3. Suspicious Indicators

- **Modified Privileged Config File:** `/etc/sudoers.d/99-detlab-s08-probe` (inode `19266`, mode `0100600` -> `0440`)
- **Login Identity (`auid`):** `1000` (`detlab`, preserved across privilege elevation via `pam_loginuid`)
- **Effective Identity (`uid` / `euid`):** `0` (`root`), `tty=(none)` (non-interactive remote SSH execution)
- **Acting Binary:** `/usr/bin/install` (`pid 10381`, `ppid 10380`, `cwd /home/detlab`)
- **Kernel Syscall Sequence:** `openat` (`257`) -> `fchownat` (`260`) -> `fchmodat` (`268`) within `8 ms`

---

## 4. Investigation Procedure

1. **Inspect Acting Identity & Session Attribution:** Correlate `audit.auid: "1000"` and `audit.session` against `/var/log/auth.log` (`sshd` and `sudo` command audit records) to verify which SSH key/source IP authenticated and what `sudo` command executed.
2. **Audit Drop-In Contents Immediately:** Inspect `/etc/sudoers` and all files in `/etc/sudoers.d/` for `NOPASSWD: ALL`, wildcard command rules, `env_keep` tampering, or rogue accounts.
3. **Check Concurrent Identity & SSH Tampering:** Query `wazuh-archives-*` for `decoder.name: "auditd"` across watched files (`/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/ssh/sshd_config`) within `[-15m, +15m]`.
4. **Verify Binary Integrity:** Confirm `/usr/bin/install` matches the distribution package checksum (`dpkg -V coreutils`).

---

## 5. MITRE ATT&CK Mapping

| Tactic | Technique ID | Technique Name | Evidence |
|---|---|---|---|
| Privilege Escalation | `T1548` | Abuse Elevation Control Mechanism | Successful root write & attribute modification syscalls (`openat`, `fchownat`, `fchmodat`) targeting `/etc/sudoers.d/`. |

---

## 6. Analyst Findings

- **True Positive (Controlled Simulation):** Kernel-level `auditd` signature rule `100108` detected the sudoers drop-in write within milliseconds using only syscall path telemetry (`^/etc/sudoers`) without referencing any lab audit key.
- **Tool-Agnostic Resilience Confirmed in Phase 6 (`V08`):** Switching the writer binary from `/usr/bin/install` to `/usr/bin/tee` (`V08`) triggered `100108` identically (`TP`), because the Linux kernel audits the filesystem inode regardless of the userland tool.
- **Zero Benign Noise:** Read-only syntax validation (`sudo visudo -c`, `S08/benign.sh`) generated zero write/attribute syscalls and zero false positives.

---

## 7. Severity Assessment

- **Assigned Severity:** **Critical (`12`)**. Unauthorized writes to `/etc/sudoers` or `/etc/sudoers.d/` grant persistent passwordless `root` escalation and are rarely legitimate outside controlled configuration-management windows (`Ansible`, `Puppet`, `apt` package upgrades).

---

## 8. Recommended Response (Production Playbook)

1. **Containment:** Lock or revoke the compromised `auid` (`1000`) SSH keys and terminate active sessions (`loginctl terminate-user` / `pkill -u`).
2. **Eradication:** Remove unauthorized drop-ins under `/etc/sudoers.d/`, verify syntax with `sudo visudo -c`, and inspect `~/.ssh/authorized_keys`, `crontab`, and `systemd` unit files for secondary persistence.
3. **Recovery:** Re-validate OS package integrity and enforce change-management correlation so authorized Ansible/Chef runs are clearly separated from ad-hoc edits.

---

## 9. Lessons Learned

- **Kernel Watch Superiority Over Userland Process Rules:** Monitoring `/etc/sudoers` and `/etc/sudoers.d/` at the kernel VFS layer (`auditd -p wa`) defeats tool substitution (`install`, `tee`, `cp`, `python`, `vim`) completely.
- **Alert Deduplication Opportunity:** A single `install` command triggered 3 rapid `100108` alerts (`openat`, `fchownat`, `fchmodat` within 8 ms). Adding a Wazuh `<rule>` suppression window (`ignore="10"`) or grouping alerts per `(audit.pid, audit.file.name)` in the SOC queue prevents alert fatigue during multi-syscall file writes without losing visibility.
