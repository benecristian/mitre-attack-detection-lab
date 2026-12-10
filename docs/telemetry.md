# Telemetry Engineering and Collection Design

Every detection rule is only as trustworthy as the telemetry pipeline beneath it. This document records **what each log source captures, why specific filters are applied, and what trade-offs were accepted** for a single-laptop lab.

## 1. Time Synchronization

All lab nodes run in **UTC** (`Etc/UTC` on Ubuntu via `cloud-init`, `tzutil /s "UTC"` on Windows 11). Keeping a single timezone across endpoints, Docker containers, and OpenSearch timestamps prevents off-by-two-hour offsets during correlation and incident timelines.

> **Operational note:** Restoring a VirtualBox snapshot rewinds the guest clock to snapshot time until NTP/Guest Additions re-syncs. `Manage-Lab.ps1` documents re-syncing time before running validation measurements.

## 2. Windows Telemetry (`detlab-win11`)

Configured by [Configure-WindowsTelemetry.ps1](../infrastructure/windows/Configure-WindowsTelemetry.ps1).

### 2.1 Sysmon (`Microsoft-Windows-Sysmon/Operational`, Schema `4.90`)

Configured by [sysmon-config.xml](../infrastructure/windows/sysmon/sysmon-config.xml):

- **Hashing (`sha256,imphash`):** Computes SHA-256 and import hashes for forensic triage.
- **Event ID 1 (`ProcessCreate`):** Uses `onmatch="exclude"` against a minimal list of noisy OS background binaries (`SearchProtocolHost.exe`, `audiodg.exe`, `WmiPrvSE.exe`, Defender platform updates) rather than an `include` allowlist. **Why:** an inclusion list risks silently dropping held-out simulation variants or unfamiliar LOLBins.
- **Event ID 3 (`NetworkConnect`):** `onmatch="include"` for scripting engines (`powershell.exe`, `pwsh.exe`, `cmd.exe`), LOLBins (`curl.exe`, `certutil.exe`, `bitsadmin.exe`, `mshta.exe`, `rundll32.exe`, `regsvr32.exe`, `wscript.exe`, `cscript.exe`), and binaries executing from user-writable paths (`C:\Users\`, `C:\ProgramData\`, `C:\Windows\Temp\`, `C:\detlab\`).
- **Event ID 11 (`FileCreate`):** `onmatch="include"` covering scheduled task XML directories (`C:\Windows\System32\Tasks\`, `C:\Windows\Tasks\`), Startup folders, `C:\detlab\`, and executable/script extensions (`.ps1`, `.bat`, `.cmd`, `.vbs`, `.exe`, `.dll`).
- **Event ID 12/13/14 (`RegistryEvent`):** Scoped to Services (`\CurrentControlSet\Services\`, S10), Run keys, IFEO, and PowerShell policy keys.
- **Event ID 22 (`DnsQuery`):** Records outbound DNS queries (`S07`), excluding only `localhost`, `*.local`, `*.arpa`, and `wpad`.
- **Event ID 26 (`FileDeleteDetected`):** Scoped to `C:\detlab\test-data\` and `*.detlab-dummy` (`S12`). We intentionally use **Event ID 26** instead of Event ID 23 (`FileDelete`) so Sysmon does not archive copies of hundreds of dummy files onto disk.

### 2.2 Windows Advanced Audit Policy

Applied via immutable subcategory GUIDs so configurations do not depend on OS locale:

| Subcategory | GUID | Setting | Target Event IDs |
|---|---|---|---|
| Logon | `{0CCE9215-69AE-11D9-BED3-505054503030}` | Success + Failure | `4624`, `4625` |
| Credential Validation | `{0CCE923F-69AE-11D9-BED3-505054503030}` | Success + Failure | `4776` |
| Process Creation | `{0CCE922B-69AE-11D9-BED3-505054503030}` | Success (+ CmdLine registry key) | `4688` |
| User Account Management | `{0CCE9235-69AE-11D9-BED3-505054503030}` | Success + Failure | `4720`, `4722`, `4726` |
| Security Group Management | `{0CCE9237-69AE-11D9-BED3-505054503030}` | Success + Failure | `4732`, `4733` |
| Security System Extension | `{0CCE9211-69AE-11D9-BED3-505054503030}` | Success + Failure | `4697` |
| Other Object Access Events | `{0CCE9227-69AE-11D9-BED3-505054503030}` | Success + Failure | `4698`, `4699` |
| Filtering Platform Packet Drop | `{0CCE9225-69AE-11D9-BED3-505054503030}` | **Failure ONLY** | `5152` |
| Filtering Platform Connection | `{0CCE9226-69AE-11D9-BED3-505054503030}` | **Failure ONLY** | `5157` |
| Audit Policy Change | `{0CCE922F-69AE-11D9-BED3-505054503030}` | Success + Failure | `4719` |
| Security State Change | `{0CCE9210-69AE-11D9-BED3-505054503030}` | Success + Failure | `1102` (Security cleared) |

> **Why Success auditing on Filtering Platform Connection (`5156`) is disabled:** Auditing every permitted socket connection on Windows generates thousands of events per minute, saturating the Wazuh agent queue and indexer storage without improving coverage for our scenarios.

### 2.3 PowerShell and Task Scheduler Channels

- **PowerShell Script Block Logging (`4104`)** and **Module Logging (`4103`)** capture decoded or dynamically constructed PowerShell code blocks (essential for S02 obfuscation scenarios).
- **`Microsoft-Windows-TaskScheduler/Operational`** records task registration (`106`), deletion (`141`), and execution (`200`).

### 2.4 Wazuh Agent Filtering

In [ossec-agent.conf.tmpl](../infrastructure/windows/ossec-agent.conf.tmpl), the `Security` `<query>` suppresses ultra-high-volume object/socket noise (`5145`, `5156`, `5447`, `4656`, `4658`, `4663`, `4660`, `4670`, `4690`, `4703`, `4907`, `5154`, `5158`) at the endpoint before forwarding.

## 3. Linux Telemetry (`detlab-linux-endpoint`)

Configured by [setup-linux-endpoint.sh](../infrastructure/linux/setup-linux-endpoint.sh):

- **`/var/log/auth.log`:** `rsyslog` + `sshd` authentication events (`S01`).
- **`auditd` ([detlab.rules](../infrastructure/linux/auditd/detlab.rules)):** Scoped exclusively to `/etc/sudoers`, `/etc/sudoers.d/`, `/etc/passwd`, `/etc/shadow`, `/etc/group`, and `/etc/ssh/sshd_config` so Docker host container noise does not flood `audit.log`.
- **Wazuh FIM (`whodata="yes"`):** Monitors `/etc/sudoers.d` via `auditd` `wazuh_fim` rules (`S08`) so events include the acting UID, EUID, and process binary.

## 4. SIEM Archiving (`logall_json`)

On `detlab-wazuh-manager`, `<logall_json>yes</logall_json>` combined with Filebeat's `wazuh.archives.enabled: true` writes **all** received events (not just rule matches) to `/var/ossec/logs/archives/archives.json` and indexes them under `wazuh-archives-*`. This separation allows automated validation to prove whether a missed detection was caused by missing telemetry (**Collection failure**) or flawed rule logic (**Matching failure**).

## 5. Empirical Phase 3 Telemetry Observations

1. **Windows 11 WFP Port-Probe Events (`S06`):** Closed-port TCP connection attempts against firewalled `detlab-win11` produce **Security Event `5152`** (`Filtering Platform Packet Drop`) under failure-only WFP auditing.
2. **Air-Gapped Win32 DNS Logging (`S07`):** Invoking `[System.Net.Dns]::GetHostAddresses()` against RFC 6761 `.invalid` labels emits **Sysmon Event `22`** (`DnsQuery`) via `Dnsapi.dll` ETW even when the Windows VM has no upstream gateway or DNS server.
3. **Linux Kernel Audit Watch Precedence (`S08`):** When `/etc/audit/rules.d/detlab.rules` registers `-w /etc/sudoers.d -p wa -k detlab_sudoers` ahead of Wazuh's dynamic `-k wazuh_fim` watch on the same inode, `auditd` tags records with `detlab_sudoers` (decoded by Wazuh's `auditd` decoder).
4. **Script-Block Reflection & Orchestration Lineage (`S02`–`S10`):** Because PowerShell `4104` logs executed script blocks verbatim, automated telemetry verification in [`scripts/Verify-Phase3.ps1`](../scripts/Verify-Phase3.ps1) scopes assertions explicitly by target channel/decoder and Event ID rather than raw keyword search alone.
