# Installation and Deployment Guide

This guide builds the **MITRE ATT&CK Detection Engineering Lab** cleanly on a Windows 10/11 personal laptop using **VirtualBox 7.2+** without installing Docker Desktop, WSL 2, or Hyper-V on the host operating system (see [ADR-001](adr/001-virtualbox-over-docker-desktop.md)).

## 1. Host Hygiene Guarantees

- **No administrator privileges on your laptop host.** All scripts use standard user VirtualBox CLI calls and an isolated Python virtual environment (`.venv`).
- **No modifications to host Defender, firewall, or `~/.ssh`.** Lab SSH keys, `known_hosts`, generated passwords, and downloaded images live exclusively under `%USERPROFILE%\.detlab\`.
- **Clean removal at any time:** `infrastructure\virtualbox\Remove-Lab.ps1` deletes only VirtualBox VMs inside the `/detlab` group (`detlab-wazuh`, `detlab-win11`), leaving any pre-existing VMs untouched.

## 2. Pinned Versions and Software Baseline

| Component | Pinned Version / Source | Notes |
|---|---|---|
| VirtualBox | `7.2.2` (7.x supported) | Hyper-V must be disabled (`HypervisorPresent: False`) |
| Python (host) | `3.12.10` | Project dependencies installed into `.venv` |
| Ubuntu SIEM VM | Ubuntu Server `24.04` LTS cloud image (SHA-256 verified against Canonical `SHA256SUMS`) | Runs Docker Engine, Wazuh, Linux endpoint agent, and attacker container |
| Wazuh Stack | `4.14.11` (`wazuh/wazuh-manager`, `wazuh/wazuh-indexer`, `wazuh/wazuh-dashboard`) | Single-node Compose deployment; indexer heap capped at `1g` |
| Wazuh Agents | `4.14.11-1` (Linux APT & Windows MSI) | Enrolled over TLS/authd (`1515/tcp`), events over AES (`1514/tcp`) |
| Endpoint VM | Windows 11 Enterprise 90-day Evaluation (`en-US`, x64) | UEFI + Secure Boot + VirtualBox vTPM 2.0 |
| Sysmon | Microsoft Sysinternals Sysmon (`schemaversion="4.90"`) | Custom configuration in `infrastructure/windows/sysmon/sysmon-config.xml` |

## 3. Host Prerequisites Check

Run these read-only checks from PowerShell on the Windows host:

```powershell
# 1. Confirm Hyper-V is inactive (VirtualBox native speed)
(Get-CimInstance Win32_ComputerSystem).HypervisorPresent   # Expect: False

# 2. Confirm VirtualBox host-only adapter 192.168.56.1/24 exists
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" list hostonlyifs

# 3. Create project Python virtual environment
py -3.12 -m venv .venv
.\.venv\Scripts\pip install -r requirements-dev.txt
```

## 4. Build Step by Step

### Step 1: Provision the Ubuntu Wazuh VM (`detlab-wazuh`)

```powershell
powershell -ExecutionPolicy Bypass -File infrastructure\virtualbox\New-WazuhVM.ps1
```

This script generates a dedicated Ed25519 key in `%USERPROFILE%\.detlab\ssh\`, downloads and verifies the Ubuntu 24.04 OVA, creates a `cloud-init` seed ISO, resizes the VDI disk to 50 GB, attaches NAT + host-only (`192.168.56.110`), sets `vm.max_map_count=262144`, configures `mirror.gcr.io` as a Docker Hub pull-through mirror, and waits for `docker`, `auditd`, and `chrony` to come up.

### Step 2: Deploy Wazuh `4.14.11`

```powershell
powershell -ExecutionPolicy Bypass -File infrastructure\wazuh\Deploy-Wazuh.ps1
```

All credentials (`admin`, `kibanaserver`, `wazuh-wui`, `readall`, cluster key) are randomly generated into `%USERPROFILE%\.detlab\secrets\wazuh-secrets.json`. Ports `443`, `1514`, `1515`, `9200`, and `55000` bind **strictly to `192.168.56.110`**.

### Step 3: Configure the Linux Endpoint & Attacker Container

```powershell
powershell -ExecutionPolicy Bypass -File infrastructure\linux\Deploy-LinuxEndpoint.ps1
```

Installs scoped `auditd` rules, enrolls `detlab-linux-endpoint` into Wazuh, enables `whodata` FIM on `/etc/sudoers.d`, and builds the `detlab-attacker:latest` Docker image (`nmap`, `openssh-client`, `sshpass`, `smbclient`).

### Step 4: Provision the Windows 11 Endpoint (`detlab-win11`)

Run the unattended installer script (it automatically caches the official Microsoft Windows 11 Enterprise LTSC Evaluation ISO, Sysmon, Win32-OpenSSH, and Wazuh Agent MSI into `%USERPROFILE%\.detlab\downloads\` and provisions the VM headless and air-gapped):

```powershell
powershell -ExecutionPolicy Bypass -File infrastructure\virtualbox\New-WindowsVM.ps1
```

Once setup completes (`FirstLogonCommands` runs `Configure-WindowsTelemetry.ps1` offline from the setup ISO), Windows 11 comes online at `192.168.56.120` with UTC clock, Advanced Audit Policy, PowerShell Script Block Logging, Sysmon, Wazuh Agent, and key-only OpenSSH Server.

### Step 5: Isolate and Snapshot Clean Baseline

Before running any simulations, disconnect Windows 11's NAT adapter and take clean baseline snapshots of both VMs:

```powershell
powershell -ExecutionPolicy Bypass -File infrastructure\virtualbox\Manage-Lab.ps1 -Action isolate-windows
powershell -ExecutionPolicy Bypass -File infrastructure\virtualbox\Manage-Lab.ps1 -Action snapshot
```

## 5. Verification

Run the automated Phase 2 check:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\Verify-Phase2.ps1
```

## 6. Daily Operations and Teardown

- Start / stop lab VMs: `Manage-Lab.ps1 -Action start` / `-Action stop`
- Revert to clean state after experiments: `Manage-Lab.ps1 -Action revert`
- Remove all lab VMs (and optionally `%USERPROFILE%\.detlab`):

```powershell
powershell -ExecutionPolicy Bypass -File infrastructure\virtualbox\Remove-Lab.ps1 -PurgeState
```
