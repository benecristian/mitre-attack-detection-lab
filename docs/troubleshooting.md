# Troubleshooting Guide

## 1. VirtualBox runs slowly or fails to start 64-bit VMs (`HypervisorPresent = True`)

- **Cause:** Docker Desktop, WSL 2, Windows Sandbox, or Windows *Core Isolation -> Memory Integrity* activates the Windows Hypervisor Platform (`HypervisorPresent = True`), forcing VirtualBox to run under Hyper-V emulation.
- **Check:** `(Get-CimInstance Win32_ComputerSystem).HypervisorPresent`
- **Resolution:** Keep Docker inside the Ubuntu VM rather than installing Docker Desktop/WSL2 on the laptop host (see [ADR-001](adr/001-virtualbox-over-docker-desktop.md)).

## 2. `docker compose pull` times out reaching `registry-1.docker.io`

- **Symptom:** `dial tcp ...:443: i/o timeout` while pulling Wazuh images on campus/restricted networks, even though GitHub and other HTTPS sites work.
- **Resolution:** `cloud-init` configures `/etc/docker/daemon.json` with `"registry-mirrors": ["https://mirror.gcr.io"]`, which mirrors official Docker Hub images over Google's public pull-through cache. Verify on the VM with `docker info | grep -A2 "Registry Mirrors"`.

## 3. Wazuh Indexer crash-loops on startup

- **Symptom:** `detlab-wazuh-indexer` exits repeatedly with `max virtual memory areas vm.max_map_count [65530] is too low`.
- **Resolution:** Confirm `/etc/sysctl.d/99-wazuh-indexer.conf` sets `vm.max_map_count=262144` and apply via `sudo sysctl --system`.

## 4. `VBoxManage storageattach ... VERR_PDM_MEDIA_LOCKED` on `seed.iso`

- **Cause:** Ubuntu holds `/dev/sr0` briefly while `cloud-init` completes.
- **Impact:** Harmless (`cloud-init` writes `/var/lib/cloud/instance/sem` so it will not re-run). `New-WazuhVM.ps1` uses `--forceunmount` and continues if the drive stays locked while running; it ejects cleanly on next VM stop.

## 5. PowerShell `NativeCommandError` when capturing native CLI output

- **Cause:** Windows PowerShell 5.1 converts `stderr` output captured via `2>&1` into `ErrorRecord` objects, which terminate execution whenever `$ErrorActionPreference = 'Stop'` is active.
- **Resolution:** All helpers in `infrastructure/lab-config.ps1` (`Invoke-VBox`, `Invoke-WazuhVMSsh`, `Copy-ToWazuhVM`) temporarily scope `$ErrorActionPreference = 'Continue'` around native commands and validate `$LASTEXITCODE` explicitly.

## 6. Windows 11 VM setup stops with hardware check error

- **Cause:** UEFI, Secure Boot, or vTPM 2.0 was not initialized on the VM.
- **Resolution:** Verify `New-WindowsVM.ps1` ran `--firmware efi --tpm-type 2.0` and all four `VBoxManage modifynvram` commands (`inituefivarstore`, `enrollmssignatures`, `enrollorclpk`, `secureboot --enable`), and verify at least 4096 MB RAM and 2 vCPUs are assigned.

## 7. Timestamps drift after restoring a VirtualBox snapshot

- **Cause:** Snapshots freeze the guest clock at capture time.
- **Resolution:** After `Manage-Lab.ps1 -Action revert`, wait ~15 seconds for VirtualBox Guest Additions / `chrony` to re-sync UTC time, or force sync on Ubuntu (`sudo chronyc makestep`) and Windows (`w32tm /resync`).
