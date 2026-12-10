# ADR-001: Run Docker and Wazuh Inside an Ubuntu VirtualBox VM Instead of Docker Desktop on Windows

- **Status:** Accepted
- **Date:** 2026-12-07
- **Context:** The lab host runs Windows 10 Pro (15.4 GB usable RAM, AMD Ryzen 5 4600H, VirtualBox 7.2.2 already installed, Hyper-V currently inactive) and is the user's personal laptop.

## Decision

Deploy Docker Engine and the Wazuh 4.14.11 single-node stack inside a dedicated Ubuntu Server 24.04 LTS VirtualBox VM (`detlab-wazuh`), rather than installing Docker Desktop (WSL 2 backend) on the Windows host.

## Drivers

1. **Hypervisor performance and stability:** On Windows 10, WSL 2 and Docker Desktop activate the Windows Hypervisor Platform (`HypervisorPresent = True`). Once active, VirtualBox falls back from native AMD-V hardware virtualization to the Hyper-V execution engine, degrading guest I/O and CPU performance for the Windows 11 endpoint VM.
2. **Host hygiene and reversibility:** Keeping Docker Engine inside a disposable VM avoids adding Windows background services, virtual switches, WSL2 VHDX files, or Hyper-V kernel features to a personal laptop. Removing the VM deletes the entire Docker footprint cleanly.
3. **Deterministic memory budget:** VirtualBox caps the Linux/Wazuh VM strictly at 6,144 MB, whereas WSL 2 dynamically grows memory usage unless tuned in `.wslconfig`.
4. **Network isolation:** Both lab VMs attach to a private VirtualBox host-only subnet (`192.168.56.0/24`), cleanly separating simulated traffic from the host's physical network adapters.

## Consequences

- **Positive:** Native VirtualBox speed; fixed RAM ceiling; zero host OS side effects; full infrastructure-as-code reproducibility via `cloud-init` and Docker Compose.
- **Negative:** One extra virtualization hop for the Wazuh containers; host Python tooling reaches the Wazuh API (`55000/tcp`) and Indexer (`9200/tcp`) over the host-only interface (`192.168.56.110`) instead of `localhost`.
- **Reversibility:** High. The entire SIEM deployment is defined in `infrastructure/wazuh/` and `infrastructure/linux/cloud-init/` and could be moved to a bare-metal Linux host with minimal changes.
