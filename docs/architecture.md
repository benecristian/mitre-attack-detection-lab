# Lab Architecture

## 1. Design Goals

The **MITRE ATT&CK Detection Engineering Lab** simulates adversary telemetry in a strictly isolated VirtualBox environment on a single personal laptop (16 GB RAM, AMD Ryzen 5 4600H), forwards logs to a centralized Wazuh SIEM, evaluates portable Sigma detections alongside Wazuh rules, and measures detection precision, recall, and ATT&CK coverage against documented ground truth.

## 2. Network and Component Topology

```mermaid
flowchart LR
    subgraph HOST["Laptop Host: Windows 10 Pro (192.168.56.1)"]
        PY["detlab Python tooling + pytest + Git"]
        BR["Browser"]
    end

    subgraph LAB["VirtualBox Host-Only Network: 192.168.56.0/24 (isolated during tests)"]
        subgraph VM1["VM1: detlab-wazuh — Ubuntu 24.04 (192.168.56.110, 6 GB RAM)"]
            subgraph DOC["Docker Engine (mirror.gcr.io fallback)"]
                MGR["wazuh.manager 4.14.11<br/>1514/tcp, 1515/tcp, 55000/tcp"]
                IDX["wazuh.indexer 4.14.11<br/>OpenSearch :9200 (1 GB heap)"]
                DSH["wazuh.dashboard 4.14.11<br/>HTTPS :443"]
                ATK["detlab-attacker container<br/>nmap, sshpass, smbclient"]
            end
            LAGT["wazuh-agent 4.14.11<br/>(detlab-linux-endpoint)"]
            LSRC["sshd + auditd + FIM whodata"]
        end

        subgraph VM2["VM2: detlab-win11 — Windows 11 Eval (192.168.56.120, 4 GB RAM)"]
            SIM["Simulation + cleanup scripts"]
            SYS["Sysmon v15 (schema 4.90)"]
            AUD["Advanced Audit Policy + PowerShell 4104"]
            WFP["Defender Firewall (WFP drop/block)"]
            WAGT["wazuh-agent 4.14.11<br/>(detlab-win11)"]
        end
    end

    NAT["VirtualBox NAT (setup/updates only; disconnected on Windows during runs)"]

    SIM --> SYS --> WAGT
    SIM --> AUD --> WAGT
    WFP --> AUD
    LSRC --> LAGT
    WAGT -- "1514/tcp encrypted" --> MGR
    LAGT -- "1514/tcp encrypted" --> MGR
    MGR -- "alerts + archives (Filebeat)" --> IDX
    DSH --> IDX
    BR -- "443/tcp" --> DSH
    PY -- "55000/tcp API & logtest" --> MGR
    PY -- "9200/tcp readall" --> IDX
    ATK -- "port scan / SMB spray" --> WFP
    ATK -- "SSH brute force" --> LSRC
    VM1 -.-> NAT
    VM2 -.-> NAT
```

## 3. Communication Flows and Security Boundaries

| Flow | Port / Protocol | Binding / Isolation |
|---|---|---|
| Agent enrollment (`wazuh-authd`) | `1515/tcp` (TLS) | Bound strictly to `192.168.56.110` |
| Agent telemetry (`ossec-remoted`) | `1514/tcp` (AES) | Bound strictly to `192.168.56.110` |
| OpenSearch Indexer (`wazuh.indexer`) | `9200/tcp` (HTTPS, CA verified) | Bound strictly to `192.168.56.110`; host tooling uses `readall` RBAC user |
| Wazuh Manager API (`wazuh.manager`) | `55000/tcp` (HTTPS + JWT) | Bound strictly to `192.168.56.110` |
| Analyst UI (`wazuh.dashboard`) | `443/tcp` (HTTPS) | Bound strictly to `192.168.56.110` |
| Lab SSH administration | `22/tcp` (Ed25519 key-only) | Host-only subnet; keys stored under `%USERPROFILE%\.detlab\ssh\` |

### Deliberate NAT Attribution Behavior (`detlab-attacker`)

When `detlab-attacker` runs inside Docker on `192.168.56.110` and scans or sprays `192.168.56.120`, outbound container packets are masqueraded by Docker onto `lab0` (`192.168.56.110`). Consequently, Windows Security/WFP logs on `detlab-win11` observe `192.168.56.110` as the source IP rather than the container's internal `172.17.x.x` address — illustrating how NAT boundaries affect SOC source attribution.

## 4. Resource Allocation

| Node | Allocated RAM | vCPUs | Virtual Disk | Measured Idle Footprint (Phase 2) |
|---|---|---|---|---|
| `detlab-wazuh` (Ubuntu 24.04) | 4,352 MB (+ 2 GB swap) | 4 | 50 GB VDI | `~2.6 GiB` used (`indexer`: 1.38 GiB, `manager`: 338 MiB, `dashboard`: 188 MiB); `11 GB` / `48 GB` disk |
| `detlab-win11` (Windows 11 LTSC Eval) | 3,328 MB | 2 | 64 GB VDI | `1,684 MiB` used / `3,309 MiB` visible; `18.2 GB` / `63.1 GB` disk (air-gapped NAT) |
| Host headroom | ~7.7 GB total VM lock | — | — | Leaves comfortable free RAM on a 16 GB laptop (`HypervisorPresent: False`) |
