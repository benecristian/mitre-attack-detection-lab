# Security Policy and Rules of Engagement

## Authorized Scope and Safety Boundaries

This project is a **controlled detection-engineering laboratory** built strictly for defensive cybersecurity research, education, and alert validation.

1. **Isolated Lab Only:** All attack simulations and telemetry tests must target only virtual machines owned and operated locally inside the isolated VirtualBox host-only subnet (`192.168.56.0/24`). Never execute simulation scripts against production systems, university networks, or external IP addresses.
2. **Harmless Emulation:** Simulations reproduce observable adversary telemetry using built-in OS tools and harmless dummy arguments. The repository deliberately excludes real malware, exploits, credential dumping tools (e.g., Mimikatz/LSASS access), and destructive payloads.
3. **Reversible State:** Every simulation script creates prefixed artifacts (`detlab`) accompanied by a verified cleanup script and VirtualBox `clean-baseline` snapshots.
4. **No Credentials in Version Control:** Lab-specific SSH keys, TLS certificates, `.env` files, and passwords are generated locally under `%USERPROFILE%\.detlab\` and excluded via `.gitignore`.
5. **Host Integrity:** Host security controls (Windows Defender and host firewall) are left enabled and untouched on both the laptop host and lab endpoints.

## Reporting Issues

If you discover a security issue in the repository tooling or an accidentally exposed secret, please open a private report or GitHub Security Advisory rather than a public issue with exploit details.
