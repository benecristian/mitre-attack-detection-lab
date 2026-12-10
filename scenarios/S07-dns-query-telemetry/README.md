# S07 — High-Entropy Subdomain DNS Queries

- **MITRE ATT&CK:** Command and Control — `T1071` (Application Layer Protocol)
- **Detection Paradigm:** Behaviour + Threshold (subdomain label length / query burst per parent domain)
- **Target:** `detlab-win11` (`192.168.56.120`, air-gapped)

## Behaviour & Safe Telemetry Procedure

DNS-based C2 and data encoding pack long hexadecimal or Base32/Base64 strings into subdomain labels. `simulate.ps1` calls `[System.Net.Dns]::GetHostAddresses()` (which exercises `Dnsapi.dll` ETW rather than bypassing it like `nslookup`) against four 40-character hex labels under RFC 6761 `.invalid`. Because `detlab-win11` is air-gapped, no traffic reaches external resolvers. `benign.ps1` queries `portal.example.invalid`.

- **Prerequisites:** Sysmon DNS Query logging enabled on `detlab-win11`.
- **Expected Telemetry:** Sysmon DNS query events containing `QueryName` (`*.telemetry-check.invalid`) and initiating `Image` (`powershell.exe`).
- **False-Positive Considerations:** CDN, anti-spam DNSBL, or cloud telemetry domains that encode long tokens in subdomains.
- **Investigation Steps:** Measure subdomain entropy and unique-query cardinality per base domain, identify the querying `Image` via Sysmon, and check host isolation.
- **Cleanup & Evidence:** `cleanup.ps1` flushes the local DNS client cache. Save archived Sysmon DNS JSON records.
