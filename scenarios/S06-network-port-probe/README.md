# S06 — Multi-Port Inbound Connection Probe Against Windows Host

- **MITRE ATT&CK:** Discovery — `T1046` (Network Service Discovery)
- **Detection Paradigm:** Threshold / Cardinality (`value_count` of distinct blocked destination ports per source IP)
- **Target:** `detlab-win11` (`192.168.56.120`, probed from `192.168.56.110`)

## Behaviour & Safe Telemetry Procedure

Service enumeration touches multiple closed ports on a target host within seconds, triggering host firewall drops. `simulate.sh` enforces a strict `192.168.56.0/24` allowlist and attempts 8 bounded TCP connections (`59201..59208`) from `192.168.56.110` to `192.168.56.120` using Python's standard `socket` module. `benign.sh` checks open port `22` once.

- **Prerequisites:** Windows Defender Firewall active and Filtering Platform Packet Drop / Connection **Failure** auditing enabled on `detlab-win11`.
- **Expected Telemetry:** Windows Security WFP packet-drop records on `detlab-win11` showing `SourceAddress = 192.168.56.110` and `DestPort` in `59201..59208`.
- **False-Positive Considerations:** Health-check agents or misconfigured internal clients retrying a single unlistening service port (mitigated by counting *distinct* destination ports rather than raw packet volume).
- **Investigation Steps:** Group WFP drop events by `SourceAddress`, count distinct `DestPort`, check whether any connection subsequently succeeded against open ports (`22`, `445`), and verify NAT boundaries.
- **Cleanup & Evidence:** Stateless (`cleanup.sh`). Save archived WFP drop JSON events.
