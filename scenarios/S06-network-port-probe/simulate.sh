#!/usr/bin/env bash
# S06 Safe Telemetry Probe: connects from detlab-wazuh (192.168.56.110) strictly to
# 8 fixed closed ports (59201..59208) on detlab-win11 (192.168.56.120) so Windows
# Filtering Platform logs blocked inbound port-probe events without running port scanners.
set -euo pipefail

if [ "$(hostname)" != "detlab-wazuh" ]; then
  echo "Refusing to run outside detlab-wazuh" >&2
  exit 1
fi

TARGET_IP="192.168.56.120"
python3 - "$TARGET_IP" <<'PY'
import ipaddress, socket, sys

target = sys.argv[1]
if ipaddress.ip_address(target) not in ipaddress.ip_network("192.168.56.0/24"):
    raise SystemExit(f"Target {target} outside lab allowlist 192.168.56.0/24")

for port in range(59201, 59209):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.2)
    try:
        s.connect_ex((target, port))
    finally:
        s.close()
print(f"[S06] Completed 8 bounded TCP closed-port probes against {target}:59201-59208")
PY
