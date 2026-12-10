#!/usr/bin/env bash
# S06 Benign Twin: single permitted TCP connection check to 192.168.56.120:22.
set -euo pipefail

if [ "$(hostname)" != "detlab-wazuh" ]; then
  echo "Refusing to run outside detlab-wazuh" >&2
  exit 1
fi

python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1.0)
try:
    s.connect_ex(("192.168.56.120", 22))
finally:
    s.close()
print("[S06-benign] Completed 1 permitted TCP connection check to 192.168.56.120:22")
PY
