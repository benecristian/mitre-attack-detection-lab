#!/usr/bin/env bash
# S01 Safe Telemetry Probe: emits 6 synthetic sshd authentication-failure records
# locally on detlab-wazuh to validate threshold detection without network brute-forcing.
set -euo pipefail

if [ "$(hostname)" != "detlab-wazuh" ]; then
  echo "Refusing to run outside detlab-wazuh" >&2
  exit 1
fi

RUN_ID="${DETLAB_RUN_ID:-manual}"
for port in 51101 51102 51103 51104 51105 51106; do
  logger -p auth.warning -t "sshd[$$]" \
    "Failed password for invalid user detlab_s01_probe from 192.168.56.110 port ${port} ssh2"
done
echo "[S01] Emitted 6 synthetic sshd failure events (run=${RUN_ID})"
