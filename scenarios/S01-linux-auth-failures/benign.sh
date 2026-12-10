#!/usr/bin/env bash
# S01 Benign Twin: single isolated typo failure below brute-force threshold (<5).
set -euo pipefail

if [ "$(hostname)" != "detlab-wazuh" ]; then
  echo "Refusing to run outside detlab-wazuh" >&2
  exit 1
fi

logger -p auth.warning -t "sshd[$$]" \
  "Failed password for invalid user detlab_benign_typo from 192.168.56.110 port 51999 ssh2"
echo "[S01-benign] Emitted 1 isolated failure event"
