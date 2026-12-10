#!/usr/bin/env bash
# S08 Benign Twin: read-only sudoers syntax verification (no file writes).
set -euo pipefail

if [ "$(hostname)" != "detlab-wazuh" ]; then
  echo "Refusing to run outside detlab-wazuh" >&2
  exit 1
fi

sudo visudo -c >/dev/null
echo "[S08-benign] Completed read-only visudo check"
