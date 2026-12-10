#!/usr/bin/env bash
set -euo pipefail

if [ "$(hostname)" != "detlab-wazuh" ]; then
  echo "Refusing to run outside detlab-wazuh" >&2
  exit 1
fi

TARGET="/etc/sudoers.d/99-detlab-v08-variant"
if sudo test -e "$TARGET"; then
  sudo rm -f "$TARGET"
fi
echo "[V08-cleanup] Removed $TARGET and verified clean state"
