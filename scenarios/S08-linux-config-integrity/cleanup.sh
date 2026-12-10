#!/usr/bin/env bash
# S08 Cleanup: removes comment-only sudoers.d probe file and verifies removal.
set -euo pipefail

TARGET="/etc/sudoers.d/99-detlab-s08-probe"
sudo rm -f "$TARGET"
if [ -e "$TARGET" ]; then
  echo "Failed to remove $TARGET" >&2
  exit 1
fi
echo "[S08-cleanup] Removed $TARGET and verified clean state"
