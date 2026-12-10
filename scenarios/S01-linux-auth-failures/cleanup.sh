#!/usr/bin/env bash
# S01 Cleanup: stateless synthetic log probe; verifies no test account exists.
set -euo pipefail

if id detlab_s01_probe >/dev/null 2>&1; then
  echo "Unexpected user detlab_s01_probe present" >&2
  exit 1
fi
echo "[S01-cleanup] Verified clean state"
