#!/usr/bin/env bash
# Held-Out Variant V08 (S08 / T1548): writes a comment-only sudoers drop-in via
# `sudo tee` instead of `sudo install`, validated first via `visudo -cf`.
# Tests tool-agnostic Linux auditd syscall detection on /etc/sudoers.d/.
set -euo pipefail

if [ "$(hostname)" != "detlab-wazuh" ]; then
  echo "Refusing to run outside detlab-wazuh" >&2
  exit 1
fi

TARGET="/etc/sudoers.d/99-detlab-v08-variant"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

printf '# detlab V08 harmless tee sudoers variant (%s)\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$TMP"
chmod 0440 "$TMP"
sudo visudo -cf "$TMP" >/dev/null
cat "$TMP" | sudo tee "$TARGET" >/dev/null
sudo chmod 0440 "$TARGET"
echo "[V08] Wrote comment-only file $TARGET via sudo tee"
