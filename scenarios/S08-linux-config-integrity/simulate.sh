#!/usr/bin/env bash
# S08 Safe Telemetry Probe: creates a comment-only file under /etc/sudoers.d/
# validated via visudo -cf so zero sudo privileges change while FIM whodata
# and auditd record the file modification.
set -euo pipefail

if [ "$(hostname)" != "detlab-wazuh" ]; then
  echo "Refusing to run outside detlab-wazuh" >&2
  exit 1
fi

TARGET="/etc/sudoers.d/99-detlab-s08-probe"
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

printf '# detlab S08 harmless FIM integrity probe (%s)\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$TMP"
chmod 0440 "$TMP"
sudo visudo -cf "$TMP" >/dev/null
sudo install -o root -g root -m 0440 "$TMP" "$TARGET"
echo "[S08] Created comment-only file $TARGET"
