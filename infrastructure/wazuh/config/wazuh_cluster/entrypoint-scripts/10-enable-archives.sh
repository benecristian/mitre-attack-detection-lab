#!/usr/bin/env bash
# Runs inside wazuh.manager's 2-manager init hook before Filebeat starts so that
# raw events logged via <logall_json>yes</logall_json> are shipped to the
# wazuh-archives-* index across container recreations.
set -euo pipefail

FILEBEAT_CFG="/etc/filebeat/filebeat.yml"
if [ -f "$FILEBEAT_CFG" ]; then
  sed -i '/archives:/{n;s/enabled: false/enabled: true/}' "$FILEBEAT_CFG"
  echo "[detlab] enabled Filebeat wazuh archives module in $FILEBEAT_CFG"
fi
