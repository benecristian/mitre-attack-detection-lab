#!/usr/bin/env bash
# Configures detlab-wazuh itself as a monitored Linux endpoint by installing:
#   1. Scoped auditd rules (/etc/audit/rules.d/detlab.rules)
#   2. Native wazuh-agent 4.14.11-1 enrolled to 192.168.56.110 as 'detlab-linux-endpoint'
#      with FIM whodata monitoring on sudoers and collection of auth.log + audit.log
#   3. The disposable detlab-attacker:latest Docker image for S01/S06/S09
set -euo pipefail

WAZUH_VERSION="${WAZUH_VERSION:-4.14.11}"
LAB_IP="${LAB_IP:-192.168.56.110}"
AGENT_NAME="${AGENT_NAME:-detlab-linux-endpoint}"

echo "[linux-endpoint] Installing auditd rules..."
sudo install -m 0640 /opt/detlab/linux/auditd/detlab.rules /etc/audit/rules.d/detlab.rules
sudo augenrules --load
sudo auditctl -l

echo "[linux-endpoint] Installing Wazuh ${WAZUH_VERSION} agent APT repository..."
if [ ! -f /usr/share/keyrings/wazuh.gpg ]; then
  curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH \
    | sudo gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
  sudo chmod 0644 /usr/share/keyrings/wazuh.gpg
fi
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
  | sudo tee /etc/apt/sources.list.d/wazuh.list >/dev/null
sudo apt-get update -qq

if ! dpkg -s wazuh-agent >/dev/null 2>&1; then
  sudo WAZUH_MANAGER="${LAB_IP}" WAZUH_AGENT_NAME="${AGENT_NAME}" \
    apt-get install -y -qq "wazuh-agent=${WAZUH_VERSION}-1"
fi

echo "[linux-endpoint] Configuring /var/ossec/etc/ossec.conf..."
sudo python3 - "$LAB_IP" "$AGENT_NAME" <<'PY'
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

lab_ip, agent_name = sys.argv[1], sys.argv[2]
conf_path = Path("/var/ossec/etc/ossec.conf")
raw = conf_path.read_text()

# Ensure manager IP and agent_name are set cleanly.
import re
raw = re.sub(r"<address>.*?</address>", f"<address>{lab_ip}</address>", raw, count=1)

# Add our surgical FIM block (and audit.log only if not already present in the default package config).
marker = "<!-- detlab-linux-endpoint -->"
if marker not in raw:
    audit_block = ""
    if "/var/log/audit/audit.log" not in raw:
        audit_block = """
  <localfile>
    <log_format>audit</log_format>
    <location>/var/log/audit/audit.log</location>
  </localfile>"""
    addition = f"""
  {marker}
  <syscheck>
    <directories check_all="yes" report_changes="yes" whodata="yes">/etc/sudoers.d</directories>
    <directories check_all="yes" report_changes="yes" realtime="yes">/etc/sudoers</directories>
  </syscheck>{audit_block}
</ossec_config>"""
    idx = raw.rfind("</ossec_config>")
    if idx == -1:
        raise SystemExit("Malformed ossec.conf: missing </ossec_config>")
    raw = raw[:idx] + addition
    conf_path.write_text(raw)
PY
sudo chmod 0640 /var/ossec/etc/ossec.conf
sudo chown root:wazuh /var/ossec/etc/ossec.conf

if [ ! -s /var/ossec/etc/client.keys ]; then
  echo "[linux-endpoint] Enrolling agent '${AGENT_NAME}' with ${LAB_IP}:1515..."
  sudo /var/ossec/bin/agent-auth -m "${LAB_IP}" -A "${AGENT_NAME}"
fi

sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-agent
sudo systemctl restart wazuh-agent

echo "[linux-endpoint] Waiting for agent connection..."
sleep 5
sudo grep -iE "Connected to the server|whodata|audit" /var/ossec/logs/ossec.log | tail -n 15 || true

echo "[linux-endpoint] Building detlab-attacker:latest image..."
docker build -t detlab-attacker:latest /opt/detlab/attacker
docker image ls detlab-attacker:latest
