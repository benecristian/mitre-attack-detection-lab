#!/usr/bin/env bash
# Runs on detlab-wazuh inside /opt/detlab/wazuh to finish the Wazuh 4.14.11
# Docker deployment (pull images, generate TLS certs, hash passwords, start stack,
# verify health and print actual resource usage).
set -euo pipefail

cd /opt/detlab/wazuh
chmod 600 .env
chmod 755 config/wazuh_cluster/entrypoint-scripts/*.sh
chmod 664 config/wazuh_dashboard/wazuh.yml

set -a
# shellcheck disable=SC1091
source .env
set +a

echo "[remote] Pulling Wazuh ${WAZUH_VERSION} images..."
docker compose pull --quiet
docker compose -f generate-indexer-certs.yml pull --quiet

if [ ! -f config/wazuh_indexer_ssl_certs/root-ca.pem ]; then
  echo "[remote] Generating TLS certificates..."
  docker compose -f generate-indexer-certs.yml run --rm generator
fi
ls -l config/wazuh_indexer_ssl_certs/ | head -n 15

echo "[remote] Hashing OpenSearch passwords into internal_users.yml..."
hash_pw() {
  docker run --rm -e PW="$1" "wazuh/wazuh-indexer:${WAZUH_VERSION}" \
    bash -c '/usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p "$PW"' \
    | grep -E '^\$2[aby]\$' | tail -n 1
}

ADMIN_HASH="$(hash_pw "$INDEXER_PASSWORD")"
KIBANA_HASH="$(hash_pw "$DASHBOARD_PASSWORD")"
READALL_HASH="$(hash_pw "$READALL_PASSWORD")"

python3 - "$ADMIN_HASH" "$KIBANA_HASH" "$READALL_HASH" <<'PY'
import sys
from pathlib import Path

admin_h, kiba_h, read_h = sys.argv[1:4]
for label, h in [("admin", admin_h), ("kibanaserver", kiba_h), ("readall", read_h)]:
    if not h.startswith("$2"):
        raise SystemExit(f"Invalid bcrypt hash generated for {label}: {h!r}")

tmpl = Path("config/wazuh_indexer/internal_users.yml.tmpl").read_text()
out = (
    tmpl.replace("__ADMIN_HASH__", admin_h)
        .replace("__KIBANASERVER_HASH__", kiba_h)
        .replace("__READALL_HASH__", read_h)
)
assert "__" not in out
p = Path("config/wazuh_indexer/internal_users.yml")
p.write_text(out)
p.chmod(0o644)
PY

echo "[remote] Starting Wazuh single-node containers..."
docker compose up -d

echo "[remote] Waiting for Indexer (:9200), Manager API (:55000), and Dashboard (:443)..."
CA="config/wazuh_indexer_ssl_certs/root-ca.pem"
ready=0
for _ in $(seq 1 72); do
  idx_ok=0; api_ok=0; dash_ok=0
  if curl -sf --cacert "$CA" --resolve "wazuh.indexer:9200:${LAB_IP}" -u "admin:${INDEXER_PASSWORD}" "https://wazuh.indexer:9200/_cluster/health" >/dev/null 2>&1; then
    idx_ok=1
  fi
  if curl -sf -k -u "wazuh-wui:${API_PASSWORD}" -X POST "https://${LAB_IP}:55000/security/user/authenticate" >/dev/null 2>&1; then
    api_ok=1
  fi
  code=$(curl -s --cacert "$CA" --resolve "wazuh.dashboard:443:${LAB_IP}" -o /dev/null -w "%{http_code}" "https://wazuh.dashboard:443/app/login" || true)
  if [ "$code" = "200" ] || [ "$code" = "302" ]; then
    dash_ok=1
  fi
  if [ "$idx_ok" = "1" ] && [ "$api_ok" = "1" ] && [ "$dash_ok" = "1" ]; then
    ready=1
    break
  fi
  sleep 5
done

if [ "$ready" != "1" ]; then
  echo "[remote] ERROR: Timed out waiting for Wazuh services." >&2
  docker compose ps
  docker compose logs --tail 40
  exit 1
fi

echo "--- Container status ---"
docker compose ps --format "table {{.Name}}\t{{.Status}}"

echo "--- Filebeat archives module ---"
docker exec detlab-wazuh-manager grep -A2 'archives:' /etc/filebeat/filebeat.yml

echo "--- Verifying SAN on indexer TLS cert ---"
openssl x509 -in config/wazuh_indexer_ssl_certs/wazuh.indexer.pem -noout -ext subjectAltName

echo "--- Verifying readall account (index search succeeds, write denied) ---"
curl -sf --cacert "$CA" --resolve "wazuh.indexer:9200:${LAB_IP}" -u "readall:${READALL_PASSWORD}" "https://wazuh.indexer:9200/wazuh-*/_search?size=0" | grep -o '"hits":{[^}]*}'
write_code=$(curl -s --cacert "$CA" --resolve "wazuh.indexer:9200:${LAB_IP}" -u "readall:${READALL_PASSWORD}" -o /dev/null -w "%{http_code}" -X PUT "https://wazuh.indexer:9200/detlab-probe-forbidden" || true)
echo "readall PUT /detlab-probe-forbidden HTTP status: $write_code"

echo "--- Verifying default demo password is rejected ---"
demo_code=$(curl -s --cacert "$CA" --resolve "wazuh.indexer:9200:${LAB_IP}" -u "admin:SecretPassword" -o /dev/null -w "%{http_code}" "https://wazuh.indexer:9200/_cluster/health" || true)
echo "admin:SecretPassword HTTP status: $demo_code"

echo "--- Container CPU / Memory usage ---"
docker stats --no-stream --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}"

echo "--- VM memory & disk ---"
free -m | head -n 2
df -h / | tail -n 1
