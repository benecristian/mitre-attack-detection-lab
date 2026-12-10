# Phase 4 Verified Custom Alert Fixtures

Each `<ID>.json` document in this folder is a real Wazuh alert record (`wazuh-alerts-4.x-*`) captured live during `scripts/Verify-Phase4.ps1` execution after deploying `detection-rules/wazuh/100100-custom-detections.xml`.

- Each fixture verifies that the corresponding custom rule (`100101`–`100110`) triggered with the expected MITRE ATT&CK technique IDs (`rule.mitre.id`).
- Contains only disposable lab hostnames (`detlab-wazuh`, `DETLAB-WIN11`), account `detlab`, and `192.168.56.0/24` / `127.0.0.1` addresses — zero host PII or real credentials.
- Consumed in Phase 5 unit/integration tests and Phase 7 SOC incident investigation reports.
