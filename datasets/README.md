# Datasets & Recorded Validation Ledgers

This directory stores sanitized, ground-truth-labelled evaluation ledgers captured from live lab executions (`datasets/runs/`).

## Committed Artifacts

| Path | Description |
|---|---|
| [`runs/run-20261210-143242Z.json`](runs/run-20261210-143242Z.json) | Complete empirical Phase 6 evaluation ledger (`120s` idle baseline + `10` benign twins + `10` primary scenarios + `5` held-out variants) against frozen Phase 4 rules (with SHA-256 ruleset fingerprints). |
| [`runs/latest.json`](runs/latest.json) | Latest recorded evaluation ledger consumed by `detlab metrics`, `detlab charts`, and automated `pytest` verification. |

## Related Golden Telemetry & Alert Fixtures

- [`tests/fixtures/phase3_samples/`](../tests/fixtures/phase3_samples/) — Sanitized Phase 3 Wazuh archive records (`S01.json`–`S10.json`) verifying raw telemetry arrival (`wazuh-archives-*`).
- [`tests/fixtures/phase4_alerts/`](../tests/fixtures/phase4_alerts/) — Sanitized Phase 4 custom Wazuh alert records (`100101`–`100110`) verifying rule matching and MITRE ATT&CK tags (`wazuh-alerts-*`).

## Hygiene Policy

- Large raw archives (`datasets/runs/**/raw/`) and `.evtx` dumps are excluded via `.gitignore`.
- All committed artifacts contain strictly disposable lab identifiers (`detlab-wazuh`, `DETLAB-WIN11`, `192.168.56.0/24`, `127.0.0.1`) — zero real credentials, private keys, or host PII.
