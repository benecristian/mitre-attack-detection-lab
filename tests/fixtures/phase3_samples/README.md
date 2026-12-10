# Phase 3 Golden Telemetry Fixtures

Each `<ID>.json` document in this folder is a single real Wazuh archive record (`wazuh-archives-4.x-*`) captured live during `scripts/Verify-Phase3.ps1` execution against the isolated `detlab-wazuh` (`192.168.56.110`) and `detlab-win11` (`192.168.56.120`) virtual machines.

- Scoped strictly to the target decoder/channel and Event ID specified in `scenarios/<slug>/scenario.yaml`.
- Contains only disposable lab hostnames (`detlab-wazuh`, `DETLAB-WIN11`), account `detlab`, and `192.168.56.0/24` addresses — zero host PII or credentials.
- Consumed in Phases 4 and 5 for offline Sigma evaluation and `wazuh-logtest` parity tests.
