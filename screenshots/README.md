# Screenshots & Visual Evidence

All figures in this folder (and in [`reports/evaluation/charts/`](../reports/evaluation/charts/)) are generated strictly from **real recorded live runs** against `detlab-wazuh` (`192.168.56.110`) and `detlab-win11` (`192.168.56.120`) — zero synthetic or fabricated numbers.

| Visual | Source Data | Description |
|---|---|---|
| [`stage_pipeline_funnel.png`](stage_pipeline_funnel.png) | [`datasets/runs/latest.json`](../datasets/runs/latest.json) | Five-stage detection pipeline pass rates (`G`, `C`, `M`, `A`, `T`) comparing Primary Scenarios (`n=10`) vs. Held-Out Variants (`n=5`). |
| [`suite_metrics_comparison.png`](suite_metrics_comparison.png) | [`datasets/runs/latest.json`](../datasets/runs/latest.json) | Measured Precision, Recall, and F1-Score across Primary, Held-Out Variant, and Combined suites against frozen Phase 4 rules. |
| [`attack-coverage-matrix.png`](attack-coverage-matrix.png) | [`reports/evaluation/attack-navigator-layer.json`](../reports/evaluation/attack-navigator-layer.json) + `latest.json` | MITRE ATT&CK parent technique coverage showing Primary Validated, Variant-Resilient, and Static-Boundary Evasion outcomes. |
| [`wazuh-custom-alerts-summary.png`](wazuh-custom-alerts-summary.png) | [`tests/fixtures/phase4_alerts/`](../tests/fixtures/phase4_alerts/) | Severity, endpoint, detection paradigm, and ATT&CK technique summary across all 10 live custom Wazuh detections (`100101`–`100110`). |

## Optional: Capturing Interactive Wazuh Dashboard Screenshots

To add live browser screenshots from your own run of the Wazuh Dashboard (`https://192.168.56.110`):

1. Start both VMs: `powershell -File infrastructure\virtualbox\Manage-Lab.ps1 -Action start`.
2. Open `https://192.168.56.110` in your browser and sign in using the `admin` / `dashboard_password` credentials stored locally in `%USERPROFILE%\.detlab\secrets\wazuh-secrets.json` (never include passwords in screenshots).
3. Recommended dashboard views:
   - **Endpoints Summary:** `Endpoints` -> shows `detlab-linux-endpoint` (`001`) and `detlab-win11` (`002`) `Active`.
   - **Custom Detections:** `Threat Hunting` -> filter `rule.id: [100101 TO 100110]`.
   - **MITRE ATT&CK Dashboard:** `MITRE ATT&CK` -> `Events` / `Framework` filtered by `rule.id: [100101 TO 100110]`.
