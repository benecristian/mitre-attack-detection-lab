"""Offline end-to-end integration tests across all 10 captured Phase 3/4 fixtures."""

from __future__ import annotations

from pathlib import Path

from detlab.detection.validator import validate_repository_rules
from detlab.mitre_mapping.attack import (
    build_coverage_report,
    export_navigator_layer,
    load_mapping_index,
    map_alert_to_attack,
)
from detlab.models import ScenarioValidationRecord
from detlab.parsers.normalizer import load_events_from_json_file
from detlab.reporting.markdown import (
    render_evaluation_markdown,
    render_incident_draft_markdown,
)
from detlab.reporting.metrics import calculate_metrics

REPO_ROOT = Path(__file__).resolve().parents[2]
PHASE3_DIR = REPO_ROOT / "tests" / "fixtures" / "phase3_samples"
PHASE4_DIR = REPO_ROOT / "tests" / "fixtures" / "phase4_alerts"


def test_full_offline_pipeline_across_all_ten_scenarios(tmp_path: Path) -> None:
    # 1. All repository rules, marker-ban checks, XML, and mappings pass cleanly
    val_report = validate_repository_rules(REPO_ROOT)
    assert val_report.ok, f"Validation failed: {val_report.issues}"

    # 2. Every mapped scenario has verified Phase 3 telemetry and Phase 4 custom alert
    mapping = load_mapping_index(REPO_ROOT)
    assert len(mapping) == 10
    mapping_by_wazuh = {str(m["wazuh_rule_id"]): m for m in mapping}

    records: list[ScenarioValidationRecord] = []
    validated_ids: set[str] = set()
    for entry in mapping:
        sid = str(entry["scenario_id"])
        expected_rule = str(entry["wazuh_rule_id"])
        expected_mitre = tuple(str(t).upper() for t in entry["expected_mitre_ids"])

        p3_events = load_events_from_json_file(PHASE3_DIR / f"{sid}.json")
        p4_alerts = load_events_from_json_file(PHASE4_DIR / f"{sid}.json")
        assert len(p3_events) == 1
        assert len(p4_alerts) == 1

        alert = p4_alerts[0]
        assert alert.wazuh_rule_id == expected_rule
        attack_mapped = map_alert_to_attack(alert, mapping_by_wazuh_id=mapping_by_wazuh)
        mapped_ids = {item["technique_id"] for item in attack_mapped}
        assert set(expected_mitre).issubset(mapped_ids)

        validated_ids.add(sid)
        records.append(
            ScenarioValidationRecord(
                scenario_id=sid,
                case_label="phase4-captured",
                expected_positive=True,
                expected_rule_id=expected_rule,
                expected_mitre_ids=expected_mitre,
                event_generated=True,
                telemetry_collected=True,
                rule_matched=True,
                alert_generated=True,
                mitre_mapped=True,
                observed_rule_ids=(alert.wazuh_rule_id,),
            )
        )

        # Verify incident report draft renders cleanly for every scenario
        draft = render_incident_draft_markdown(
            alert,
            incident_id=f"INC-{sid}",
            scenario_id=sid,
            mapping_by_wazuh_id=mapping_by_wazuh,
        )
        assert f"`{expected_rule}`" in draft

    # 3. Coverage & Navigator layer reflect all 10 empirically validated techniques
    coverage = build_coverage_report(REPO_ROOT, validated_scenario_ids=validated_ids)
    assert all(c.status == "validated" for c in coverage)
    layer = export_navigator_layer(coverage, output_path=tmp_path / "layer.json")
    assert len(layer["techniques"]) >= 10

    # 4. Evaluation metrics & Markdown report render without error
    summary = calculate_metrics(records)
    assert summary.true_positives == 10
    assert summary.false_negatives == 0
    assert summary.recall == 1.0
    md = render_evaluation_markdown(records, summary, coverage=coverage)
    assert "## 4. MITRE ATT&CK Technique Coverage" in md
