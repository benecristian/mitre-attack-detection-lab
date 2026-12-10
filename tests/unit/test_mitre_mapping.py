"""Unit tests for MITRE ATT&CK mapping, coverage calculation, and Navigator export."""

from __future__ import annotations

import json
from pathlib import Path

from detlab.mitre_mapping.attack import (
    build_coverage_report,
    export_navigator_layer,
    map_alert_to_attack,
    parse_sigma_attack_tags,
)
from detlab.parsers.normalizer import load_events_from_json_file

REPO_ROOT = Path(__file__).resolve().parents[2]
PHASE4_DIR = REPO_ROOT / "tests" / "fixtures" / "phase4_alerts"


def test_parse_sigma_attack_tags() -> None:
    tactics, techniques = parse_sigma_attack_tags(
        ["attack.persistence", "attack.privilege-escalation", "attack.t1136", "attack.t1098"]
    )
    assert tactics == ("persistence", "privilege-escalation")
    assert techniques == ("T1098", "T1136")


def test_map_alert_to_attack_from_real_s03_alert() -> None:
    alert = load_events_from_json_file(PHASE4_DIR / "S03.json")[0]
    mapped = map_alert_to_attack(alert)
    ids = {m["technique_id"] for m in mapped}
    assert ids == {"T1098", "T1136"}
    assert all(m["url"].startswith("https://attack.mitre.org/techniques/") for m in mapped)


def test_coverage_distinguishes_mapped_vs_validated_and_exports_navigator(tmp_path: Path) -> None:
    cov = build_coverage_report(REPO_ROOT, validated_scenario_ids={"S01", "S02"})
    by_id = {c.technique_id: c for c in cov}

    assert by_id["T1110"].status == "validated"
    assert by_id["T1059"].status == "validated"
    assert by_id["T1543"].status == "mapped_only"

    out_json = tmp_path / "layer.json"
    layer = export_navigator_layer(cov, output_path=out_json)
    assert out_json.is_file()
    reloaded = json.loads(out_json.read_text(encoding="utf-8"))
    assert reloaded["versions"]["layer"] == "4.5"
    assert reloaded["domain"] == "enterprise-attack"

    t1059_entries = [t for t in layer["techniques"] if t["techniqueID"] == "T1059"]
    t1543_entries = [t for t in layer["techniques"] if t["techniqueID"] == "T1543"]
    assert t1059_entries[0]["score"] == 100
    assert t1059_entries[0]["color"] == "#2e7d32"
    assert t1543_entries[0]["score"] == 50
    assert t1543_entries[0]["color"] == "#f9a825"
