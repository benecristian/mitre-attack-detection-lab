"""Unit tests for detection metrics, Markdown reports, and CLI commands."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from detlab.cli import main as cli_main
from detlab.models import ScenarioValidationRecord
from detlab.parsers.normalizer import load_events_from_json_file
from detlab.reporting.charts import generate_evaluation_charts
from detlab.reporting.markdown import (
    render_evaluation_markdown,
    render_incident_draft_markdown,
)
from detlab.reporting.metrics import calculate_metrics, load_validation_records

REPO_ROOT = Path(__file__).resolve().parents[2]
PHASE4_DIR = REPO_ROOT / "tests" / "fixtures" / "phase4_alerts"


def _rec(
    sid: str,
    *,
    positive: bool = True,
    matched: bool = True,
    alerted: bool = True,
    mitre: bool = True,
) -> ScenarioValidationRecord:
    return ScenarioValidationRecord(
        scenario_id=sid,
        case_label="primary-sim" if positive else "benign-twin",
        expected_positive=positive,
        expected_rule_id="100101",
        expected_mitre_ids=("T1110",),
        event_generated=True,
        telemetry_collected=True,
        rule_matched=matched,
        alert_generated=alerted,
        mitre_mapped=mitre,
    )


def test_calculate_metrics_math_and_edge_cases() -> None:
    # 3 TP, 1 FN, 1 FP, 2 clean benign -> P=3/4=0.75, R=3/4=0.75, F1=0.75
    records = [
        _rec("S01", positive=True, matched=True, alerted=True),
        _rec("S02", positive=True, matched=True, alerted=True),
        _rec("S03", positive=True, matched=True, alerted=True),
        _rec("S04", positive=True, matched=False, alerted=False, mitre=False),
        _rec("S01", positive=False, matched=True, alerted=True),   # FP
        _rec("S02", positive=False, matched=False, alerted=False),  # clean benign
        _rec("S03", positive=False, matched=False, alerted=False),  # clean benign
    ]
    summary = calculate_metrics(records)
    assert summary.true_positives == 3
    assert summary.false_negatives == 1
    assert summary.false_positives == 1
    assert summary.benign_pass_count == 2
    assert summary.precision == pytest.approx(0.75)
    assert summary.recall == pytest.approx(0.75)
    assert summary.f1_score == pytest.approx(0.75)
    assert summary.stage_pass_rates["G_event_generated"] == pytest.approx(1.0)
    assert summary.stage_pass_rates["M_rule_matched"] == pytest.approx(0.75)
    assert len(summary.limitations) >= 3

    # Empty list must return None for undefined ratios, never ZeroDivisionError
    empty = calculate_metrics([])
    assert empty.precision is None
    assert empty.recall is None
    assert empty.f1_score is None


def test_render_markdown_evaluation_and_incident_draft() -> None:
    records = [_rec("S01", positive=True), _rec("S01", positive=False, matched=False, alerted=False)]
    summary = calculate_metrics(records)
    eval_md = render_evaluation_markdown(records, summary)
    assert "# Detection Engineering Evaluation Report" in eval_md
    assert "Precision" in eval_md
    assert "Metric Limitations" in eval_md

    s03_alert = load_events_from_json_file(PHASE4_DIR / "S03.json")[0]
    inc_md = render_incident_draft_markdown(s03_alert, incident_id="INC-2026-001", scenario_id="S03")
    assert "# Incident Investigation Report — INC-2026-001 (`S03`)" in inc_md
    assert "`100103`" in inc_md
    assert "`T1136`" in inc_md and "`T1098`" in inc_md
    assert "S-1-5-32-544" in inc_md


def test_cli_offline_subcommands(tmp_path: Path) -> None:
    assert cli_main(["validate-rules", "--repo-root", str(REPO_ROOT)]) == 0

    nav_out = tmp_path / "navigator.json"
    assert (
        cli_main(
            [
                "coverage",
                "--repo-root",
                str(REPO_ROOT),
                "--from-alerts-dir",
                str(PHASE4_DIR),
                "--export-navigator",
                str(nav_out),
            ]
        )
        == 0
    )
    assert nav_out.is_file()

    # Metrics CLI with temporary run ledger
    ledger = tmp_path / "run.json"
    ledger.write_text(
        json.dumps(
            {
                "records": [
                    {
                        "scenario_id": "S02",
                        "case_label": "primary-sim",
                        "expected_positive": True,
                        "expected_rule_id": "100102",
                        "expected_mitre_ids": ["T1059"],
                        "event_generated": True,
                        "telemetry_collected": True,
                        "rule_matched": True,
                        "alert_generated": True,
                        "mitre_mapped": True,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    md_out = tmp_path / "eval.md"
    assert cli_main(["metrics", "--input", str(ledger), "--out", str(md_out), "--include-coverage", "--repo-root", str(REPO_ROOT)]) == 0
    assert md_out.is_file()

    inc_out = tmp_path / "inc.md"
    assert (
        cli_main(
            [
                "incident-draft",
                "--alert",
                str(PHASE4_DIR / "S03.json"),
                "--scenario",
                "S03",
                "--incident-id",
                "INC-TEST",
                "--out",
                str(inc_out),
            ]
        )
        == 0
    )
    assert inc_out.is_file()


def test_phase6_recorded_ledger_and_chart_generation(tmp_path: Path) -> None:
    latest = REPO_ROOT / "datasets" / "runs" / "latest.json"
    assert latest.is_file()
    records = load_validation_records(latest)
    assert len(records) == 25
    summary = calculate_metrics(records)
    assert summary.total_positive_cases == 15
    assert summary.total_benign_cases == 10
    assert summary.true_positives == 13
    assert summary.false_negatives == 2
    assert summary.false_positives == 0

    charts = generate_evaluation_charts(records, tmp_path / "charts")
    assert len(charts) == 2
    assert all(p.is_file() and p.stat().st_size > 1000 for p in charts)

