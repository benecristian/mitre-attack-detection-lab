"""Markdown report generators for evaluation runs and SOC incident investigations."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from detlab.mitre_mapping.attack import map_alert_to_attack
from detlab.models import (
    AttackTechniqueCoverage,
    MetricsSummary,
    NormalizedEvent,
    ScenarioValidationRecord,
)


def _fmt_pct(value: float | None) -> str:
    return "N/A" if value is None else f"{value * 100:.1f}%"


def _fmt_bool(value: bool) -> str:
    return "PASS" if value else "FAIL"


def render_evaluation_markdown(
    records: list[ScenarioValidationRecord],
    summary: MetricsSummary,
    coverage: list[AttackTechniqueCoverage] | None = None,
    *,
    run_title: str = "Detection Engineering Evaluation Report",
    generated_at: datetime | None = None,
    idle_baseline: dict[str, Any] | None = None,
    ruleset_fingerprint: dict[str, str] | None = None,
) -> str:
    """Render a professional Markdown evaluation report from recorded test results."""
    from detlab.reporting.metrics import calculate_metrics

    ts = (generated_at or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M:%SZ")
    lines: list[str] = [
        f"# {run_title}",
        "",
        f"- **Generated (UTC):** `{ts}`",
        f"- **Positive Simulation Cases:** `{summary.total_positive_cases}`",
        f"- **Benign Twin / Negative Cases:** `{summary.total_benign_cases}`",
    ]
    if ruleset_fingerprint:
        lines.append(
            f"- **Frozen Wazuh Ruleset SHA-256:** `{ruleset_fingerprint.get('wazuh_xml_sha256', 'N/A')[:16]}...`"
        )
    lines.extend(
        [
            "",
            "## 1. Aggregate Detection Metrics",
            "",
            "| Metric | Value |",
            "|---|---:|",
            f"| True Positives (TP) | {summary.true_positives} |",
            f"| False Negatives (FN) | {summary.false_negatives} |",
            f"| False Positives (FP) | {summary.false_positives} |",
            f"| Benign Cases Passing (0 FP) | {summary.benign_pass_count} / {summary.total_benign_cases} |",
            f"| Precision (`TP / (TP + FP)`) | {_fmt_pct(summary.precision)} |",
            f"| Recall (`TP / (TP + FN)`) | {_fmt_pct(summary.recall)} |",
            f"| F1-Score | {_fmt_pct(summary.f1_score)} |",
        ]
    )

    # Suite breakdown when held-out variants are included alongside primary scenarios
    primary_pos = [r for r in records if r.expected_positive and not r.case_label.startswith("variant-")]
    variant_pos = [r for r in records if r.expected_positive and r.case_label.startswith("variant-")]
    benigns = [r for r in records if not r.expected_positive]
    if primary_pos and variant_pos:
        mp = calculate_metrics(primary_pos + benigns)
        mv = calculate_metrics(variant_pos + benigns)
        lines.extend(
            [
                "",
                "### Suite Breakdown (Primary Scenarios vs. Held-Out Variants)",
                "",
                "| Suite | Positives | TP | FN | FP | Precision | Recall | F1-Score |",
                "|---|---:|---:|---:|---:|---:|---:|---:|",
                f"| Primary Scenarios (`S01`–`S10`) + Benign Twins | {mp.total_positive_cases} | {mp.true_positives} | {mp.false_negatives} | {mp.false_positives} | {_fmt_pct(mp.precision)} | {_fmt_pct(mp.recall)} | {_fmt_pct(mp.f1_score)} |",
                f"| Held-Out Variants (`V02`, `V04`, `V07`, `V08`, `V10`) + Benign Twins | {mv.total_positive_cases} | {mv.true_positives} | {mv.false_negatives} | {mv.false_positives} | {_fmt_pct(mv.precision)} | {_fmt_pct(mv.recall)} | {_fmt_pct(mv.f1_score)} |",
                f"| **Combined Evaluation Suite** | **{summary.total_positive_cases}** | **{summary.true_positives}** | **{summary.false_negatives}** | **{summary.false_positives}** | **{_fmt_pct(summary.precision)}** | **{_fmt_pct(summary.recall)}** | **{_fmt_pct(summary.f1_score)}** |",
            ]
        )

    if idle_baseline:
        lines.extend(
            [
                "",
                "### Idle Background Noise Baseline",
                "",
                "| Baseline Metric | Measured Value |",
                "|---|---:|",
                f"| Observation Window (UTC) | `{idle_baseline.get('start_utc', '-')}` to `{idle_baseline.get('end_utc', '-')}` (`{idle_baseline.get('duration_seconds', 0)}s`) |",
                f"| Total Archived Telemetry Events (`wazuh-archives-*`) | {idle_baseline.get('archived_total', 0)} |",
                f"| Archived Events — `detlab-win11` | {idle_baseline.get('archived_win11', 0)} |",
                f"| Archived Events — `detlab-linux-endpoint` | {idle_baseline.get('archived_linux', 0)} |",
                f"| Custom Rule False Positives (`100101`–`100199`) | **{idle_baseline.get('custom_fp_alerts', 0)}** |",
            ]
        )

    lines.extend(
        [
            "",
            "## 2. Five-Stage Pipeline Pass Rates (Positive Cases)",
            "",
            "| Pipeline Stage | Pass Rate |",
            "|---|---:|",
            f"| Stage G — Event Generated | {_fmt_pct(summary.stage_pass_rates['G_event_generated'])} |",
            f"| Stage C — Telemetry Collected (`wazuh-archives-*`) | {_fmt_pct(summary.stage_pass_rates['C_telemetry_collected'])} |",
            f"| Stage M — Detection Rule Matched | {_fmt_pct(summary.stage_pass_rates['M_rule_matched'])} |",
            f"| Stage A — Alert Generated (`wazuh-alerts-*`) | {_fmt_pct(summary.stage_pass_rates['A_alert_generated'])} |",
            f"| Stage T — MITRE ATT&CK Mapped | {_fmt_pct(summary.stage_pass_rates['T_mitre_mapped'])} |",
            "",
            "## 3. Per-Case Validation Ledger",
            "",
            "| Scenario | Case | Expected | Rule | G | C | M | A | T | Outcome | Notes |",
            "|---|---|---|---|---|---|---|---|---|---|---|",
        ]
    )

    for rec in records:
        exp_label = "Positive" if rec.expected_positive else "Benign"
        lines.append(
            f"| `{rec.scenario_id}` | `{rec.case_label}` | {exp_label} | `{rec.expected_rule_id}` | "
            f"{_fmt_bool(rec.event_generated)} | {_fmt_bool(rec.telemetry_collected)} | "
            f"{_fmt_bool(rec.rule_matched)} | {_fmt_bool(rec.alert_generated)} | "
            f"{_fmt_bool(rec.mitre_mapped)} | **{rec.classification}** | {rec.notes} |"
        )

    if coverage is not None:
        validated_count = sum(1 for c in coverage if c.status == "validated")
        mapped_count = sum(1 for c in coverage if c.status in ("validated", "mapped_only"))
        lines.extend(
            [
                "",
                "## 4. MITRE ATT&CK Technique Coverage",
                "",
                f"- **Mapped Techniques:** `{mapped_count}` / `{len(coverage)}`",
                f"- **Empirically Validated Techniques:** `{validated_count}` / `{len(coverage)}`",
                "",
                "| Technique | Name | Tactics | Status | Validated Scenarios |",
                "|---|---|---|---|---|",
            ]
        )
        for item in coverage:
            tactics_str = ", ".join(item.tactics) or "-"
            sc_str = ", ".join(item.validated_scenarios) or "-"
            lines.append(
                f"| `{item.technique_id}` | {item.technique_name} | {tactics_str} | `{item.status}` | {sc_str} |"
            )

    lines.extend(["", "## 5. Metric Limitations & Methodological Caveats", ""])
    for lim in summary.limitations:
        lines.append(f"- {lim}")
    lines.append("")
    return "\n".join(lines)


def render_incident_draft_markdown(
    alert: NormalizedEvent,
    *,
    incident_id: str,
    scenario_id: str,
    rule_description: str = "",
    mapping_by_wazuh_id: dict[str, dict[str, Any]] | None = None,
) -> str:
    """Generate a structured SOC incident investigation report draft from a real alert."""
    attack_items = map_alert_to_attack(alert, mapping_by_wazuh_id=mapping_by_wazuh_id)
    rule_desc = rule_description or str((alert.raw_event.get("rule") or {}).get("description", ""))
    severity_label = "Critical" if (alert.wazuh_rule_level or 0) >= 12 else (
        "High" if (alert.wazuh_rule_level or 0) >= 10 else "Medium"
    )

    lines: list[str] = [
        f"# Incident Investigation Report — {incident_id} (`{scenario_id}`)",
        "",
        "## 1. Initial Alert Summary",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Incident ID | `{incident_id}` |",
        f"| Scenario Reference | `{scenario_id}` |",
        f"| Alert Timestamp (UTC) | `{alert.timestamp.strftime('%Y-%m-%dT%H:%M:%S.%fZ')}` |",
        f"| Affected Endpoint | `{alert.agent_name}` |",
        f"| Wazuh Rule ID / Level | `{alert.wazuh_rule_id or 'N/A'}` (Level `{alert.wazuh_rule_level or 'N/A'}` — **{severity_label}**) |",
        f"| Rule Description | {rule_desc or 'N/A'} |",
        f"| Telemetry Decoder | `{alert.decoder}` (`{alert.logsource_product}/{alert.logsource_category or alert.logsource_service or 'generic'}`) |",
        "",
        "## 2. MITRE ATT&CK Mapping",
        "",
        "| Technique ID | Name | Tactics | Reference |",
        "|---|---|---|---|",
    ]
    if attack_items:
        for item in attack_items:
            lines.append(
                f"| `{item['technique_id']}` | {item['technique_name']} | "
                f"{', '.join(item['tactics']) or '-'} | {item['url']} |"
            )
    else:
        lines.append("| N/A | Unmapped | - | - |")

    lines.extend(
        [
            "",
            "## 3. Extracted Suspicious Indicators",
            "",
            "| Normalized Field | Observed Value |",
            "|---|---|",
        ]
    )
    for key in sorted(alert.fields.keys()):
        val = str(alert.fields[key]).replace("\n", " ").replace("|", "\\|")
        if len(val) > 160:
            val = val[:157] + "..."
        lines.append(f"| `{key}` | `{val}` |")

    lines.extend(
        [
            "",
            "## 4. Event Timeline",
            "",
            f"- `{alert.timestamp.strftime('%Y-%m-%dT%H:%M:%SZ')}` — Alert `{alert.wazuh_rule_id}` fired on `{alert.agent_name}`.",
            "- *[Analyst: append correlated preceding/following events from `wazuh-archives-*` here.]*",
            "",
            "## 5. Investigation Procedure & Analyst Findings",
            "",
            "1. Pivot on endpoint (`agent.name`), acting account (`SubjectUserName`/`User`/`auid`), and source IP in `wazuh-archives-*` across `[-15m, +15m]`.",
            "2. Confirm whether the observed action matches an approved change ticket or authorized administrative script.",
            "3. Inspect process lineage (`ParentImage`, `ParentCommandLine`, `Hashes`) or affected host artifacts.",
            "",
            "## 6. Recommended Containment & Remediation",
            "",
            "- *[Analyst: document host containment, credential/account rollback, and detection tuning actions.]*",
            "",
            "## 7. Lessons Learned",
            "",
            "- *[Analyst: record telemetry gaps, false-positive guardrails, and rule hardening follow-ups.]*",
            "",
        ]
    )
    return "\n".join(lines)
