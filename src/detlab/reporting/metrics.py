"""Detection accuracy metrics calculation from recorded validation runs.

Computes True Positives (TP), False Negatives (FN), False Positives (FP),
Precision, Recall, F1-score, and per-stage pipeline pass rates (G/C/M/A/T)
strictly from empirical test records without inventing data or reporting
meaningless continuous-stream Accuracy/True-Negative rates.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from detlab.exceptions import ParseError
from detlab.models import MetricsSummary, ScenarioValidationRecord

logger = logging.getLogger(__name__)

DEFAULT_METRIC_LIMITATIONS: tuple[str, ...] = (
    "Small controlled sample size (n=10 primary scenarios): single misses shift Recall by 10 percentage points.",
    "Author-bias caveat: rules validated only against author-written simulations overestimate real-world recall; held-out variants are required to test generalization.",
    "True Negatives (TN) and overall Accuracy are intentionally omitted: on continuous SIEM event streams, benign background events are unbounded and inflate Accuracy toward 99.99% even when Recall is poor.",
    "False-positive counts reflect controlled benign twins and idle lab baselines, not enterprise workstation diversity.",
)


def calculate_metrics(records: list[ScenarioValidationRecord]) -> MetricsSummary:
    """Compute detection performance metrics strictly from recorded validation outcomes."""
    positives = [r for r in records if r.expected_positive]
    benigns = [r for r in records if not r.expected_positive]

    tp = sum(1 for r in positives if r.classification == "TP")
    fn = sum(1 for r in positives if r.classification == "FN")
    fp = sum(1 for r in benigns if r.classification == "FP")
    benign_pass = sum(1 for r in benigns if r.classification == "TN_BENIGN")

    precision: float | None = (tp / (tp + fp)) if (tp + fp) > 0 else None
    recall: float | None = (tp / (tp + fn)) if (tp + fn) > 0 else None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1_score: float | None = 2.0 * precision * recall / (precision + recall)
    else:
        f1_score = None

    # 5-stage pipeline pass rates computed over positive simulation test cases
    n_pos = len(positives)
    if n_pos > 0:
        stage_rates = {
            "G_event_generated": sum(1 for r in positives if r.event_generated) / n_pos,
            "C_telemetry_collected": sum(1 for r in positives if r.telemetry_collected) / n_pos,
            "M_rule_matched": sum(1 for r in positives if r.rule_matched) / n_pos,
            "A_alert_generated": sum(1 for r in positives if r.alert_generated) / n_pos,
            "T_mitre_mapped": sum(1 for r in positives if r.mitre_mapped) / n_pos,
        }
    else:
        stage_rates = {
            "G_event_generated": 0.0,
            "C_telemetry_collected": 0.0,
            "M_rule_matched": 0.0,
            "A_alert_generated": 0.0,
            "T_mitre_mapped": 0.0,
        }

    logger.debug(
        "Computed metrics: TP=%d FN=%d FP=%d P=%s R=%s F1=%s",
        tp,
        fn,
        fp,
        precision,
        recall,
        f1_score,
    )
    return MetricsSummary(
        total_positive_cases=n_pos,
        total_benign_cases=len(benigns),
        true_positives=tp,
        false_negatives=fn,
        false_positives=fp,
        benign_pass_count=benign_pass,
        precision=precision,
        recall=recall,
        f1_score=f1_score,
        stage_pass_rates=stage_rates,
        limitations=DEFAULT_METRIC_LIMITATIONS,
    )


def load_validation_records(path: Path) -> list[ScenarioValidationRecord]:
    """Load recorded validation cases from a JSON run ledger file."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ParseError(f"Failed to read validation run file {path}: {exc}") from exc

    items = raw.get("records", raw) if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        raise ParseError(f"Validation run JSON in {path} must contain a list of records.")

    records: list[ScenarioValidationRecord] = []
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise ParseError(f"Record #{idx} in {path} is not a JSON object.")
        try:
            records.append(
                ScenarioValidationRecord(
                    scenario_id=str(item["scenario_id"]),
                    case_label=str(item["case_label"]),
                    expected_positive=bool(item["expected_positive"]),
                    expected_rule_id=str(item["expected_rule_id"]),
                    expected_mitre_ids=tuple(str(m) for m in item.get("expected_mitre_ids", [])),
                    event_generated=bool(item["event_generated"]),
                    telemetry_collected=bool(item["telemetry_collected"]),
                    rule_matched=bool(item["rule_matched"]),
                    alert_generated=bool(item["alert_generated"]),
                    mitre_mapped=bool(item["mitre_mapped"]),
                    observed_rule_ids=tuple(str(r) for r in item.get("observed_rule_ids", [])),
                    notes=str(item.get("notes", "")),
                )
            )
        except KeyError as exc:
            raise ParseError(f"Record #{idx} in {path} missing required field {exc}.") from exc
    return records
