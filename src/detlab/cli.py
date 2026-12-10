"""Command-line interface for the MITRE ATT&CK Detection Engineering Lab (detlab)."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import logging
from pathlib import Path
import sys
from typing import Sequence

from detlab.collectors.wazuh import WazuhClient
from detlab.config import configure_logging, find_repo_root, load_wazuh_config
from detlab.detection.evaluator import SigmaEvaluator
from detlab.detection.validator import validate_repository_rules
from detlab.exceptions import DetLabError
from detlab.mitre_mapping.attack import (
    build_coverage_report,
    export_navigator_layer,
    load_mapping_index,
)
from detlab.parsers.normalizer import load_events_from_json_file
from detlab.reporting.charts import generate_evaluation_charts
from detlab.reporting.markdown import (
    render_evaluation_markdown,
    render_incident_draft_markdown,
)
from detlab.reporting.metrics import calculate_metrics, load_validation_records

logger = logging.getLogger(__name__)


def _cmd_validate_rules(args: argparse.Namespace) -> int:
    repo_root = find_repo_root(Path(args.repo_root) if args.repo_root else None)
    report = validate_repository_rules(repo_root)
    print(
        f"Checked {report.checked_files} files ({report.checked_documents} Sigma docs): "
        f"{report.error_count} error(s), {report.warning_count} warning(s)."
    )
    for issue in report.issues:
        print(f"  [{issue.severity.upper()}] {issue.code} ({issue.file_path}): {issue.message}")
    return 0 if report.ok else 1


def _cmd_eval_rule(args: argparse.Namespace) -> int:
    evaluator = SigmaEvaluator.from_file(Path(args.rule))
    events = load_events_from_json_file(Path(args.events))
    matches = evaluator.evaluate(events)
    print(f"Evaluated {len(events)} normalized event(s) against {args.rule}: {len(matches)} match(es).")
    for m in matches:
        print(
            f"  MATCH id={m.rule_id} level={m.level} mitre={','.join(m.mitre_tags)} "
            f"events={len(m.matched_timestamps)} group={m.group_key} title={m.rule_title}"
        )
    return 0


def _cmd_coverage(args: argparse.Namespace) -> int:
    repo_root = find_repo_root(Path(args.repo_root) if args.repo_root else None)
    validated_ids: set[str] = set()
    if args.validated:
        validated_ids = {s.strip() for s in args.validated.split(",") if s.strip()}
    elif args.from_alerts_dir:
        alerts_dir = Path(args.from_alerts_dir)
        for fp in alerts_dir.glob("S*.json"):
            validated_ids.add(fp.stem)

    cov = build_coverage_report(repo_root, validated_scenario_ids=validated_ids)
    print(f"{'TECHNIQUE':<10} {'STATUS':<12} {'SCENARIOS':<12} {'NAME'}")
    print("-" * 72)
    for item in cov:
        sc = ",".join(item.validated_scenarios) or "-"
        print(f"{item.technique_id:<10} {item.status:<12} {sc:<12} {item.technique_name}")

    if args.export_navigator:
        out_path = Path(args.export_navigator)
        export_navigator_layer(cov, output_path=out_path)
        print(f"\nExported ATT&CK Navigator v4.5 layer to {out_path}")
    return 0


def _cmd_query_alerts(args: argparse.Namespace) -> int:
    cfg = load_wazuh_config(Path(args.state_dir) if args.state_dir else None)
    client = WazuhClient(cfg)
    since = datetime.now(timezone.utc) - timedelta(minutes=args.minutes)
    rule_ids = [r.strip() for r in args.rule_ids.split(",") if r.strip()] if args.rule_ids else None
    alerts = client.search_alerts(
        since=since,
        rule_ids=rule_ids,
        agent_name=args.agent,
        size=args.size,
    )
    print(f"Found {len(alerts)} alert(s) in the last {args.minutes} minute(s):")
    for ev in alerts:
        desc = (ev.raw_event.get("rule") or {}).get("description", "")
        mitre = ",".join(ev.wazuh_mitre_ids) or "-"
        print(
            f"  {ev.timestamp.strftime('%Y-%m-%dT%H:%M:%SZ')} "
            f"agent={ev.agent_name} rule={ev.wazuh_rule_id} lvl={ev.wazuh_rule_level} "
            f"mitre={mitre} | {desc}"
        )
    return 0


def _cmd_metrics(args: argparse.Namespace) -> int:
    input_path = Path(args.input)
    raw_meta = json.loads(input_path.read_text(encoding="utf-8"))
    idle_baseline = raw_meta.get("idle_baseline") if isinstance(raw_meta, dict) else None
    ruleset_fp = raw_meta.get("frozen_ruleset_sha256") if isinstance(raw_meta, dict) else None

    records = load_validation_records(input_path)
    summary = calculate_metrics(records)
    coverage = None
    if args.repo_root or args.include_coverage:
        repo_root = find_repo_root(Path(args.repo_root) if args.repo_root else None)
        validated_ids = {r.scenario_id for r in records if r.classification == "TP"}
        coverage = build_coverage_report(repo_root, validated_scenario_ids=validated_ids)

    if args.json_out:
        primary_pos = [r for r in records if r.expected_positive and not r.case_label.startswith("variant-")]
        variant_pos = [r for r in records if r.expected_positive and r.case_label.startswith("variant-")]
        benigns = [r for r in records if not r.expected_positive]
        payload = {
            "total_positive_cases": summary.total_positive_cases,
            "total_benign_cases": summary.total_benign_cases,
            "true_positives": summary.true_positives,
            "false_negatives": summary.false_negatives,
            "false_positives": summary.false_positives,
            "benign_pass_count": summary.benign_pass_count,
            "precision": summary.precision,
            "recall": summary.recall,
            "f1_score": summary.f1_score,
            "stage_pass_rates": summary.stage_pass_rates,
            "idle_baseline": idle_baseline,
            "frozen_ruleset_sha256": ruleset_fp,
        }
        if primary_pos and variant_pos:
            mp = calculate_metrics(primary_pos + benigns)
            mv = calculate_metrics(variant_pos + benigns)
            payload["suites"] = {
                "primary": {"tp": mp.true_positives, "fn": mp.false_negatives, "fp": mp.false_positives, "precision": mp.precision, "recall": mp.recall, "f1_score": mp.f1_score},
                "variants": {"tp": mv.true_positives, "fn": mv.false_negatives, "fp": mv.false_positives, "precision": mv.precision, "recall": mv.recall, "f1_score": mv.f1_score},
            }
        Path(args.json_out).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    md = render_evaluation_markdown(
        records,
        summary,
        coverage=coverage,
        run_title=args.title,
        idle_baseline=idle_baseline,
        ruleset_fingerprint=ruleset_fp,
    )
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(md, encoding="utf-8")
        print(f"Wrote Markdown evaluation report to {out_path}")
    else:
        print(md)
    return 0


def _cmd_charts(args: argparse.Namespace) -> int:
    records = load_validation_records(Path(args.input))
    out_dir = Path(args.out_dir)
    paths = generate_evaluation_charts(records, out_dir)
    for p in paths:
        print(f"Generated chart: {p}")
    return 0


def _cmd_incident_draft(args: argparse.Namespace) -> int:
    events = load_events_from_json_file(Path(args.alert))
    if not events:
        print(f"No events found in {args.alert}", file=sys.stderr)
        return 1
    mapping_by_id = None
    try:
        repo_root = find_repo_root(Path(args.repo_root) if args.repo_root else None)
        mapping_by_id = {str(r["wazuh_rule_id"]): r for r in load_mapping_index(repo_root)}
    except DetLabError:
        pass

    md = render_incident_draft_markdown(
        events[0],
        incident_id=args.incident_id,
        scenario_id=args.scenario,
        mapping_by_wazuh_id=mapping_by_id,
    )
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(md, encoding="utf-8")
        print(f"Wrote SOC incident draft to {out_path}")
    else:
        print(md)
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level ``detlab`` CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="detlab",
        description="MITRE ATT&CK Detection Engineering Lab CLI tooling.",
    )
    parser.add_argument("--log-level", default="WARNING", help="Logging verbosity (DEBUG, INFO, WARNING, ERROR)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate-rules", help="Validate Sigma metadata, marker ban, XML, and Wazuh mapping.")
    p_val.add_argument("--repo-root", default=None, help="Path to repository root.")
    p_val.set_defaults(func=_cmd_validate_rules)

    p_eval = sub.add_parser("eval-rule", help="Evaluate a Sigma YAML rule offline against JSON/NDJSON events.")
    p_eval.add_argument("--rule", required=True, help="Path to Sigma YAML rule file.")
    p_eval.add_argument("--events", required=True, help="Path to Wazuh JSON or NDJSON events file.")
    p_eval.set_defaults(func=_cmd_eval_rule)

    p_cov = sub.add_parser("coverage", help="Calculate MITRE ATT&CK coverage and optionally export Navigator JSON.")
    p_cov.add_argument("--repo-root", default=None, help="Path to repository root.")
    p_cov.add_argument("--validated", default=None, help="Comma-separated validated scenario IDs (e.g. S01,S02).")
    p_cov.add_argument("--from-alerts-dir", default=None, help="Directory of verified S*.json alert fixtures.")
    p_cov.add_argument("--export-navigator", default=None, help="Output path for ATT&CK Navigator v4.5 JSON layer.")
    p_cov.set_defaults(func=_cmd_coverage)

    p_q = sub.add_parser("query-alerts", help="Query live Wazuh Indexer alerts via readall credentials.")
    p_q.add_argument("--state-dir", default=None, help="Override ~/.detlab directory.")
    p_q.add_argument("--minutes", type=int, default=60, help="Lookback window in minutes.")
    p_q.add_argument("--rule-ids", default=None, help="Comma-separated Wazuh rule IDs (e.g. 100101,100102).")
    p_q.add_argument("--agent", default=None, help="Filter by agent.name.")
    p_q.add_argument("--size", type=int, default=25, help="Maximum alerts to return.")
    p_q.set_defaults(func=_cmd_query_alerts)

    p_met = sub.add_parser("metrics", help="Compute TP/FP/FN, Precision, Recall, F1 from a recorded run ledger.")
    p_met.add_argument("--input", required=True, help="Path to recorded validation JSON ledger.")
    p_met.add_argument("--out", default=None, help="Optional Markdown report output path.")
    p_met.add_argument("--json-out", default=None, help="Optional JSON metrics summary output path.")
    p_met.add_argument("--title", default="Detection Engineering Evaluation Report", help="Report title.")
    p_met.add_argument("--repo-root", default=None, help="Path to repository root.")
    p_met.add_argument("--include-coverage", action="store_true", help="Include MITRE ATT&CK coverage table.")
    p_met.set_defaults(func=_cmd_metrics)

    p_inc = sub.add_parser("incident-draft", help="Generate a SOC incident investigation draft from a captured alert.")
    p_inc.add_argument("--alert", required=True, help="Path to captured Wazuh alert JSON file.")
    p_inc.add_argument("--scenario", required=True, help="Scenario ID (e.g. S03).")
    p_inc.add_argument("--incident-id", default="INC-001", help="Incident identifier.")
    p_inc.add_argument("--repo-root", default=None, help="Path to repository root.")
    p_inc.add_argument("--out", default=None, help="Optional Markdown output path.")
    p_inc.set_defaults(func=_cmd_incident_draft)

    p_ch = sub.add_parser("charts", help="Generate PNG evaluation charts from a recorded run ledger.")
    p_ch.add_argument("--input", required=True, help="Path to recorded validation JSON ledger.")
    p_ch.add_argument("--out-dir", required=True, help="Directory for output PNG charts.")
    p_ch.set_defaults(func=_cmd_charts)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the ``detlab`` command-line interface."""
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_logging(args.log_level)
    try:
        return int(args.func(args))
    except DetLabError as exc:
        logger.error("%s", exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
