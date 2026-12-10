"""MITRE ATT&CK mapping, coverage calculation, and ATT&CK Navigator JSON export."""

from __future__ import annotations

from collections import defaultdict
import json
import logging
from pathlib import Path
import re
from typing import Any

import yaml

from detlab.detection.validator import extract_sigma_metadata
from detlab.models import AttackTechniqueCoverage, NormalizedEvent

logger = logging.getLogger(__name__)

# Parent technique metadata aligned with MITRE ATT&CK Enterprise Matrix.
ATTACK_TECHNIQUE_CATALOG: dict[str, tuple[str, tuple[str, ...]]] = {
    "T1046": ("Network Service Discovery", ("discovery",)),
    "T1053": ("Scheduled Task/Job", ("execution", "persistence", "privilege-escalation")),
    "T1059": ("Command and Scripting Interpreter", ("execution",)),
    "T1071": ("Application Layer Protocol", ("command-and-control",)),
    "T1082": ("System Information Discovery", ("discovery",)),
    "T1098": ("Account Manipulation", ("persistence", "privilege-escalation")),
    "T1110": ("Brute Force", ("credential-access",)),
    "T1136": ("Create Account", ("persistence",)),
    "T1543": ("Create or Modify System Process", ("persistence", "privilege-escalation")),
    "T1548": ("Abuse Elevation Control Mechanism", ("privilege-escalation", "defense-evasion")),
}

_TECH_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


def parse_sigma_attack_tags(tags: tuple[str, ...] | list[str]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Split Sigma ``attack.*`` tags into ``(tactics, techniques)`` tuples."""
    tactics: list[str] = []
    techniques: list[str] = []
    for raw in tags:
        tag = str(raw).strip().lower()
        if not tag.startswith("attack."):
            continue
        m = _TECH_RE.match(tag)
        if m:
            techniques.append(m.group(1).upper())
        else:
            tactics.append(tag[len("attack.") :])
    return tuple(sorted(set(tactics))), tuple(sorted(set(techniques)))


def map_alert_to_attack(
    event: NormalizedEvent,
    mapping_by_wazuh_id: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Map a normalized Wazuh alert to enriched MITRE ATT&CK technique records.

    Prefers the alert's live ``rule.mitre.id`` tags, falling back to the
    repository's ``sigma-to-wazuh.yaml`` entry when present.
    """
    tech_ids: set[str] = {m.upper() for m in event.wazuh_mitre_ids}
    if not tech_ids and mapping_by_wazuh_id and event.wazuh_rule_id in mapping_by_wazuh_id:
        for tid in mapping_by_wazuh_id[event.wazuh_rule_id].get("expected_mitre_ids", []):
            tech_ids.add(str(tid).upper())

    enriched: list[dict[str, Any]] = []
    for tid in sorted(tech_ids):
        parent_tid = tid.split(".")[0]
        name, tactics = ATTACK_TECHNIQUE_CATALOG.get(
            tid,
            ATTACK_TECHNIQUE_CATALOG.get(parent_tid, ("Unknown Technique", ())),
        )
        enriched.append(
            {
                "technique_id": tid,
                "technique_name": name,
                "tactics": list(tactics),
                "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
            }
        )
    return enriched


def load_mapping_index(repo_root: Path) -> list[dict[str, Any]]:
    """Load the ``rules`` list from ``detection-rules/mappings/sigma-to-wazuh.yaml``."""
    mapping_path = repo_root / "detection-rules" / "mappings" / "sigma-to-wazuh.yaml"
    data = yaml.safe_load(mapping_path.read_text(encoding="utf-8")) or {}
    return list(data.get("rules", []))


def build_coverage_report(
    repo_root: Path,
    validated_scenario_ids: set[str] | None = None,
) -> list[AttackTechniqueCoverage]:
    """Build per-technique MITRE ATT&CK coverage distinguishing mapped vs validated rules.

    Args:
        repo_root: Repository root containing ``detection-rules/``.
        validated_scenario_ids: Optional set of scenario IDs (e.g., ``{"S01", "S02"}``)
            confirmed empirically by actual live alert verification.
    """
    validated = validated_scenario_ids or set()
    mapped_rules_by_tech: dict[str, set[str]] = defaultdict(set)
    validated_by_tech: dict[str, set[str]] = defaultdict(set)

    # Scan Sigma rules
    sigma_dir = repo_root / "detection-rules" / "sigma"
    for sf in sorted(sigma_dir.rglob("*.yml")):
        for meta in extract_sigma_metadata(sf):
            _, techs = parse_sigma_attack_tags(meta.tags)
            for tid in techs:
                mapped_rules_by_tech[tid].add(meta.rule_id)

    # Cross-reference scenario-to-rule mapping for validated scenario linkage
    for entry in load_mapping_index(repo_root):
        sid = str(entry["scenario_id"])
        for tid in entry.get("expected_mitre_ids", []):
            tid_u = str(tid).upper()
            mapped_rules_by_tech[tid_u].add(f"wazuh:{entry['wazuh_rule_id']}")
            if sid in validated:
                validated_by_tech[tid_u].add(sid)

    all_techs = sorted(set(ATTACK_TECHNIQUE_CATALOG.keys()) | set(mapped_rules_by_tech.keys()))
    report: list[AttackTechniqueCoverage] = []
    for tid in all_techs:
        name, tactics = ATTACK_TECHNIQUE_CATALOG.get(tid, ("Custom / Uncatalogued", ()))
        report.append(
            AttackTechniqueCoverage(
                technique_id=tid,
                technique_name=name,
                tactics=tactics,
                mapped_rules=tuple(sorted(mapped_rules_by_tech.get(tid, set()))),
                validated_scenarios=tuple(sorted(validated_by_tech.get(tid, set()))),
            )
        )
    logger.debug("Built MITRE ATT&CK coverage across %d techniques", len(report))
    return report


def export_navigator_layer(
    coverage: list[AttackTechniqueCoverage],
    *,
    name: str = "MITRE ATT&CK Detection Engineering Lab Coverage",
    description: str = "Mapped vs empirically validated detection rules from actual lab runs.",
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Generate a MITRE ATT&CK Navigator v4.5 JSON layer document.

    Validated techniques are scored ``100`` (green); mapped-only techniques are
    scored ``50`` (amber). Optionally writes formatted JSON to ``output_path``.
    """
    techniques_payload: list[dict[str, Any]] = []
    for item in coverage:
        if item.status == "unmapped":
            continue
        is_validated = item.status == "validated"
        comment_parts = [f"Status: {item.status}"]
        if item.validated_scenarios:
            comment_parts.append(f"Validated scenarios: {', '.join(item.validated_scenarios)}")
        if item.mapped_rules:
            comment_parts.append(f"Rules: {', '.join(item.mapped_rules)}")

        tactic_list = item.tactics if item.tactics else ("",)
        for tactic in tactic_list:
            entry: dict[str, Any] = {
                "techniqueID": item.technique_id,
                "score": 100 if is_validated else 50,
                "color": "#2e7d32" if is_validated else "#f9a825",
                "comment": " | ".join(comment_parts),
                "enabled": True,
                "showSubtechniques": False,
            }
            if tactic:
                entry["tactic"] = tactic
            techniques_payload.append(entry)

    layer: dict[str, Any] = {
        "name": name,
        "versions": {
            "attack": "16",
            "navigator": "5.1.0",
            "layer": "4.5",
        },
        "domain": "enterprise-attack",
        "description": description,
        "sorting": 0,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": True,
            "showName": True,
            "showAggregateScores": False,
            "countUnscored": False,
        },
        "hideDisabled": False,
        "techniques": techniques_payload,
        "gradient": {
            "colors": ["#f9a825", "#2e7d32"],
            "minValue": 0,
            "maxValue": 100,
        },
        "legendItems": [
            {"label": "Empirically Validated (Live Lab Run)", "color": "#2e7d32"},
            {"label": "Mapped Rule Only (Unvalidated)", "color": "#f9a825"},
        ],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#dddddd",
    }

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(layer, indent=2) + "\n", encoding="utf-8")
        logger.info("Wrote ATT&CK Navigator layer to %s", output_path)
    return layer
