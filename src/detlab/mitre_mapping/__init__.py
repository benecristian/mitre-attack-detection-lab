"""MITRE ATT&CK technique mapping, coverage calculation, and Navigator layer export."""

from __future__ import annotations

from detlab.mitre_mapping.attack import (
    ATTACK_TECHNIQUE_CATALOG,
    build_coverage_report,
    export_navigator_layer,
    map_alert_to_attack,
    parse_sigma_attack_tags,
)

__all__ = [
    "ATTACK_TECHNIQUE_CATALOG",
    "build_coverage_report",
    "export_navigator_layer",
    "map_alert_to_attack",
    "parse_sigma_attack_tags",
]
