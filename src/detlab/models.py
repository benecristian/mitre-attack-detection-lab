"""Typed domain models shared across parsers, detectors, ATT&CK mapping, and reporting."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class NormalizedEvent:
    """Canonical representation of a Wazuh archive or alert event.

    ``fields`` holds Sigma-taxonomy field names (e.g., ``Image``, ``CommandLine``,
    ``EventID``, ``QueryName``, ``SourceIp``, ``name``) normalized from raw Wazuh
    decoders (``windows_eventchannel``, ``sshd``, ``auditd``).
    """

    timestamp: datetime
    agent_name: str
    decoder: str
    logsource_product: str
    logsource_service: str | None
    logsource_category: str | None
    fields: dict[str, Any]
    wazuh_rule_id: str | None = None
    wazuh_rule_level: int | None = None
    wazuh_mitre_ids: tuple[str, ...] = ()
    raw_event: dict[str, Any] = field(default_factory=dict, repr=False)


@dataclass(frozen=True)
class SigmaRuleMetadata:
    """Structured metadata extracted from a single YAML document inside a Sigma file."""

    title: str
    rule_id: str
    status: str
    description: str
    author: str
    date: str
    level: str
    tags: tuple[str, ...]
    references: tuple[str, ...]
    falsepositives: tuple[str, ...]
    file_path: Path
    is_correlation: bool
    name: str | None = None
    logsource: dict[str, str] = field(default_factory=dict)
    correlation_type: str | None = None


@dataclass(frozen=True)
class ValidationIssue:
    """Single validation finding raised against a rule or mapping file."""

    severity: str  # "error" | "warning"
    code: str
    file_path: str
    message: str


@dataclass(frozen=True)
class ValidationReport:
    """Aggregated outcome of validating Sigma rules, marker bans, and Wazuh mappings."""

    checked_files: int
    checked_documents: int
    issues: tuple[ValidationIssue, ...]

    @property
    def ok(self) -> bool:
        """Return True when zero ``error``-severity issues were found."""
        return not any(issue.severity == "error" for issue in self.issues)

    @property
    def error_count(self) -> int:
        return sum(1 for issue in self.issues if issue.severity == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for issue in self.issues if issue.severity == "warning")


@dataclass(frozen=True)
class SigmaEvalMatch:
    """Match emitted by the offline Sigma rule or correlation evaluator."""

    rule_id: str
    rule_title: str
    level: str
    matched_timestamps: tuple[datetime, ...]
    group_key: dict[str, Any] = field(default_factory=dict)
    distinct_values: tuple[str, ...] = ()
    mitre_tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScenarioValidationRecord:
    """Five-stage validation ledger for a single simulation or benign twin test case.

    Stages:
        event_generated (G): Simulation/twin script executed and exited 0.
        telemetry_collected (C): Expected raw telemetry arrived in ``wazuh-archives-*``.
        rule_matched (M): Expected detection rule matched (Wazuh or offline Sigma).
        alert_generated (A): Alert indexed in ``wazuh-alerts-*`` at alerting level.
        mitre_mapped (T): Alert ``rule.mitre.id`` contains all expected ATT&CK techniques.
    """

    scenario_id: str
    case_label: str  # e.g., "primary-sim", "benign-twin", "variant-01"
    expected_positive: bool
    expected_rule_id: str
    expected_mitre_ids: tuple[str, ...]
    event_generated: bool
    telemetry_collected: bool
    rule_matched: bool
    alert_generated: bool
    mitre_mapped: bool
    observed_rule_ids: tuple[str, ...] = ()
    notes: str = ""

    @property
    def classification(self) -> str:
        """Classify this case as ``TP``, ``FN``, ``FP``, or ``TN_BENIGN``."""
        if self.expected_positive:
            return "TP" if (self.rule_matched and self.alert_generated) else "FN"
        return "FP" if self.alert_generated else "TN_BENIGN"


@dataclass(frozen=True)
class MetricsSummary:
    """Detection accuracy metrics computed strictly from recorded validation runs."""

    total_positive_cases: int
    total_benign_cases: int
    true_positives: int
    false_negatives: int
    false_positives: int
    benign_pass_count: int
    precision: float | None
    recall: float | None
    f1_score: float | None
    stage_pass_rates: dict[str, float]
    limitations: tuple[str, ...]


@dataclass(frozen=True)
class AttackTechniqueCoverage:
    """Coverage state for one MITRE ATT&CK technique across the lab."""

    technique_id: str
    technique_name: str
    tactics: tuple[str, ...]
    mapped_rules: tuple[str, ...]
    validated_scenarios: tuple[str, ...]

    @property
    def status(self) -> str:
        if self.validated_scenarios:
            return "validated"
        if self.mapped_rules:
            return "mapped_only"
        return "unmapped"
