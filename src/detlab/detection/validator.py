"""Sigma rule metadata validation, marker-ban enforcement, and Wazuh mapping checks."""

from __future__ import annotations

from datetime import date, datetime
import logging
from pathlib import Path
import re
from typing import Any
import uuid
import xml.etree.ElementTree as ET

import yaml

from detlab.exceptions import RuleValidationError
from detlab.models import SigmaRuleMetadata, ValidationIssue, ValidationReport

logger = logging.getLogger(__name__)

BANNED_LAB_MARKERS: tuple[str, ...] = (
    "detlab",
    "s01",
    "s02",
    "s03",
    "s04",
    "s05",
    "s06",
    "s07",
    "s08",
    "s09",
    "s10",
    "probe",
    "noop",
    "fakeuser",
)

_MARKER_REGEX = re.compile(
    "|".join(re.escape(marker) for marker in BANNED_LAB_MARKERS),
    re.IGNORECASE,
)

VALID_LEVELS: frozenset[str] = frozenset(
    {"informational", "low", "medium", "high", "critical"}
)
VALID_STATUSES: frozenset[str] = frozenset(
    {"experimental", "test", "stable", "deprecated", "unsupported"}
)
VALID_ATTACK_TACTICS: frozenset[str] = frozenset(
    {
        "reconnaissance",
        "resource-development",
        "initial-access",
        "execution",
        "persistence",
        "privilege-escalation",
        "defense-evasion",
        "stealth",
        "defense-impairment",
        "credential-access",
        "discovery",
        "lateral-movement",
        "collection",
        "command-and-control",
        "exfiltration",
        "impact",
    }
)
_ATTACK_TECHNIQUE_RE = re.compile(r"^attack\.t\d{4}(?:\.\d{3})?$")
_REQUIRED_FIELDS: tuple[str, ...] = (
    "title",
    "id",
    "status",
    "description",
    "author",
    "date",
    "level",
    "tags",
    "references",
    "falsepositives",
)


def load_sigma_documents(file_path: Path) -> list[dict[str, Any]]:
    """Load all non-empty YAML documents from a single- or multi-document Sigma file."""
    try:
        raw_text = file_path.read_text(encoding="utf-8")
        docs = [doc for doc in yaml.safe_load_all(raw_text) if doc is not None]
    except (OSError, yaml.YAMLError) as exc:
        raise RuleValidationError(f"Failed to load YAML from {file_path}: {exc}") from exc

    for idx, doc in enumerate(docs):
        if not isinstance(doc, dict):
            raise RuleValidationError(
                f"Document #{idx + 1} in {file_path} must be a YAML mapping, got {type(doc).__name__}"
            )
    return docs


def _stringify_date(value: Any) -> str:
    if isinstance(value, (date, datetime)):
        return value.isoformat()[:10]
    return str(value)


def extract_sigma_metadata(file_path: Path) -> list[SigmaRuleMetadata]:
    """Extract typed metadata records for every rule document in ``file_path``."""
    results: list[SigmaRuleMetadata] = []
    for doc in load_sigma_documents(file_path):
        is_corr = "correlation" in doc
        corr_type = doc["correlation"].get("type") if is_corr and isinstance(doc["correlation"], dict) else None
        logsource = doc.get("logsource") if isinstance(doc.get("logsource"), dict) else {}
        results.append(
            SigmaRuleMetadata(
                title=str(doc.get("title", "")),
                rule_id=str(doc.get("id", "")),
                status=str(doc.get("status", "")),
                description=str(doc.get("description", "")),
                author=str(doc.get("author", "")),
                date=_stringify_date(doc.get("date", "")),
                level=str(doc.get("level", "")),
                tags=tuple(str(t) for t in (doc.get("tags") or [])),
                references=tuple(str(r) for r in (doc.get("references") or [])),
                falsepositives=tuple(str(fp) for fp in (doc.get("falsepositives") or [])),
                file_path=file_path,
                is_correlation=is_corr,
                name=str(doc["name"]) if doc.get("name") else None,
                logsource={str(k): str(v) for k, v in logsource.items()},
                correlation_type=str(corr_type) if corr_type else None,
            )
        )
    return results


def _validate_sigma_doc(
    doc: dict[str, Any],
    file_path: Path,
    seen_ids: dict[str, Path],
) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []
    rel = str(file_path)

    for key in _REQUIRED_FIELDS:
        val = doc.get(key)
        if val is None or val == "" or (isinstance(val, list) and len(val) == 0):
            issues.append(
                ValidationIssue("error", "MISSING_FIELD", rel, f"Missing required Sigma field '{key}'.")
            )

    raw_id = doc.get("id")
    if raw_id:
        try:
            uuid.UUID(str(raw_id))
        except ValueError:
            issues.append(
                ValidationIssue("error", "INVALID_UUID", rel, f"Rule id '{raw_id}' is not a valid UUID.")
            )
        else:
            id_str = str(raw_id)
            if id_str in seen_ids:
                issues.append(
                    ValidationIssue(
                        "error",
                        "DUPLICATE_ID",
                        rel,
                        f"Duplicate Sigma rule id '{id_str}' (already defined in {seen_ids[id_str]}).",
                    )
                )
            else:
                seen_ids[id_str] = file_path

    level = str(doc.get("level", "")).lower()
    if level and level not in VALID_LEVELS:
        issues.append(
            ValidationIssue("error", "INVALID_LEVEL", rel, f"Invalid Sigma level '{level}'.")
        )

    status = str(doc.get("status", "")).lower()
    if status and status not in VALID_STATUSES:
        issues.append(
            ValidationIssue("error", "INVALID_STATUS", rel, f"Invalid Sigma status '{status}'.")
        )

    # MITRE ATT&CK tag checks
    tags = doc.get("tags") or []
    has_technique = False
    has_tactic = False
    for tag in tags:
        tag_s = str(tag)
        if not tag_s.startswith("attack."):
            continue
        suffix = tag_s[len("attack.") :]
        if _ATTACK_TECHNIQUE_RE.match(tag_s):
            has_technique = True
        elif suffix in VALID_ATTACK_TACTICS:
            has_tactic = True
        else:
            issues.append(
                ValidationIssue(
                    "error",
                    "INVALID_ATTACK_TAG",
                    rel,
                    f"Unrecognized MITRE ATT&CK tag '{tag_s}' (use hyphenated tactics and attack.tXXXX).",
                )
            )
    if not has_technique:
        issues.append(
            ValidationIssue("error", "MISSING_ATTACK_TECHNIQUE", rel, "Rule must include at least one 'attack.tXXXX' tag.")
        )
    if not has_tactic:
        issues.append(
            ValidationIssue("error", "MISSING_ATTACK_TACTIC", rel, "Rule must include at least one valid MITRE ATT&CK tactic tag.")
        )

    # References must be HTTP(S) URLs
    for ref in doc.get("references") or []:
        if not str(ref).startswith(("http://", "https://")):
            issues.append(
                ValidationIssue("warning", "NON_URL_REFERENCE", rel, f"Reference '{ref}' is not an HTTP(S) URL.")
            )

    # Detection vs correlation structural check
    is_corr = "correlation" in doc
    if is_corr:
        corr = doc.get("correlation")
        if not isinstance(corr, dict) or not corr.get("type") or not corr.get("rules") or not corr.get("timespan"):
            issues.append(
                ValidationIssue(
                    "error",
                    "INVALID_CORRELATION",
                    rel,
                    "Correlation rule must define 'type', 'rules', and 'timespan'.",
                )
            )
    else:
        if not isinstance(doc.get("logsource"), dict) or not doc["logsource"]:
            issues.append(
                ValidationIssue("error", "MISSING_LOGSOURCE", rel, "Base Sigma rule must define 'logsource'.")
            )
        det = doc.get("detection")
        if not isinstance(det, dict) or "condition" not in det:
            issues.append(
                ValidationIssue("error", "INVALID_DETECTION", rel, "Base Sigma rule must define 'detection' with 'condition'.")
            )

    return issues


def check_file_marker_ban(file_path: Path) -> list[ValidationIssue]:
    """Scan a rule file line-by-line to guarantee zero banned lab markers appear."""
    issues: list[ValidationIssue] = []
    text = file_path.read_text(encoding="utf-8")
    for lineno, line in enumerate(text.splitlines(), start=1):
        match = _MARKER_REGEX.search(line)
        if match:
            issues.append(
                ValidationIssue(
                    "error",
                    "LAB_MARKER_BANNED",
                    str(file_path),
                    f"Line {lineno} contains banned lab marker '{match.group(0)}'.",
                )
            )
    return issues


def validate_repository_rules(repo_root: Path) -> ValidationReport:
    """Run full metadata, marker-ban, XML, and Sigma-to-Wazuh mapping validation.

    Args:
        repo_root: Repository root containing ``detection-rules/``.
    """
    sigma_dir = repo_root / "detection-rules" / "sigma"
    wazuh_dir = repo_root / "detection-rules" / "wazuh"
    mapping_path = repo_root / "detection-rules" / "mappings" / "sigma-to-wazuh.yaml"

    issues: list[ValidationIssue] = []
    seen_ids: dict[str, Path] = {}
    checked_files = 0
    checked_docs = 0

    sigma_files = sorted(sigma_dir.rglob("*.yml"))
    if not sigma_files:
        issues.append(
            ValidationIssue("error", "NO_SIGMA_RULES", str(sigma_dir), "No Sigma rule files (*.yml) found.")
        )

    for sf in sigma_files:
        checked_files += 1
        issues.extend(check_file_marker_ban(sf))
        try:
            docs = load_sigma_documents(sf)
        except RuleValidationError as exc:
            issues.append(ValidationIssue("error", "YAML_PARSE_ERROR", str(sf), str(exc)))
            continue
        for doc in docs:
            checked_docs += 1
            issues.extend(_validate_sigma_doc(doc, sf, seen_ids))

    # Validate Wazuh XML files (well-formedness + marker ban + collect rule IDs and MITRE tags)
    wazuh_rules_mitre: dict[str, set[str]] = {}
    wazuh_files = sorted(wazuh_dir.rglob("*.xml"))
    for wf in wazuh_files:
        checked_files += 1
        issues.extend(check_file_marker_ban(wf))
        try:
            tree = ET.parse(wf)
        except ET.ParseError as exc:
            issues.append(ValidationIssue("error", "XML_PARSE_ERROR", str(wf), f"Malformed XML: {exc}"))
            continue
        for rule_el in tree.getroot().findall(".//rule"):
            rid = rule_el.attrib.get("id")
            if not rid:
                issues.append(ValidationIssue("error", "MISSING_WAZUH_ID", str(wf), "Wazuh <rule> missing id attribute."))
                continue
            mitre_ids = {
                (m.text or "").strip().upper()
                for m in rule_el.findall("./mitre/id")
                if (m.text or "").strip()
            }
            wazuh_rules_mitre[rid] = mitre_ids

    # Validate Sigma <-> Wazuh mapping consistency
    if not mapping_path.is_file():
        issues.append(
            ValidationIssue("error", "MISSING_MAPPING", str(mapping_path), "sigma-to-wazuh.yaml mapping file not found.")
        )
    else:
        checked_files += 1
        try:
            mapping = yaml.safe_load(mapping_path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            issues.append(ValidationIssue("error", "MAPPING_PARSE_ERROR", str(mapping_path), str(exc)))
            mapping = {}

        for entry in (mapping or {}).get("rules", []):
            scenario_id = str(entry.get("scenario_id", "?"))
            sigma_rel = entry.get("sigma_file", "")
            sigma_abs = repo_root / sigma_rel
            if not sigma_abs.is_file():
                issues.append(
                    ValidationIssue(
                        "error",
                        "MAPPING_SIGMA_MISSING",
                        str(mapping_path),
                        f"{scenario_id}: mapped sigma_file '{sigma_rel}' does not exist.",
                    )
                )
            sigma_id = str(entry.get("sigma_id", ""))
            if sigma_id and sigma_id not in seen_ids:
                issues.append(
                    ValidationIssue(
                        "error",
                        "MAPPING_UUID_MISSING",
                        str(mapping_path),
                        f"{scenario_id}: mapped sigma_id '{sigma_id}' not found in any Sigma rule.",
                    )
                )
            wazuh_id = str(entry.get("wazuh_rule_id", ""))
            if wazuh_id not in wazuh_rules_mitre:
                issues.append(
                    ValidationIssue(
                        "error",
                        "MAPPING_WAZUH_ID_MISSING",
                        str(mapping_path),
                        f"{scenario_id}: mapped wazuh_rule_id '{wazuh_id}' not found in Wazuh XML.",
                    )
                )
            else:
                expected_mitre = {str(m).upper() for m in entry.get("expected_mitre_ids", [])}
                actual_mitre = wazuh_rules_mitre[wazuh_id]
                missing_mitre = expected_mitre - actual_mitre
                if missing_mitre:
                    issues.append(
                        ValidationIssue(
                            "error",
                            "MAPPING_MITRE_MISMATCH",
                            str(mapping_path),
                            f"{scenario_id} (Wazuh {wazuh_id}): missing MITRE tags {sorted(missing_mitre)} in XML.",
                        )
                    )
            for helper_id in entry.get("wazuh_helper_ids", []):
                if str(helper_id) not in wazuh_rules_mitre:
                    issues.append(
                        ValidationIssue(
                            "error",
                            "MAPPING_HELPER_MISSING",
                            str(mapping_path),
                            f"{scenario_id}: helper rule '{helper_id}' not found in Wazuh XML.",
                        )
                    )

    logger.info(
        "Validated %d files (%d Sigma docs): %d error(s), %d warning(s)",
        checked_files,
        checked_docs,
        sum(1 for i in issues if i.severity == "error"),
        sum(1 for i in issues if i.severity == "warning"),
    )
    return ValidationReport(
        checked_files=checked_files,
        checked_documents=checked_docs,
        issues=tuple(issues),
    )
