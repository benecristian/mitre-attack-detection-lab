"""Unit tests for Sigma rule metadata validation, marker-ban, and mapping integrity."""

from __future__ import annotations

from pathlib import Path
import shutil

from detlab.detection.validator import validate_repository_rules

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_validate_actual_repository_rules_clean() -> None:
    report = validate_repository_rules(REPO_ROOT)
    assert report.ok, f"Unexpected validation issues: {report.issues}"
    assert report.error_count == 0
    assert report.warning_count == 0
    assert report.checked_documents >= 15  # 10 primary rules + base correlation rules


def test_validator_rejects_banned_lab_marker(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / "detection-rules", tmp_path / "detection-rules")
    target = (
        tmp_path
        / "detection-rules"
        / "sigma"
        / "privilege_escalation"
        / "lnx_auditd_sudoers_modification.yml"
    )
    txt = target.read_text(encoding="utf-8") + "\n# accidental detlab marker\n"
    target.write_text(txt, encoding="utf-8")

    report = validate_repository_rules(tmp_path)
    assert not report.ok
    assert any(issue.code == "LAB_MARKER_BANNED" for issue in report.issues)


def test_validator_rejects_underscore_attack_tag_and_duplicate_uuid(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / "detection-rules", tmp_path / "detection-rules")
    target = (
        tmp_path
        / "detection-rules"
        / "sigma"
        / "privilege_escalation"
        / "lnx_auditd_sudoers_modification.yml"
    )
    bad = target.read_text(encoding="utf-8").replace(
        "attack.privilege-escalation",
        "attack.privilege_escalation",
    )
    target.write_text(bad, encoding="utf-8")

    # Duplicate the file to trigger DUPLICATE_ID
    dup = target.parent / "dup_rule.yml"
    dup.write_text(bad, encoding="utf-8")

    report = validate_repository_rules(tmp_path)
    codes = {issue.code for issue in report.issues}
    assert "INVALID_ATTACK_TAG" in codes
    assert "DUPLICATE_ID" in codes


def test_validator_rejects_missing_wazuh_mapping_id(tmp_path: Path) -> None:
    shutil.copytree(REPO_ROOT / "detection-rules", tmp_path / "detection-rules")
    mapping = tmp_path / "detection-rules" / "mappings" / "sigma-to-wazuh.yaml"
    mapping.write_text(
        mapping.read_text(encoding="utf-8").replace('"100110"', '"199999"'),
        encoding="utf-8",
    )

    report = validate_repository_rules(tmp_path)
    assert not report.ok
    assert any(issue.code == "MAPPING_WAZUH_ID_MISSING" for issue in report.issues)
