"""Unit tests for the offline Sigma detection and correlation evaluator."""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from detlab.detection.evaluator import SigmaEvaluator
from detlab.exceptions import UnsupportedSigmaFeatureError
from detlab.models import NormalizedEvent
from detlab.parsers.normalizer import load_events_from_json_file

REPO_ROOT = Path(__file__).resolve().parents[2]
SIGMA_DIR = REPO_ROOT / "detection-rules" / "sigma"
PHASE3_DIR = REPO_ROOT / "tests" / "fixtures" / "phase3_samples"


def _ev(
    *,
    ts_offset_s: int = 0,
    product: str = "windows",
    service: str | None = None,
    category: str | None = None,
    fields: dict | None = None,
) -> NormalizedEvent:
    base = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
    return NormalizedEvent(
        timestamp=base + timedelta(seconds=ts_offset_s),
        agent_name="test-host",
        decoder="test",
        logsource_product=product,
        logsource_service=service,
        logsource_category=category,
        fields=fields or {},
    )


def test_single_event_sigma_rules_match_phase3_fixtures_and_reject_benign() -> None:
    cases = [
        (SIGMA_DIR / "execution/win_powershell_hidden_encoded_command.yml", PHASE3_DIR / "S02.json", "T1059"),
        (SIGMA_DIR / "persistence/win_scheduled_task_user_writable_path.yml", PHASE3_DIR / "S04.json", "T1053"),
        (SIGMA_DIR / "command_and_control/win_dns_high_length_subdomain_query.yml", PHASE3_DIR / "S07.json", "T1071"),
        (SIGMA_DIR / "privilege_escalation/lnx_auditd_sudoers_modification.yml", PHASE3_DIR / "S08.json", "T1548"),
        (SIGMA_DIR / "persistence/win_service_installed_user_writable_path.yml", PHASE3_DIR / "S10.json", "T1543"),
    ]
    for rule_path, fixture_path, expected_mitre in cases:
        ev = load_events_from_json_file(fixture_path)[0]
        matches = SigmaEvaluator.from_file(rule_path).evaluate([ev])
        assert len(matches) == 1, f"{rule_path.name} failed to match {fixture_path.name}"
        assert expected_mitre in matches[0].mitre_tags

    # Benign rejection checks
    s02_eval = SigmaEvaluator.from_file(SIGMA_DIR / "execution/win_powershell_hidden_encoded_command.yml")
    assert s02_eval.evaluate([
        _ev(
            category="process_creation",
            fields={
                "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "CommandLine": "powershell.exe -NoProfile -Command Get-TimeZone",
            },
        )
    ]) == []

    s07_eval = SigmaEvaluator.from_file(SIGMA_DIR / "command_and_control/win_dns_high_length_subdomain_query.yml")
    assert s07_eval.evaluate([_ev(category="dns_query", fields={"QueryName": "portal.example.invalid"})]) == []
    # Excluded DKIM long selector must NOT trigger
    assert s07_eval.evaluate([
        _ev(
            category="dns_query",
            fields={"QueryName": "a" * 40 + "._domainkey.example.com"},
        )
    ]) == []


def test_s01_event_count_threshold_and_window() -> None:
    evaluator = SigmaEvaluator.from_file(SIGMA_DIR / "credential_access/lnx_sshd_repeated_auth_failures.yml")
    sample = load_events_from_json_file(PHASE3_DIR / "S01.json")[0]
    base_ts = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)

    # 4 events -> below threshold (5)
    four = [replace(sample, timestamp=base_ts + timedelta(seconds=i * 5)) for i in range(4)]
    assert evaluator.evaluate(four) == []

    # 5 events within 2m -> triggers
    five = [replace(sample, timestamp=base_ts + timedelta(seconds=i * 5)) for i in range(5)]
    matches = evaluator.evaluate(five)
    assert len(matches) == 1
    assert matches[0].group_key == {"SourceIp": "192.168.56.110"}

    # 5 events spaced 60s apart (total span 240s > 120s) -> max 3 in any 2m window -> does NOT trigger
    slow = [replace(sample, timestamp=base_ts + timedelta(seconds=i * 60)) for i in range(5)]
    assert evaluator.evaluate(slow) == []


def test_s03_temporal_ordered_correlation() -> None:
    evaluator = SigmaEvaluator.from_file(SIGMA_DIR / "persistence/win_local_account_created_and_elevated.yml")
    e4720 = _ev(ts_offset_s=10, service="security", fields={"EventID": 4720, "SubjectUserName": "admin1"})
    e4732 = _ev(
        ts_offset_s=25,
        service="security",
        fields={"EventID": 4732, "TargetSid": "S-1-5-32-544", "SubjectUserName": "admin1"},
    )

    # Ordered within 5m -> triggers
    matches = evaluator.evaluate([e4720, e4732])
    assert len(matches) == 1
    assert set(matches[0].mitre_tags) == {"T1136", "T1098"}

    # 4720 alone (benign standard user) -> does NOT trigger
    assert evaluator.evaluate([e4720]) == []

    # Reversed order (4732 before 4720) -> does NOT trigger
    e4732_early = replace(e4732, timestamp=e4720.timestamp - timedelta(seconds=5))
    assert evaluator.evaluate([e4732_early, e4720]) == []

    # Different acting user -> does NOT trigger
    e4732_other = _ev(
        ts_offset_s=25,
        service="security",
        fields={"EventID": 4732, "TargetSid": "S-1-5-32-544", "SubjectUserName": "other_admin"},
    )
    assert evaluator.evaluate([e4720, e4732_other]) == []


def test_s05_s06_s09_value_count_cardinality() -> None:
    # S05: 4 distinct discovery images vs 4 identical hostname.exe
    s05_eval = SigmaEvaluator.from_file(SIGMA_DIR / "discovery/win_rapid_discovery_process_chain.yml")
    guid = "{parent-1}"
    distinct_imgs = [
        _ev(ts_offset_s=i, category="process_creation", fields={"ParentProcessGuid": guid, "Image": img})
        for i, img in enumerate(
            (r"C:\Windows\System32\whoami.exe", r"C:\Windows\System32\hostname.exe",
             r"C:\Windows\System32\ipconfig.exe", r"C:\Windows\System32\net.exe")
        )
    ]
    assert len(s05_eval.evaluate(distinct_imgs)) == 1
    repeated_img = [
        _ev(ts_offset_s=i, category="process_creation", fields={"ParentProcessGuid": guid, "Image": r"C:\Windows\System32\hostname.exe"})
        for i in range(6)
    ]
    assert s05_eval.evaluate(repeated_img) == []

    # S06: 6 distinct WFP ports vs 6 drops to same port
    s06_eval = SigmaEvaluator.from_file(SIGMA_DIR / "discovery/win_wfp_multiport_inbound_drop_scan.yml")
    distinct_ports = [
        _ev(ts_offset_s=i, service="security", fields={"EventID": 5152, "Direction": "%%14592", "SourceAddress": "192.168.56.110", "DestPort": 59200 + i})
        for i in range(6)
    ]
    assert len(s06_eval.evaluate(distinct_ports)) == 1
    same_port = [
        _ev(ts_offset_s=i, service="security", fields={"EventID": 5152, "Direction": "%%14592", "SourceAddress": "192.168.56.110", "DestPort": 59201})
        for i in range(8)
    ]
    assert s06_eval.evaluate(same_port) == []

    # S09: 4 distinct TargetUserName vs 4 attempts on same user
    s09_eval = SigmaEvaluator.from_file(SIGMA_DIR / "credential_access/win_multiple_account_failed_logon_spray.yml")
    distinct_users = [
        _ev(ts_offset_s=i, service="security", fields={"EventID": 4625, "LogonType": 3, "IpAddress": "127.0.0.1", "TargetUserName": f"user_{i}"})
        for i in range(4)
    ]
    assert len(s09_eval.evaluate(distinct_users)) == 1
    same_user = [
        _ev(ts_offset_s=i, service="security", fields={"EventID": 4625, "LogonType": 3, "IpAddress": "127.0.0.1", "TargetUserName": "single_user"})
        for i in range(6)
    ]
    assert s09_eval.evaluate(same_user) == []


def test_unsupported_sigma_features_raise_explicitly() -> None:
    # Unsupported field modifier
    bad_mod_doc = {
        "title": "Unsupported Modifier",
        "id": "00000000-0000-4000-8000-000000000001",
        "logsource": {"product": "windows"},
        "detection": {
            "selection": {"CommandLine|base64": "whoami"},
            "condition": "selection",
        },
    }
    with pytest.raises(UnsupportedSigmaFeatureError):
        SigmaEvaluator([bad_mod_doc]).evaluate([_ev(fields={"CommandLine": "whoami"})])

    # Unsupported legacy pipe condition
    bad_cond_doc = {
        "title": "Legacy Pipe",
        "id": "00000000-0000-4000-8000-000000000002",
        "logsource": {"product": "windows"},
        "detection": {
            "selection": {"EventID": 4625},
            "condition": "selection | count() > 5",
        },
    }
    with pytest.raises(UnsupportedSigmaFeatureError):
        SigmaEvaluator([bad_cond_doc]).evaluate([_ev(fields={"EventID": 4625})])

    # Unsupported correlation type
    bad_corr_doc = {
        "title": "Unsupported Correlation",
        "id": "00000000-0000-4000-8000-000000000003",
        "correlation": {"type": "value_sum", "rules": ["x"], "timespan": "1m"},
    }
    with pytest.raises(UnsupportedSigmaFeatureError):
        SigmaEvaluator([bad_corr_doc])
