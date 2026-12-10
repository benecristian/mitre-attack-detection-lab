"""Unit tests for Wazuh event parsing and Sigma field normalization."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from detlab.exceptions import ParseError
from detlab.parsers.normalizer import (
    load_events_from_json_file,
    normalize_wazuh_event,
    parse_wazuh_timestamp,
    unescape_eventchannel_string,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
PHASE3_DIR = REPO_ROOT / "tests" / "fixtures" / "phase3_samples"


def test_parse_wazuh_timestamp_formats() -> None:
    dt_z = parse_wazuh_timestamp("2026-12-10T11:29:36.980Z")
    dt_off = parse_wazuh_timestamp("2026-12-10T11:29:36.980+0000")
    assert dt_z == dt_off
    assert dt_z.tzinfo is not None

    with pytest.raises(ParseError):
        parse_wazuh_timestamp("not-a-timestamp")


def test_unescape_eventchannel_string() -> None:
    raw = r'&lt;Arguments&gt;/c C:\\Users\\Public\\demo.cmd&lt;/Arguments&gt;'
    cleaned = unescape_eventchannel_string(raw)
    assert cleaned == r"<Arguments>/c C:\Users\Public\demo.cmd</Arguments>"


def test_normalize_phase3_golden_samples() -> None:
    s01 = load_events_from_json_file(PHASE3_DIR / "S01.json")[0]
    assert s01.logsource_product == "linux"
    assert s01.logsource_service == "sshd"
    assert s01.fields["program"] == "sshd"
    assert s01.fields["SourceIp"] == "192.168.56.110"

    s02 = load_events_from_json_file(PHASE3_DIR / "S02.json")[0]
    assert s02.logsource_product == "windows"
    assert s02.logsource_category == "process_creation"
    assert s02.fields["Image"].endswith(r"\powershell.exe")
    assert s02.fields["OriginalFileName"] == "PowerShell.EXE"
    assert "-WindowStyle Hidden" in s02.fields["CommandLine"]

    s04 = load_events_from_json_file(PHASE3_DIR / "S04.json")[0]
    assert s04.logsource_service == "security"
    assert s04.fields["EventID"] == 4698
    assert r"C:\Users\Public" in s04.fields["TaskContent"]

    s07 = load_events_from_json_file(PHASE3_DIR / "S07.json")[0]
    assert s07.logsource_category == "dns_query"
    assert s07.fields["QueryName"].endswith(".invalid")

    s08 = load_events_from_json_file(PHASE3_DIR / "S08.json")[0]
    assert s08.logsource_product == "linux"
    assert s08.logsource_service == "auditd"
    assert s08.fields["type"] == "SYSCALL"
    assert s08.fields["success"] == "yes"
    assert s08.fields["name"].startswith("/etc/sudoers.d/")

    s10 = load_events_from_json_file(PHASE3_DIR / "S10.json")[0]
    assert s10.fields["EventID"] == 4697
    assert s10.fields["ServiceFileName"].startswith(r"C:\Users\Public")


def test_load_events_ndjson_and_errors(tmp_path: Path) -> None:
    sample_raw = json.loads((PHASE3_DIR / "S01.json").read_text(encoding="utf-8"))
    ndjson_file = tmp_path / "events.ndjson"
    ndjson_file.write_text(json.dumps(sample_raw) + "\n" + json.dumps(sample_raw) + "\n", encoding="utf-8")
    loaded = load_events_from_json_file(ndjson_file)
    assert len(loaded) == 2

    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{corrupt", encoding="utf-8")
    with pytest.raises(ParseError):
        load_events_from_json_file(bad_file)

    with pytest.raises(ParseError):
        normalize_wazuh_event({"agent": {"name": "x"}})
