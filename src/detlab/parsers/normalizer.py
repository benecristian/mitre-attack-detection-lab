"""Normalize Wazuh archive and alert JSON documents into canonical Sigma fields.

Wazuh's ``windows_eventchannel`` decoder emits camelCase field names nested under
``data.win.eventdata.*`` and double-escapes backslashes inside decoded string
values (e.g., ``C:\\\\Windows\\\\System32\\\\net.exe``). This module normalizes
Windows EventChannel (Sysmon & Security), Linux ``sshd``, and Linux ``auditd``
records into consistent Sigma taxonomy fields so offline Sigma evaluation and
cross-source reporting operate on one canonical representation.
"""

from __future__ import annotations

from datetime import datetime, timezone
import html
import json
import logging
from pathlib import Path
from typing import Any

from detlab.exceptions import ParseError
from detlab.models import NormalizedEvent

logger = logging.getLogger(__name__)

_WIN_STRING_FIELD_MAP: dict[str, str] = {
    "image": "Image",
    "originalFileName": "OriginalFileName",
    "commandLine": "CommandLine",
    "parentImage": "ParentImage",
    "parentCommandLine": "ParentCommandLine",
    "parentProcessGuid": "ParentProcessGuid",
    "processGuid": "ProcessGuid",
    "user": "User",
    "queryName": "QueryName",
    "queryStatus": "QueryStatus",
    "subjectUserName": "SubjectUserName",
    "subjectDomainName": "SubjectDomainName",
    "subjectUserSid": "SubjectUserSid",
    "targetUserName": "TargetUserName",
    "targetDomainName": "TargetDomainName",
    "targetSid": "TargetSid",
    "memberSid": "MemberSid",
    "taskName": "TaskName",
    "taskContent": "TaskContent",
    "direction": "Direction",
    "sourceAddress": "SourceAddress",
    "destAddress": "DestAddress",
    "ipAddress": "IpAddress",
    "serviceName": "ServiceName",
    "serviceFileName": "ServiceFileName",
    "serviceAccount": "ServiceAccount",
    "serviceStartType": "ServiceStartType",
}

_WIN_INT_FIELDS: dict[str, str] = {
    "logonType": "LogonType",
    "destPort": "DestPort",
    "sourcePort": "SourcePort",
    "protocol": "Protocol",
}


def unescape_eventchannel_string(value: str) -> str:
    """Undo Wazuh ``windows_eventchannel`` double-backslash & quote escaping.

    Wazuh serializes literal Windows backslashes as ``\\\\`` and quotes as ``\\"``
    inside decoded ``win.eventdata`` string values.
    """
    unescaped = value.replace("\\\\", "\\").replace('\\"', '"')
    if "&lt;" in unescaped or "&gt;" in unescaped or "&amp;" in unescaped:
        unescaped = html.unescape(unescaped)
    return unescaped


def parse_wazuh_timestamp(raw_ts: str) -> datetime:
    """Parse Wazuh/OpenSearch ISO-8601 timestamps into timezone-aware UTC datetimes.

    Supports both ``2026-12-10T11:29:36.980Z`` and ``2026-12-10T11:29:36.980+0000``.
    """
    if not raw_ts or not isinstance(raw_ts, str):
        raise ParseError(f"Invalid timestamp value: {raw_ts!r}")

    normalized = raw_ts.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    elif len(normalized) >= 5 and normalized[-5] in ("+", "-") and normalized[-4:].isdigit():
        normalized = normalized[:-2] + ":" + normalized[-2:]

    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ParseError(f"Unable to parse Wazuh timestamp {raw_ts!r}: {exc}") from exc

    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _extract_source(raw: dict[str, Any]) -> dict[str, Any]:
    """Unwrap an OpenSearch hit envelope (``{"_source": {...}}``) if present."""
    if "_source" in raw and isinstance(raw["_source"], dict):
        return raw["_source"]
    return raw


def _coerce_int(value: Any) -> int | str:
    """Convert numeric string fields (e.g., EventID, LogonType) to int when possible."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.isdigit():
            return int(stripped)
    return str(value)


def normalize_wazuh_event(raw: dict[str, Any]) -> NormalizedEvent:
    """Normalize a single Wazuh archive or alert JSON object into a ``NormalizedEvent``.

    Raises:
        ParseError: If required fields (timestamp or dict structure) are missing.
    """
    if not isinstance(raw, dict):
        raise ParseError(f"Expected dict event payload, got {type(raw).__name__}")

    src = _extract_source(raw)
    raw_ts = src.get("@timestamp") or src.get("timestamp")
    if not raw_ts:
        raise ParseError("Event is missing both '@timestamp' and 'timestamp'")
    ts = parse_wazuh_timestamp(str(raw_ts))

    agent = src.get("agent") or {}
    agent_name = str(agent.get("name") or "unknown")
    decoder_info = src.get("decoder") or {}
    decoder = str(decoder_info.get("name") or "unknown")
    data = src.get("data") or {}
    full_log = str(src.get("full_log") or "")

    rule = src.get("rule") or {}
    wazuh_rule_id = str(rule["id"]) if rule.get("id") is not None else None
    wazuh_rule_level = int(rule["level"]) if rule.get("level") is not None else None
    mitre_raw = (rule.get("mitre") or {}).get("id") or []
    wazuh_mitre_ids = tuple(str(m) for m in mitre_raw)

    fields: dict[str, Any] = {}
    product = "generic"
    service: str | None = None
    category: str | None = None

    if "win" in data and isinstance(data["win"], dict):
        product = "windows"
        win_sys = data["win"].get("system") or {}
        win_ed = data["win"].get("eventdata") or {}
        channel = str(win_sys.get("channel") or "")
        raw_eid = win_sys.get("eventID")
        eid = _coerce_int(raw_eid) if raw_eid is not None else None

        if eid is not None:
            fields["EventID"] = eid
        if channel:
            fields["Channel"] = channel
        if win_sys.get("computer"):
            fields["Computer"] = str(win_sys["computer"])

        if "Sysmon" in channel:
            if eid == 1:
                category = "process_creation"
            elif eid == 22:
                category = "dns_query"
            elif eid in (12, 13, 14):
                category = "registry_event"
            elif eid == 3:
                category = "network_connection"
            elif eid == 11:
                category = "file_event"
            else:
                service = "sysmon"
        elif channel.lower() == "security":
            service = "security"
        elif "PowerShell" in channel:
            service = "powershell"
        elif "TaskScheduler" in channel:
            service = "taskscheduler"
        elif channel.lower() == "system":
            service = "system"

        for src_key, dst_key in _WIN_STRING_FIELD_MAP.items():
            if src_key in win_ed and win_ed[src_key] is not None:
                fields[dst_key] = unescape_eventchannel_string(str(win_ed[src_key]))

        for src_key, dst_key in _WIN_INT_FIELDS.items():
            if src_key in win_ed and win_ed[src_key] is not None:
                fields[dst_key] = _coerce_int(win_ed[src_key])

    elif decoder == "sshd" or decoder_info.get("parent") == "sshd":
        product = "linux"
        service = "sshd"
        fields["program"] = "sshd"
        fields["message"] = full_log
        if data.get("srcip"):
            fields["SourceIp"] = str(data["srcip"])
        if data.get("srcuser"):
            fields["SourceUser"] = str(data["srcuser"])

    elif decoder == "auditd" or "audit" in data:
        product = "linux"
        service = "auditd"
        audit = data.get("audit") or {}
        if audit.get("type"):
            fields["type"] = str(audit["type"])
        if audit.get("success"):
            fields["success"] = str(audit["success"])
        if audit.get("exe"):
            fields["exe"] = str(audit["exe"])
        if audit.get("command"):
            fields["comm"] = str(audit["command"])
        if audit.get("key"):
            fields["key"] = str(audit["key"])
        if audit.get("uid") is not None:
            fields["uid"] = str(audit["uid"])
        if audit.get("auid") is not None:
            fields["auid"] = str(audit["auid"])
        audit_file = audit.get("file") or {}
        if audit_file.get("name"):
            fields["name"] = str(audit_file["name"])
    else:
        fields["message"] = full_log

    return NormalizedEvent(
        timestamp=ts,
        agent_name=agent_name,
        decoder=decoder,
        logsource_product=product,
        logsource_service=service,
        logsource_category=category,
        fields=fields,
        wazuh_rule_id=wazuh_rule_id,
        wazuh_rule_level=wazuh_rule_level,
        wazuh_mitre_ids=wazuh_mitre_ids,
        raw_event=src,
    )


def load_events_from_json_file(path: Path) -> list[NormalizedEvent]:
    """Load one or more Wazuh events from a JSON object, JSON list, or NDJSON file.

    Raises:
        ParseError: If the file cannot be read or contains invalid JSON.
    """
    try:
        content = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ParseError(f"Could not read event file {path}: {exc}") from exc

    if not content:
        return []

    try:
        parsed = json.loads(content)
    except json.JSONDecodeError:
        # Fallback: newline-delimited JSON (e.g., Wazuh alerts.json / archives.json exports)
        events: list[NormalizedEvent] = []
        for lineno, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ParseError(f"Invalid NDJSON at {path}:{lineno}: {exc}") from exc
            events.append(normalize_wazuh_event(record))
        return events

    if isinstance(parsed, dict):
        return [normalize_wazuh_event(parsed)]
    if isinstance(parsed, list):
        return [normalize_wazuh_event(item) for item in parsed]
    raise ParseError(f"Unsupported top-level JSON type in {path}: {type(parsed).__name__}")
