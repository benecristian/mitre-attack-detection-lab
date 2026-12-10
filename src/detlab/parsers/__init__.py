"""Telemetry parsers and normalizers converting Wazuh JSON to canonical Sigma fields."""

from __future__ import annotations

from detlab.parsers.normalizer import (
    load_events_from_json_file,
    normalize_wazuh_event,
    parse_wazuh_timestamp,
    unescape_eventchannel_string,
)

__all__ = [
    "load_events_from_json_file",
    "normalize_wazuh_event",
    "parse_wazuh_timestamp",
    "unescape_eventchannel_string",
]
