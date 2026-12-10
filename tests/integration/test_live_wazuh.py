"""Live integration tests against the running detlab-wazuh SIEM stack.

Skipped automatically when ~/.detlab/secrets is absent or 192.168.56.110 is
unreachable (e.g., in GitHub Actions CI or when lab VMs are powered off).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import socket

import pytest

from detlab.collectors.wazuh import WazuhClient
from detlab.config import load_wazuh_config
from detlab.exceptions import ConfigError


def _require_live_wazuh() -> WazuhClient:
    try:
        cfg = load_wazuh_config()
    except ConfigError as exc:
        pytest.skip(f"Live Wazuh secrets unavailable: {exc}")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1.5)
    try:
        if sock.connect_ex((cfg.host, cfg.indexer_port)) != 0:
            pytest.skip(f"Wazuh Indexer {cfg.host}:{cfg.indexer_port} is not reachable (VMs stopped).")
    finally:
        sock.close()

    return WazuhClient(cfg)


@pytest.mark.live
def test_live_wazuh_indexer_queries_alerts_and_archives() -> None:
    client = _require_live_wazuh()
    since = datetime.now(timezone.utc) - timedelta(hours=24)

    alerts = client.search_alerts(
        since=since,
        rule_ids=[str(i) for i in range(100101, 100111)],
        size=50,
    )
    assert len(alerts) >= 1
    assert all(ev.wazuh_rule_id is not None for ev in alerts)

    archives = client.search_archives(since=since, size=5)
    assert len(archives) >= 1


@pytest.mark.live
def test_live_wazuh_manager_api_lists_active_lab_agents() -> None:
    client = _require_live_wazuh()
    agents = client.list_agents()
    by_name = {a.get("name"): a.get("status") for a in agents}
    assert by_name.get("detlab-linux-endpoint") == "active"
    assert by_name.get("detlab-win11") == "active"
