"""Stdlib HTTPS client for Wazuh Indexer (OpenSearch) and Wazuh Manager API.

Authenticates to OpenSearch using the read-only ``readall`` RBAC user and
verifies TLS against the lab's generated ``root-ca.pem`` certificate.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
import logging
import ssl
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from detlab.config import WazuhConnectionConfig
from detlab.exceptions import CollectorError
from detlab.models import NormalizedEvent
from detlab.parsers.normalizer import normalize_wazuh_event

logger = logging.getLogger(__name__)


def _to_iso_utc(dt: datetime | str) -> str:
    """Convert a datetime or ISO string to an OpenSearch-compatible UTC timestamp."""
    if isinstance(dt, str):
        return dt
    aware = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return aware.strftime("%Y-%m-%dT%H:%M:%SZ")


class WazuhClient:
    """Read-only telemetry collector for Wazuh Indexer (:9200) and Manager API (:55000)."""

    def __init__(self, config: WazuhConnectionConfig) -> None:
        self._config = config
        self._ssl_ctx = self._build_ssl_context(config)
        self._jwt_token: str | None = None

    @staticmethod
    def _build_ssl_context(config: WazuhConnectionConfig) -> ssl.SSLContext:
        if config.ca_cert_path is None:
            raise CollectorError("ca_cert_path is required for TLS verification.")
        ctx = ssl.create_default_context(cafile=str(config.ca_cert_path))
        # Lab cert SAN is DNS:wazuh.indexer while host-only access connects by IP 192.168.56.110.
        ctx.check_hostname = False
        return ctx

    def _indexer_post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        url = f"https://{self._config.host}:{self._config.indexer_port}{path}"
        creds = f"{self._config.readall_username}:{self._config.readall_password}".encode("utf-8")
        auth_header = "Basic " + base64.b64encode(creds).decode("ascii")
        payload = json.dumps(body).encode("utf-8")
        req = Request(
            url,
            data=payload,
            method="POST",
            headers={
                "Authorization": auth_header,
                "Content-Type": "application/json",
            },
        )
        try:
            with urlopen(req, context=self._ssl_ctx, timeout=self._config.timeout_seconds) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except HTTPError as exc:
            raise CollectorError(
                f"Wazuh Indexer HTTP {exc.code} on {path}: {exc.reason}"
            ) from exc
        except (URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            raise CollectorError(f"Wazuh Indexer request failed on {path}: {exc}") from exc

    def search_alerts(
        self,
        *,
        since: datetime | str | None = None,
        until: datetime | str | None = None,
        rule_ids: list[str] | None = None,
        agent_name: str | None = None,
        size: int = 100,
    ) -> list[NormalizedEvent]:
        """Query ``wazuh-alerts-*`` and return normalized alert records."""
        must: list[dict[str, Any]] = []
        if rule_ids:
            must.append({"terms": {"rule.id": [str(r) for r in rule_ids]}})
        if agent_name:
            must.append({"match_phrase": {"agent.name": agent_name}})
        if since is not None or until is not None:
            ts_range: dict[str, str] = {}
            if since is not None:
                ts_range["gte"] = _to_iso_utc(since)
            if until is not None:
                ts_range["lte"] = _to_iso_utc(until)
            must.append({"range": {"timestamp": ts_range}})

        query: dict[str, Any] = {"bool": {"must": must}} if must else {"match_all": {}}
        body = {
            "size": size,
            "sort": [{"timestamp": {"order": "desc"}}],
            "query": query,
        }
        res = self._indexer_post("/wazuh-alerts-*/_search", body)
        hits = res.get("hits", {}).get("hits", [])
        logger.debug("Fetched %d alerts from wazuh-alerts-*", len(hits))
        return [normalize_wazuh_event(hit) for hit in hits]

    def search_archives(
        self,
        *,
        since: datetime | str | None = None,
        until: datetime | str | None = None,
        agent_name: str | None = None,
        decoder: str | None = None,
        channel: str | None = None,
        event_id: str | int | None = None,
        size: int = 100,
    ) -> list[NormalizedEvent]:
        """Query ``wazuh-archives-*`` (raw collected telemetry) and normalize results."""
        must: list[dict[str, Any]] = []
        if agent_name:
            must.append({"match_phrase": {"agent.name": agent_name}})
        if decoder:
            must.append({"term": {"decoder.name": decoder}})
        if channel:
            must.append({"match_phrase": {"data.win.system.channel": channel}})
        if event_id is not None:
            must.append({"term": {"data.win.system.eventID": str(event_id)}})
        if since is not None or until is not None:
            ts_range: dict[str, str] = {}
            if since is not None:
                ts_range["gte"] = _to_iso_utc(since)
            if until is not None:
                ts_range["lte"] = _to_iso_utc(until)
            must.append({"range": {"timestamp": ts_range}})

        query: dict[str, Any] = {"bool": {"must": must}} if must else {"match_all": {}}
        body = {
            "size": size,
            "sort": [{"timestamp": {"order": "desc"}}],
            "query": query,
        }
        res = self._indexer_post("/wazuh-archives-*/_search", body)
        hits = res.get("hits", {}).get("hits", [])
        logger.debug("Fetched %d archive events from wazuh-archives-*", len(hits))
        return [normalize_wazuh_event(hit) for hit in hits]

    def _authenticate_manager_api(self) -> str:
        """Obtain a JWT from the Wazuh Manager REST API (:55000)."""
        if self._jwt_token:
            return self._jwt_token

        url = f"https://{self._config.host}:{self._config.api_port}/security/user/authenticate"
        creds = f"{self._config.api_username}:{self._config.api_password}".encode("utf-8")
        auth_header = "Basic " + base64.b64encode(creds).decode("ascii")
        # Wazuh Manager API uses its own internal self-signed cert distinct from indexer root CA.
        api_ctx = ssl.create_default_context()
        api_ctx.check_hostname = False
        api_ctx.verify_mode = ssl.CERT_NONE
        req = Request(url, data=b"", method="POST", headers={"Authorization": auth_header})
        try:
            with urlopen(req, context=api_ctx, timeout=self._config.timeout_seconds) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except (HTTPError, URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            raise CollectorError(f"Wazuh Manager API authentication failed: {exc}") from exc

        token = (data.get("data") or {}).get("token")
        if not token:
            raise CollectorError("Wazuh Manager API did not return a JWT token.")
        self._jwt_token = str(token)
        return self._jwt_token

    def list_agents(self) -> list[dict[str, Any]]:
        """List enrolled Wazuh agents and their status via the Manager REST API."""
        token = self._authenticate_manager_api()
        url = f"https://{self._config.host}:{self._config.api_port}/agents"
        api_ctx = ssl.create_default_context()
        api_ctx.check_hostname = False
        api_ctx.verify_mode = ssl.CERT_NONE
        req = Request(url, method="GET", headers={"Authorization": f"Bearer {token}"})
        try:
            with urlopen(req, context=api_ctx, timeout=self._config.timeout_seconds) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except (HTTPError, URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            raise CollectorError(f"Failed to query Wazuh Manager agents: {exc}") from exc
        return list((payload.get("data") or {}).get("affected_items") or [])
