"""Configuration, path discovery, credential loading, and logging setup."""

from __future__ import annotations

from dataclasses import dataclass
import json
import logging
import os
from pathlib import Path

from detlab.exceptions import ConfigError

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class WazuhConnectionConfig:
    """Connection parameters for the isolated lab Wazuh Indexer and Manager API.

    Passwords are held only in memory and intentionally excluded from ``repr``.
    """

    host: str
    indexer_port: int = 9200
    api_port: int = 55000
    readall_username: str = "readall"
    readall_password: str = ""
    api_username: str = "wazuh-wui"
    api_password: str = ""
    ca_cert_path: Path | None = None
    timeout_seconds: float = 10.0

    def __repr__(self) -> str:
        return (
            f"WazuhConnectionConfig(host={self.host!r}, indexer_port={self.indexer_port}, "
            f"api_port={self.api_port}, readall_username={self.readall_username!r}, "
            f"ca_cert_path={self.ca_cert_path!r})"
        )


def configure_logging(level: str = "INFO") -> None:
    """Configure structured root logging for CLI and automation runs."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logging.basicConfig(
        level=numeric_level,
        format="%(asctime)s %(levelname)-7s [%(name)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )


def find_repo_root(start: Path | None = None) -> Path:
    """Locate the repository root containing ``detection-rules`` and ``scenarios``.

    Args:
        start: Optional starting path (defaults to current working directory,
            falling back to the installed package tree).

    Raises:
        ConfigError: If no valid repository root can be found.
    """
    candidates = [start.resolve()] if start is not None else [Path.cwd().resolve(), Path(__file__).resolve()]
    for origin in candidates:
        for directory in (origin, *origin.parents):
            if (directory / "detection-rules").is_dir() and (directory / "scenarios").is_dir():
                return directory
    raise ConfigError(
        "Could not locate repository root containing 'detection-rules/' and 'scenarios/'. "
        "Pass --repo-root explicitly."
    )


def get_detlab_state_dir() -> Path:
    """Return the host-local state directory (``~/.detlab`` or ``DETLAB_STATE_DIR``)."""
    override = os.environ.get("DETLAB_STATE_DIR")
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".detlab").resolve()


def load_wazuh_config(state_dir: Path | None = None) -> WazuhConnectionConfig:
    """Load non-privileged ``readall`` and API credentials from ``~/.detlab/secrets``.

    Raises:
        ConfigError: If ``wazuh-secrets.json`` or ``root-ca.pem`` is missing or malformed.
    """
    base = state_dir or get_detlab_state_dir()
    secrets_dir = base / "secrets"
    secrets_file = secrets_dir / "wazuh-secrets.json"
    ca_file = secrets_dir / "root-ca.pem"

    if not secrets_file.is_file():
        raise ConfigError(f"Wazuh secrets file not found: {secrets_file}")
    if not ca_file.is_file():
        raise ConfigError(f"Wazuh root CA certificate not found: {ca_file}")

    try:
        raw = json.loads(secrets_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Failed to parse {secrets_file}: {exc}") from exc

    required = ("lab_ip", "readall_password", "api_password")
    missing = [key for key in required if not raw.get(key)]
    if missing:
        raise ConfigError(f"Missing keys in {secrets_file}: {', '.join(missing)}")

    logger.debug("Loaded Wazuh connection config for host %s", raw["lab_ip"])
    return WazuhConnectionConfig(
        host=str(raw["lab_ip"]),
        readall_password=str(raw["readall_password"]),
        api_password=str(raw["api_password"]),
        ca_cert_path=ca_file,
    )
