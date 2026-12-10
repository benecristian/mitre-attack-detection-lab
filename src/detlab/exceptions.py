"""Custom exception hierarchy for detlab."""

from __future__ import annotations


class DetLabError(Exception):
    """Base exception for all detlab errors."""


class ConfigError(DetLabError):
    """Raised when lab paths, manifests, or secret files are missing or invalid."""


class ParseError(DetLabError):
    """Raised when raw telemetry records cannot be parsed or normalized."""


class RuleValidationError(DetLabError):
    """Raised when a Sigma or Wazuh rule fails structural or policy validation."""


class UnsupportedSigmaFeatureError(DetLabError):
    """Raised explicitly when offline Sigma evaluation encounters an unsupported
    modifier, condition operator, or correlation type rather than silently ignoring it.
    """


class CollectorError(DetLabError):
    """Raised when communicating with the Wazuh Indexer or Manager API fails."""
