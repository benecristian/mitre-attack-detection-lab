"""Detection rule metadata validation and offline Sigma evaluation."""

from __future__ import annotations

from detlab.detection.evaluator import SigmaEvaluator, parse_timespan
from detlab.detection.validator import (
    BANNED_LAB_MARKERS,
    extract_sigma_metadata,
    load_sigma_documents,
    validate_repository_rules,
)

__all__ = [
    "BANNED_LAB_MARKERS",
    "SigmaEvaluator",
    "extract_sigma_metadata",
    "load_sigma_documents",
    "parse_timespan",
    "validate_repository_rules",
]
