"""Detection accuracy metrics and Markdown evaluation/incident report generation."""

from __future__ import annotations

from detlab.reporting.markdown import (
    render_evaluation_markdown,
    render_incident_draft_markdown,
)
from detlab.reporting.metrics import (
    DEFAULT_METRIC_LIMITATIONS,
    calculate_metrics,
    load_validation_records,
)

__all__ = [
    "DEFAULT_METRIC_LIMITATIONS",
    "calculate_metrics",
    "load_validation_records",
    "render_evaluation_markdown",
    "render_incident_draft_markdown",
]
