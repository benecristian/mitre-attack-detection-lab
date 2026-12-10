"""Evaluation charts rendered strictly from recorded validation run ledgers."""

from __future__ import annotations

import logging
from pathlib import Path

from detlab.models import ScenarioValidationRecord
from detlab.reporting.metrics import calculate_metrics

logger = logging.getLogger(__name__)


def generate_evaluation_charts(
    records: list[ScenarioValidationRecord],
    output_dir: Path,
) -> list[Path]:
    """Generate PNG charts summarizing 5-stage pipeline pass rates and suite metrics.

    Uses matplotlib's non-interactive ``Agg`` backend so chart generation works
    reliably in headless environments and CI.
    """
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    output_dir.mkdir(parents=True, exist_ok=True)
    generated: list[Path] = []

    primary_pos = [r for r in records if r.expected_positive and not r.case_label.startswith("variant-")]
    variant_pos = [r for r in records if r.expected_positive and r.case_label.startswith("variant-")]
    benigns = [r for r in records if not r.expected_positive]

    m_primary = calculate_metrics(primary_pos + benigns)
    m_variant = calculate_metrics(variant_pos + benigns)
    m_all = calculate_metrics(records)

    # ---------------------------------------------------------------- Chart 1: 5-Stage Pipeline Funnel
    stages = [
        ("G\nGenerated", "G_event_generated"),
        ("C\nCollected", "C_telemetry_collected"),
        ("M\nRule Matched", "M_rule_matched"),
        ("A\nAlert Fired", "A_alert_generated"),
        ("T\nATT&CK Mapped", "T_mitre_mapped"),
    ]
    labels = [s[0] for s in stages]
    primary_vals = [m_primary.stage_pass_rates[s[1]] * 100.0 for s in stages]
    variant_vals = [m_variant.stage_pass_rates[s[1]] * 100.0 for s in stages]

    x = list(range(len(labels)))
    width = 0.36
    fig, ax = plt.subplots(figsize=(9.5, 4.8), dpi=150)
    bars1 = ax.bar(
        [i - width / 2 for i in x],
        primary_vals,
        width,
        label=f"Primary Scenarios (n={len(primary_pos)})",
        color="#1f77b4",
    )
    bars2 = ax.bar(
        [i + width / 2 for i in x],
        variant_vals,
        width,
        label=f"Held-Out Variants (n={len(variant_pos)})",
        color="#ff7f0e",
    )
    ax.set_ylabel("Pass Rate (%)")
    ax.set_title("Five-Stage Detection Pipeline Pass Rates: Primary vs. Held-Out Variants", pad=28)
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 114)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.01), ncol=2, frameon=False)

    for bar in (*bars1, *bars2):
        h = bar.get_height()
        ax.annotate(
            f"{h:.0f}%",
            xy=(bar.get_x() + bar.get_width() / 2, h),
            xytext=(0, 3),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
        )

    fig.tight_layout()
    chart1 = output_dir / "stage_pipeline_funnel.png"
    fig.savefig(chart1)
    plt.close(fig)
    generated.append(chart1)

    # ---------------------------------------------------------------- Chart 2: Suite Metrics Comparison
    suites = [
        ("Primary +\nBenign", m_primary),
        ("Held-Out Variants +\nBenign", m_variant),
        ("Combined\n(All 25 Cases)", m_all),
    ]
    suite_names = [s[0] for s in suites]
    prec_vals = [(s[1].precision or 0.0) * 100.0 for s in suites]
    rec_vals = [(s[1].recall or 0.0) * 100.0 for s in suites]
    f1_vals = [(s[1].f1_score or 0.0) * 100.0 for s in suites]

    sx = list(range(len(suite_names)))
    sw = 0.25
    fig, ax = plt.subplots(figsize=(9.5, 4.8), dpi=150)
    b_p = ax.bar([i - sw for i in sx], prec_vals, sw, label="Precision", color="#2e7d32")
    b_r = ax.bar(sx, rec_vals, sw, label="Recall", color="#1565c0")
    b_f = ax.bar([i + sw for i in sx], f1_vals, sw, label="F1-Score", color="#6a1b9a")

    ax.set_ylabel("Score (%)")
    ax.set_title("Measured Detection Performance Across Evaluation Suites (Frozen Phase 4 Rules)", pad=28)
    ax.set_xticks(sx)
    ax.set_xticklabels(suite_names)
    ax.set_ylim(0, 114)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.01), ncol=3, frameon=False)

    for bar in (*b_p, *b_r, *b_f):
        h = bar.get_height()
        ax.annotate(
            f"{h:.1f}%",
            xy=(bar.get_x() + bar.get_width() / 2, h),
            xytext=(0, 3),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
        )

    fig.tight_layout()
    chart2 = output_dir / "suite_metrics_comparison.png"
    fig.savefig(chart2)
    plt.close(fig)
    generated.append(chart2)

    logger.info("Generated %d evaluation charts in %s", len(generated), output_dir)
    return generated
