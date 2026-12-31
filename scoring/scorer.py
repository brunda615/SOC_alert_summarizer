"""Numeric priority scoring and queue ranking for triaged SIEM alerts."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Sequence, TypeVar

import config

T = TypeVar("T")


@dataclass(slots=True)
class PriorityBreakdown:
    """Detailed explanation of how a numeric priority score was computed."""

    score: float
    severity: str
    severity_base: float
    rule_level: int
    rule_level_points: float
    technique_count: int
    technique_points: float
    pre_fp_score: float
    likely_false_positive: bool
    fp_multiplier: float
    fp_adjustment: float
    reasons: list[str] = field(default_factory=list)
    injection_flagged: bool = False
    fp_reduction_skipped: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize priority breakdown to a dictionary."""
        return asdict(self)


def explain_priority_score(
    severity: str,
    rule_level: int,
    likely_false_positive: bool,
    technique_count: int,
    injection_flagged: bool = False,
) -> PriorityBreakdown:
    """Compute a 0-100 priority score together with every contributing component."""
    norm_sev = str(severity).strip().capitalize()
    if norm_sev not in config.SEVERITY_BASE_SCORES:
        norm_sev = "Medium"
    base = float(config.SEVERITY_BASE_SCORES[norm_sev])

    clamped_rule_level = max(0, min(int(rule_level), 15))
    rule_component = round(clamped_rule_level * config.PRIORITY_RULE_LEVEL_WEIGHT, 2)

    clamped_techniques = max(0, int(technique_count))
    technique_component = round(
        min(clamped_techniques * config.PRIORITY_TECHNIQUE_WEIGHT, config.PRIORITY_TECHNIQUE_CAP),
        2,
    )

    uncapped = base + rule_component + technique_component
    pre_fp = round(min(100.0, uncapped), 2)
    skip_fp = bool(likely_false_positive and injection_flagged)
    multiplier = (
        float(config.PRIORITY_FP_MULTIPLIER)
        if (likely_false_positive and not injection_flagged)
        else 1.0
    )
    final_raw = pre_fp * multiplier
    final_score = round(max(0.0, min(100.0, final_raw)), 2)
    fp_adjustment = round(final_score - pre_fp, 2)

    reasons = [
        f"Severity base ({norm_sev}): +{base:.1f}",
        f"Wazuh rule level ({clamped_rule_level}/15 × {config.PRIORITY_RULE_LEVEL_WEIGHT:g}): +{rule_component:.1f}",
        f"MITRE techniques ({clamped_techniques} mapped, cap +{config.PRIORITY_TECHNIQUE_CAP:.1f}): +{technique_component:.1f}",
    ]
    if uncapped > 100.0:
        reasons.append(f"Capped pre-FP subtotal from {uncapped:.1f} to 100.0.")
    if skip_fp:
        reasons.append(
            "False-positive reduction (×0.25) SKIPPED because prompt-injection patterns were flagged."
        )
    elif likely_false_positive:
        reasons.append(
            f"Likely false positive multiplier (×{multiplier:g}): {fp_adjustment:.1f}"
        )
    reasons.append(f"Final priority score: {final_score:.1f}/100")

    return PriorityBreakdown(
        score=final_score,
        severity=norm_sev,
        severity_base=base,
        rule_level=clamped_rule_level,
        rule_level_points=rule_component,
        technique_count=clamped_techniques,
        technique_points=technique_component,
        pre_fp_score=pre_fp,
        likely_false_positive=bool(likely_false_positive),
        fp_multiplier=multiplier,
        fp_adjustment=fp_adjustment,
        reasons=reasons,
        injection_flagged=bool(injection_flagged),
        fp_reduction_skipped=skip_fp,
    )


def compute_priority_score(
    severity: str,
    rule_level: int,
    likely_false_positive: bool,
    technique_count: int,
    injection_flagged: bool = False,
) -> float:
    """Compute a 0-100 priority score from triage severity, rule level, FP flag, and techniques.

    If ``injection_flagged`` is True, the false-positive reduction multiplier is
    skipped so an attacker cannot lower an alert's priority via prompt injection.

    Args:
        severity: Validated severity label (``Low``, ``Medium``, ``High``, ``Critical``).
        rule_level: Wazuh rule severity level (typically 0-15).
        likely_false_positive: True if the alert is assessed as a likely false positive.
        technique_count: Number of validated MITRE ATT&CK techniques mapped to the alert.
        injection_flagged: True if prompt-injection patterns were detected in alert fields.

    Returns:
        Numeric priority score in ``[0.0, 100.0]`` rounded to two decimal places.
    """
    return explain_priority_score(
        severity=severity,
        rule_level=rule_level,
        likely_false_positive=likely_false_positive,
        technique_count=technique_count,
        injection_flagged=injection_flagged,
    ).score


def _extract_sort_key(item: Any) -> tuple[float, int, str]:
    """Extract deterministic descending sort key for triaged dict or object records."""
    if isinstance(item, dict):
        score = float(item.get("priority_score", 0.0))
        rule_level = int(item.get("rule_level", 0))
        ts = str(item.get("timestamp", ""))
        return (score, rule_level, ts)

    score = float(getattr(item, "priority_score", 0.0))
    alert = getattr(item, "alert", None)
    rule_level = int(getattr(alert, "rule_level", getattr(item, "rule_level", 0)))
    ts = str(getattr(alert, "timestamp", getattr(item, "timestamp", "")))
    return (score, rule_level, ts)


def rank_alerts(triaged_alerts: Sequence[T]) -> list[T]:
    """Return a new list of triaged alerts sorted from highest to lowest priority score."""
    return sorted(triaged_alerts, key=_extract_sort_key, reverse=True)
