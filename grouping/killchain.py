"""MITRE ATT&CK kill-chain progression scoring for correlated incidents."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

import config
from grouping.grouper import IncidentGroup

TACTIC_ORDER: tuple[str, ...] = config.MITRE_TACTIC_ORDER

_SEVERITY_BONUS = {"Low": 5.0, "Medium": 12.0, "High": 22.0, "Critical": 30.0}
_LATE_STAGE_TACTICS = {"lateral-movement", "collection", "command-and-control", "exfiltration", "impact"}


@dataclass(slots=True)
class KillChainAssessment:
    """Kill-chain coverage and escalation score for an ``IncidentGroup``."""

    incident_id: str
    progression_score: float
    stage_label: str
    observed_tactics: list[str]
    tactic_coverage_flags: dict[str, bool]
    kill_chain_span: int
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize kill-chain assessment to a dictionary."""
        return asdict(self)


def assess_incident_killchain(incident: IncidentGroup) -> KillChainAssessment:
    """Evaluate how far a correlated incident progressed along the MITRE ATT&CK kill chain."""
    observed_set: set[str] = set()
    for tech in incident.all_techniques:
        for tac in tech.get("tactics") or []:
            slug = str(tac).strip().lower()
            if slug:
                observed_set.add(slug)

    ordered_observed = [t for t in TACTIC_ORDER if t in observed_set]
    extras = sorted(t for t in observed_set if t not in TACTIC_ORDER)
    observed_tactics = ordered_observed + extras
    coverage_flags = {t: (t in observed_set) for t in TACTIC_ORDER}

    indices = [TACTIC_ORDER.index(t) for t in ordered_observed]
    span = (max(indices) - min(indices) + 1) if indices else 0

    sev_pts = _SEVERITY_BONUS.get(incident.max_severity, 12.0)
    tactic_pts = min(30.0, len(observed_tactics) * 10.0)
    span_pts = min(20.0, span * 2.5)
    volume_pts = min(10.0, max(0, incident.alert_count - 1) * 3.0)
    late_bonus = 10.0 if (observed_set & _LATE_STAGE_TACTICS) else 0.0

    has_injection = any(bool(a.get("injection_flagged")) for a in incident.alerts)
    all_fp_llm = bool(incident.alerts) and all(bool(a.get("likely_false_positive")) for a in incident.alerts)
    all_fp_effective = all_fp_llm and not has_injection
    raw_score = sev_pts + tactic_pts + span_pts + volume_pts + late_bonus
    if all_fp_effective:
        raw_score *= 0.2

    score = round(max(0.0, min(100.0, raw_score)), 2)

    if all_fp_effective:
        stage = "Likely Benign / Noise"
    elif observed_set & {"impact", "exfiltration"} or (len(observed_tactics) >= 4):
        stage = "Late-Stage / Critical Campaign"
    elif len(observed_tactics) >= 2 or (observed_set & _LATE_STAGE_TACTICS):
        stage = "Active Multi-Stage / Post-Exploitation"
    elif incident.alert_count >= 2:
        stage = "Repeated Single-Stage Activity"
    else:
        stage = "Isolated Event"

    reasons = [
        f"Peak severity ({incident.max_severity}): +{sev_pts:.1f}",
        f"Distinct tactics ({len(observed_tactics)}): +{tactic_pts:.1f}",
        f"Kill-chain span ({span} phase(s)): +{span_pts:.1f}",
        f"Correlated alert volume ({incident.alert_count} alert(s)): +{volume_pts:.1f}",
    ]
    if late_bonus > 0:
        reasons.append(f"Late-stage tactic observed (lateral/collection/C2/exfil/impact): +{late_bonus:.1f}")
    if all_fp_llm and has_injection:
        reasons.append(
            "False-positive reduction (×0.20) SKIPPED because a member alert has a prompt-injection flag."
        )
    elif all_fp_effective:
        reasons.append("All member alerts flagged likely false positive (×0.20).")

    return KillChainAssessment(
        incident_id=incident.incident_id,
        progression_score=score,
        stage_label=stage,
        observed_tactics=observed_tactics,
        tactic_coverage_flags=coverage_flags,
        kill_chain_span=span,
        reasons=reasons,
    )
