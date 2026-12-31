"""Entity risk profiling (hosts, users, source IPs) computed locally from SQLite records."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any, Mapping, Sequence

import config


@dataclass(slots=True)
class EntityRiskProfile:
    """Transparent risk summary for a single host, user, or source IP."""

    entity_type: str
    entity_value: str
    risk_score: float
    risk_level: str
    actionable_alerts: int
    total_alerts: int
    false_positive_alerts: int
    distinct_tactics: list[str]
    watchlist_hit_count: int
    injection_flag_count: int
    alert_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize entity risk profile to a dictionary."""
        return asdict(self)


def _clean_entity(value: Any) -> str:
    text = str(value or "").strip()
    if text.lower() in {"", "n/a", "none", "null", "unknown", "-"}:
        return ""
    return text


def _risk_level(score: float) -> str:
    if score >= 75.0:
        return "Critical"
    if score >= 50.0:
        return "High"
    if score >= 25.0:
        return "Medium"
    return "Low"


def compute_entity_risk_profiles(
    records: Sequence[Mapping[str, Any]],
    entity_type: str = "host",
) -> list[EntityRiskProfile]:
    """Compute ranked 0-100 risk profiles for ``host``, ``src_ip``, or ``user``.

    Alerts closed with status ``False Positive`` or flagged ``likely_false_positive``
    are counted under ``false_positive_alerts`` and excluded from risk points so
    benign scanners/backups do not falsely inflate entity risk.
    """
    if entity_type not in {"host", "src_ip", "user"}:
        raise ValueError(f"Unsupported entity_type '{entity_type}'. Use 'host', 'src_ip', or 'user'.")

    grouped: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for rec in records:
        val = _clean_entity(rec.get(entity_type))
        if val:
            key = val.lower() if entity_type in {"host", "user"} else val
            grouped[key].append(rec)

    profiles: list[EntityRiskProfile] = []
    for _key, recs in grouped.items():
        display_val = _clean_entity(recs[0].get(entity_type))
        actionable = 0
        fp_count = 0
        sev_points = 0.0
        tactics_set: set[str] = set()
        wl_hits = 0
        inj_flags = 0

        for rec in recs:
            human_fp = str(rec.get("case_status") or "") == "False Positive"
            llm_fp = bool(rec.get("likely_false_positive"))
            inj_flagged = bool(rec.get("injection_flagged"))
            # Respect an explicit human "False Positive" case verdict.
            # Do NOT let an LLM false-positive claim hide risk when prompt injection was flagged.
            if human_fp or (llm_fp and not inj_flagged):
                fp_count += 1
                continue
            actionable += 1
            sev = str(rec.get("severity") or "Medium").capitalize()
            sev_points += float(config.ENTITY_RISK_SEVERITY_WEIGHTS.get(sev, 12.0))
            for det in rec.get("technique_details") or []:
                if isinstance(det, dict):
                    for tac in det.get("tactics") or []:
                        if tac:
                            tactics_set.add(str(tac).lower())
            if rec.get("watchlist_hits"):
                wl_hits += 1
            if inj_flagged:
                inj_flags += 1

        raw_score = (
            sev_points
            + len(tactics_set) * config.ENTITY_RISK_TACTIC_WEIGHT
            + wl_hits * config.ENTITY_RISK_WATCHLIST_WEIGHT
            + inj_flags * config.ENTITY_RISK_INJECTION_WEIGHT
        )
        score = round(max(0.0, min(100.0, raw_score)), 2)

        profiles.append(
            EntityRiskProfile(
                entity_type=entity_type,
                entity_value=display_val,
                risk_score=score,
                risk_level=_risk_level(score),
                actionable_alerts=actionable,
                total_alerts=len(recs),
                false_positive_alerts=fp_count,
                distinct_tactics=sorted(tactics_set),
                watchlist_hit_count=wl_hits,
                injection_flag_count=inj_flags,
                alert_ids=[str(r.get("alert_id") or "") for r in recs],
            )
        )

    profiles.sort(key=lambda p: (p.risk_score, p.actionable_alerts, p.total_alerts), reverse=True)
    return profiles


def lookup_entity_context(
    records: Sequence[Mapping[str, Any]],
    host: str = "",
    src_ip: str = "",
    user: str = "",
    exclude_alert_id: str = "",
) -> dict[str, EntityRiskProfile]:
    """Return prior risk profile context for any non-empty host/src_ip/user on an alert."""
    filtered = [
        r for r in records
        if not exclude_alert_id or str(r.get("alert_id") or "") != exclude_alert_id
    ]
    context: dict[str, EntityRiskProfile] = {}
    targets = [("host", host), ("src_ip", src_ip), ("user", user)]
    for etype, target_val in targets:
        cleaned = _clean_entity(target_val)
        if not cleaned:
            continue
        target_key = cleaned.lower() if etype in {"host", "user"} else cleaned
        for prof in compute_entity_risk_profiles(filtered, entity_type=etype):
            pkey = prof.entity_value.lower() if etype in {"host", "user"} else prof.entity_value
            if pkey == target_key:
                context[etype] = prof
                break
    return context
