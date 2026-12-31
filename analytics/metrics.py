"""Pure-Python / pandas aggregations for the Overview dashboard, heatmap, timeline, and Queue filters."""

from __future__ import annotations

from collections import Counter
from datetime import date, datetime
from typing import Any, Mapping, Sequence

import pandas as pd

import config
from grouping.grouper import IncidentGroup
from ingestion.parser import parse_timestamp

# Standard MITRE ATT&CK Enterprise kill-chain ordering (single source of truth in config.py)
TACTIC_ORDER: tuple[str, ...] = config.MITRE_TACTIC_ORDER


def build_overview_stats(records: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Compute KPI metrics, severity split, and case status counts."""
    sev_counts = {sev: 0 for sev in config.ALLOWED_SEVERITIES}
    status_counts = {status: 0 for status in config.CASE_STATUSES}

    needs_review = 0
    watchlist_hits = 0
    injection_flagged = 0
    fp_count = 0

    for rec in records:
        sev = str(rec.get("severity") or "Medium")
        if sev in sev_counts:
            sev_counts[sev] += 1
        else:
            sev_counts[sev] = sev_counts.get(sev, 0) + 1

        status = str(rec.get("case_status") or "New")
        if status in status_counts:
            status_counts[status] += 1
        else:
            status_counts[status] = status_counts.get(status, 0) + 1

        if rec.get("needs_human_review"):
            needs_review += 1
        if rec.get("watchlist_hits"):
            watchlist_hits += 1
        if rec.get("injection_flagged"):
            injection_flagged += 1
        if rec.get("likely_false_positive"):
            fp_count += 1

    return {
        "total_alerts": len(records),
        "needs_human_review": needs_review,
        "watchlist_hits": watchlist_hits,
        "injection_flagged": injection_flagged,
        "likely_false_positives": fp_count,
        "severity_counts": sev_counts,
        "status_counts": status_counts,
    }


def build_volume_over_time(
    records: Sequence[Mapping[str, Any]],
    bucket: str = "h",
) -> pd.DataFrame:
    """Aggregate alert counts by time bucket for the Overview volume chart."""
    timestamps = [parse_timestamp(str(r.get("timestamp") or "")) for r in records]
    valid = [ts for ts in timestamps if ts is not None]
    if not valid:
        return pd.DataFrame(columns=["time_bucket", "alert_count"])

    series = pd.Series(pd.to_datetime(valid, utc=True))
    bucketed = series.dt.floor(bucket)
    counts = bucketed.value_counts().sort_index()
    return pd.DataFrame(
        {"time_bucket": counts.index, "alert_count": counts.values}
    )


def build_top_entities(
    records: Sequence[Mapping[str, Any]],
    field: str = "host",
    top_n: int = 10,
) -> pd.DataFrame:
    """Return top-N non-empty hosts or source IPs ranked by alert count."""
    counter: Counter[str] = Counter()
    for rec in records:
        raw = str(rec.get(field) or "").strip()
        if raw and raw.lower() not in {"n/a", "none", "unknown", "-"}:
            counter[raw] += 1
    if not counter:
        return pd.DataFrame(columns=[field, "count"])
    rows = [{field: key, "count": val} for key, val in counter.most_common(top_n)]
    return pd.DataFrame(rows)


def build_mitre_heatmap_data(records: Sequence[Mapping[str, Any]]) -> pd.DataFrame:
    """Build a tactic × technique count table suitable for an Altair heatmap."""
    counts: Counter[tuple[str, str, str]] = Counter()
    for rec in records:
        details = rec.get("technique_details") or []
        if details:
            for item in details:
                if not isinstance(item, dict) or not item.get("id"):
                    continue
                tid = str(item["id"]).strip().upper()
                name = str(item.get("name") or tid).strip()
                tactics = item.get("tactics") or ["unknown"]
                for tactic in tactics:
                    t_slug = str(tactic).strip().lower() or "unknown"
                    counts[(t_slug, tid, name)] += 1
        else:
            for tid in rec.get("techniques") or []:
                norm_tid = str(tid).strip().upper()
                if norm_tid:
                    counts[("unknown", norm_tid, norm_tid)] += 1

    if not counts:
        return pd.DataFrame(columns=["tactic", "technique_id", "technique_label", "count"])

    rows = [
        {
            "tactic": tactic,
            "technique_id": tid,
            "technique_label": f"{tid} — {name[:28]}",
            "count": count,
        }
        for (tactic, tid, name), count in counts.items()
    ]
    df = pd.DataFrame(rows)
    order_map = {t: i for i, t in enumerate(TACTIC_ORDER)}
    df["tactic_rank"] = df["tactic"].map(lambda t: order_map.get(t, 999))
    df = df.sort_values(["tactic_rank", "count", "technique_id"], ascending=[True, False, True])
    return df.drop(columns=["tactic_rank"]).reset_index(drop=True)


def build_incident_timeline_data(incident: IncidentGroup) -> pd.DataFrame:
    """Return chronological rows for plotting an incident's member-alert timeline."""
    rows: list[dict[str, Any]] = []
    for idx, rec in enumerate(incident.alerts, start=1):
        dt = parse_timestamp(str(rec.get("timestamp") or ""))
        tactics_set: list[str] = []
        for detail in rec.get("technique_details") or []:
            if isinstance(detail, dict):
                for tac in detail.get("tactics") or []:
                    if tac not in tactics_set:
                        tactics_set.append(str(tac))
        rows.append(
            {
                "order": idx,
                "alert_id": str(rec.get("alert_id") or ""),
                "timestamp": str(rec.get("timestamp") or "N/A"),
                "parsed_ts": dt,
                "severity": str(rec.get("severity") or "Medium"),
                "priority_score": float(rec.get("priority_score", 0.0)),
                "host": str(rec.get("host") or "N/A"),
                "src_ip": str(rec.get("src_ip") or "N/A"),
                "rule_description": str(rec.get("rule_description") or ""),
                "techniques": ", ".join(rec.get("techniques") or []) or "None",
                "tactics": ", ".join(tactics_set) or "unknown",
            }
        )
    return pd.DataFrame(rows)


def filter_queue_records(
    records: Sequence[Mapping[str, Any]],
    severities: Sequence[str] | None = None,
    statuses: Sequence[str] | None = None,
    fp_filter: str = "All",
    review_only: bool = False,
    watchlist_only: bool = False,
    injection_only: bool = False,
    search_text: str = "",
    date_from: date | None = None,
    date_to: date | None = None,
) -> list[dict[str, Any]]:
    """Filter persisted triage records by workflow fields, flags, dates, and text query."""
    sev_set = {s.strip() for s in severities} if severities else None
    status_set = {s.strip() for s in statuses} if statuses else None
    query = search_text.strip().lower()

    results: list[dict[str, Any]] = []
    for rec in records:
        if sev_set is not None and str(rec.get("severity") or "") not in sev_set:
            continue
        if status_set is not None and str(rec.get("case_status") or "New") not in status_set:
            continue

        is_fp = bool(rec.get("likely_false_positive"))
        if fp_filter == "Actionable Only" and is_fp:
            continue
        if fp_filter == "Likely FP Only" and not is_fp:
            continue

        if review_only and not bool(rec.get("needs_human_review")):
            continue
        if watchlist_only and not bool(rec.get("watchlist_hits")):
            continue
        if injection_only and not bool(rec.get("injection_flagged")):
            continue

        if date_from is not None or date_to is not None:
            dt: datetime | None = parse_timestamp(str(rec.get("timestamp") or ""))
            if dt is None:
                continue
            alert_day = dt.date()
            if date_from is not None and alert_day < date_from:
                continue
            if date_to is not None and alert_day > date_to:
                continue

        if query:
            haystack = " ".join(
                [
                    str(rec.get("alert_id") or ""),
                    str(rec.get("host") or ""),
                    str(rec.get("src_ip") or ""),
                    str(rec.get("user") or ""),
                    str(rec.get("rule_description") or ""),
                    str(rec.get("summary") or ""),
                    " ".join(rec.get("techniques") or []),
                ]
            ).lower()
            if query not in haystack:
                continue

        results.append(dict(rec))
    return results
