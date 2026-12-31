"""Group correlated SOC alerts into incidents by host or source IP within a time window."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Any, Sequence

import config
from ingestion.parser import parse_timestamp

_SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


@dataclass(slots=True)
class IncidentGroup:
    """A correlated cluster of related alerts sharing host or source IP in a time window.

    Attributes:
        incident_id: Deterministic incident identifier (e.g. ``INC-001``).
        start_time: Earliest alert timestamp in the incident.
        end_time: Latest alert timestamp in the incident.
        alert_count: Number of alerts correlated into this incident.
        hosts: Unique non-empty host names involved.
        src_ips: Unique non-empty source IPs involved.
        users: Unique non-empty usernames involved.
        max_severity: Highest validated severity across member alerts.
        max_priority_score: Highest priority score across member alerts.
        all_techniques: Deduplicated MITRE technique details observed across the incident.
        combined_summary: Plain-English combined narrative summarizing the incident.
        recommended_actions: Deduplicated Tier-1 analyst next steps across alerts.
        alerts: Member alert dictionaries ordered chronologically.
    """

    incident_id: str
    start_time: str
    end_time: str
    alert_count: int
    hosts: list[str]
    src_ips: list[str]
    users: list[str]
    max_severity: str
    max_priority_score: float
    all_techniques: list[dict[str, Any]]
    combined_summary: str
    recommended_actions: list[str]
    alerts: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize incident group to a dictionary."""
        return asdict(self)


def _extract_record(item: Any) -> dict[str, Any]:
    """Normalize either a ``TriagedAlert`` object or flat dict into a uniform dict."""
    if isinstance(item, dict):
        return dict(item)
    if hasattr(item, "to_flat_dict"):
        return item.to_flat_dict()
    raise TypeError(f"Unsupported triaged alert type for grouping: {type(item).__name__}")


def _clean_entity(value: Any) -> str:
    """Normalize host/IP identifiers for matching while excluding blanks."""
    if value is None:
        return ""
    text = str(value).strip()
    if text.lower() in {"", "n/a", "none", "unknown", "-"}:
        return ""
    return text


class _UnionFind:
    """Disjoint-set structure for transitive correlation clustering."""

    def __init__(self, size: int) -> None:
        self.parent = list(range(size))

    def find(self, x: int) -> int:
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra = self.find(a)
        rb = self.find(b)
        if ra != rb:
            if ra < rb:
                self.parent[rb] = ra
            else:
                self.parent[ra] = rb


def _build_combined_summary(
    records: list[dict[str, Any]],
    hosts: list[str],
    src_ips: list[str],
    users: list[str],
    techniques: list[dict[str, Any]],
    max_severity: str,
) -> str:
    """Build a concise combined plain-English summary for an incident."""
    host_text = ", ".join(hosts) if hosts else "unknown host"
    ip_text = ", ".join(src_ips) if src_ips else "no external source IP"
    user_text = ", ".join(users) if users else "N/A"
    tech_text = (
        ", ".join(f"{t['id']} ({t.get('name', t['id'])})" for t in techniques[:5])
        if techniques
        else "None mapped"
    )

    all_fp = all(bool(rec.get("likely_false_positive", False)) for rec in records)
    if len(records) == 1:
        single_summary = str(records[0].get("summary") or records[0].get("rule_description") or "")
        fp_note = " Flagged as likely benign/false positive." if all_fp else ""
        return (
            f"Single {max_severity}-severity alert on {host_text} (src_ip: {ip_text}, "
            f"user: {user_text}). {single_summary}{fp_note}"
        ).strip()

    progression = []
    seen_rules: set[str] = set()
    for rec in records:
        desc = str(rec.get("rule_description") or rec.get("summary") or "").strip()
        if desc and desc not in seen_rules:
            seen_rules.add(desc)
            progression.append(desc)
    progression_text = " -> ".join(progression[:4]) if progression else "multiple correlated events"
    fp_note = (
        " All member alerts appear to be benign false positives."
        if all_fp
        else " Human Tier-1 investigation recommended to confirm scope."
    )

    return (
        f"Correlated {len(records)} alerts ({max_severity} peak severity) affecting host(s) "
        f"[{host_text}] and source IP(s) [{ip_text}] (users: {user_text}). "
        f"Observed progression: {progression_text}. "
        f"MITRE ATT&CK techniques: {tech_text}.{fp_note}"
    )


def group_alerts_into_incidents(
    triaged_alerts: Sequence[Any],
    window_minutes: int = config.DEFAULT_GROUPING_WINDOW_MINUTES,
) -> list[IncidentGroup]:
    """Group related alerts sharing ``src_ip`` or ``host`` within a time window.

    Args:
        triaged_alerts: Sequence of ``TriagedAlert`` objects or normalized triage dicts.
        window_minutes: Maximum time separation in minutes between two correlated alerts.

    Returns:
        List of ``IncidentGroup`` objects ordered by ``max_priority_score`` descending.
    """
    if not triaged_alerts:
        return []

    records = [_extract_record(item) for item in triaged_alerts]
    timestamps: list[datetime | None] = [
        parse_timestamp(str(rec.get("timestamp") or "")) for rec in records
    ]
    hosts = [_clean_entity(rec.get("host")).lower() for rec in records]
    src_ips = [_clean_entity(rec.get("src_ip")) for rec in records]

    window = timedelta(minutes=max(0, int(window_minutes)))
    uf = _UnionFind(len(records))

    n = len(records)
    for i in range(n):
        ts_i = timestamps[i]
        if ts_i is None:
            continue
        for j in range(i + 1, n):
            ts_j = timestamps[j]
            if ts_j is None:
                continue
            same_host = bool(hosts[i] and hosts[i] == hosts[j])
            same_ip = bool(src_ips[i] and src_ips[i] == src_ips[j])
            if not (same_host or same_ip):
                continue
            if abs(ts_i - ts_j) <= window:
                uf.union(i, j)

    clusters: dict[int, list[int]] = {}
    for idx in range(n):
        root = uf.find(idx)
        clusters.setdefault(root, []).append(idx)

    raw_incidents: list[IncidentGroup] = []
    for member_indices in clusters.values():
        member_indices_sorted = sorted(
            member_indices,
            key=lambda idx: (
                timestamps[idx] is None,
                timestamps[idx] or datetime.max,
                idx,
            ),
        )
        member_recs = [records[idx] for idx in member_indices_sorted]
        valid_ts = [str(records[idx].get("timestamp") or "") for idx in member_indices_sorted if timestamps[idx] is not None]
        start_time = valid_ts[0] if valid_ts else str(member_recs[0].get("timestamp") or "")
        end_time = valid_ts[-1] if valid_ts else str(member_recs[-1].get("timestamp") or "")

        unique_hosts = list(
            dict.fromkeys(_clean_entity(rec.get("host")) for rec in member_recs if _clean_entity(rec.get("host")))
        )
        unique_ips = list(
            dict.fromkeys(_clean_entity(rec.get("src_ip")) for rec in member_recs if _clean_entity(rec.get("src_ip")))
        )
        unique_users = list(
            dict.fromkeys(_clean_entity(rec.get("user")) for rec in member_recs if _clean_entity(rec.get("user")))
        )

        max_severity = max(
            (str(rec.get("severity") or "Medium") for rec in member_recs),
            key=lambda sev: _SEVERITY_RANK.get(sev, 0),
        )
        max_priority = max(float(rec.get("priority_score", 0.0)) for rec in member_recs)

        tech_map: dict[str, dict[str, Any]] = {}
        for rec in member_recs:
            details = rec.get("technique_details")
            if isinstance(details, list) and details:
                for detail in details:
                    if isinstance(detail, dict) and detail.get("id"):
                        tid = str(detail["id"]).upper()
                        if tid not in tech_map:
                            tech_map[tid] = {
                                "id": tid,
                                "name": str(detail.get("name") or tid),
                                "tactics": list(detail.get("tactics") or []),
                            }
            else:
                for tid in rec.get("techniques") or []:
                    norm_tid = str(tid).upper()
                    if norm_tid and norm_tid not in tech_map:
                        tech_map[norm_tid] = {"id": norm_tid, "name": norm_tid, "tactics": []}

        all_techniques = list(tech_map.values())

        actions: list[str] = []
        seen_actions: set[str] = set()
        for rec in member_recs:
            for step in rec.get("next_steps") or []:
                cleaned_step = str(step).strip()
                if cleaned_step and cleaned_step not in seen_actions:
                    seen_actions.add(cleaned_step)
                    actions.append(cleaned_step)

        summary = _build_combined_summary(
            records=member_recs,
            hosts=unique_hosts,
            src_ips=unique_ips,
            users=unique_users,
            techniques=all_techniques,
            max_severity=max_severity,
        )

        raw_incidents.append(
            IncidentGroup(
                incident_id="",
                start_time=start_time,
                end_time=end_time,
                alert_count=len(member_recs),
                hosts=unique_hosts,
                src_ips=unique_ips,
                users=unique_users,
                max_severity=max_severity,
                max_priority_score=round(max_priority, 2),
                all_techniques=all_techniques,
                combined_summary=summary,
                recommended_actions=actions,
                alerts=member_recs,
            )
        )

    raw_incidents.sort(
        key=lambda inc: (inc.max_priority_score, inc.alert_count),
        reverse=True,
    )
    for idx, incident in enumerate(raw_incidents, start=1):
        incident.incident_id = f"INC-{idx:03d}"

    return raw_incidents
