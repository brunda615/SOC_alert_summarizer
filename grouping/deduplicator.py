"""Alert deduplication, fatigue-reduction metrics, and auditable suppression tagging."""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Any, Iterable, Mapping, Sequence

import config
from ingestion.parser import parse_timestamp


@dataclass(slots=True)
class DeduplicatedAlertGroup:
    """A representative alert merged with near-duplicate repeats inside a time window."""

    fingerprint: str
    representative: dict[str, Any]
    repeat_count: int
    alert_ids: list[str]
    first_seen: str
    last_seen: str
    suppressed_by: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize deduplicated alert group to a dictionary."""
        return asdict(self)


def compute_alert_fingerprint(record: Mapping[str, Any]) -> str:
    """Create a deterministic behavioral fingerprint for grouping duplicate alerts.

    Normalizes numbers (ports, PIDs, byte counts) in ``rule_description`` so
    repeated bursts of the same event collapse cleanly.
    """
    rule_id = str(record.get("rule_id") or "").strip().lower()
    host = str(record.get("host") or "").strip().lower()
    src_ip = str(record.get("src_ip") or "").strip().lower()
    user = str(record.get("user") or "").strip().lower()
    desc = str(record.get("rule_description") or "").strip().lower()
    desc_norm = re.sub(r"\d+", "#", desc)
    raw_key = f"{rule_id}|{host}|{src_ip}|{user}|{desc_norm}"
    return hashlib.sha1(raw_key.encode("utf-8")).hexdigest()[:12]


def find_matching_suppressions(
    record: Mapping[str, Any],
    suppression_rules: Iterable[Mapping[str, Any]],
) -> list[str]:
    """Return labels of local suppression rules matching an alert (never hides alerts!)."""
    alert_rule_id = str(record.get("rule_id") or "").strip().lower()
    alert_host = str(record.get("host") or "").strip().lower()
    alert_ip = str(record.get("src_ip") or "").strip().lower()
    alert_user = str(record.get("user") or "").strip().lower()

    matches: list[str] = []
    for rule in suppression_rules:
        if not rule.get("enabled", True):
            continue
        r_id = str(rule.get("rule_id") or "").strip().lower()
        r_host = str(rule.get("host") or "").strip().lower()
        r_ip = str(rule.get("src_ip") or "").strip().lower()
        r_user = str(rule.get("user") or "").strip().lower()
        if not any((r_id, r_host, r_ip, r_user)):
            continue
        if r_id and r_id != alert_rule_id:
            continue
        if r_host and r_host != alert_host:
            continue
        if r_ip and r_ip != alert_ip:
            continue
        if r_user and r_user != alert_user:
            continue
        matches.append(str(rule.get("name") or f"Rule #{rule.get('id', '?')}"))
    return matches


def deduplicate_alerts(
    records: Sequence[Mapping[str, Any]],
    window_minutes: int = config.DEFAULT_DEDUP_WINDOW_MINUTES,
    suppression_rules: Iterable[Mapping[str, Any]] = (),
) -> tuple[list[DeduplicatedAlertGroup], dict[str, Any]]:
    """Collapse repeated alert bursts sharing a fingerprint inside ``window_minutes``.

    Returns:
        Tuple of ``(groups, stats)`` where ``stats`` includes ``total_alerts``,
        ``unique_groups``, ``duplicates_collapsed``, ``noise_reduction_pct``,
        and ``suppressed_alerts`` (tagged for audit visibility, never dropped).
    """
    rules_list = list(suppression_rules)
    if not records:
        return [], {
            "total_alerts": 0,
            "unique_groups": 0,
            "duplicates_collapsed": 0,
            "noise_reduction_pct": 0.0,
            "suppressed_alerts": 0,
        }

    window = timedelta(minutes=max(0, int(window_minutes)))
    enriched: list[tuple[str, datetime | None, dict[str, Any], list[str]]] = []
    suppressed_count = 0
    for rec in records:
        rec_copy = dict(rec)
        fp = compute_alert_fingerprint(rec_copy)
        ts = parse_timestamp(str(rec_copy.get("timestamp") or ""))
        sup_hits = find_matching_suppressions(rec_copy, rules_list)
        if sup_hits:
            suppressed_count += 1
        enriched.append((fp, ts, rec_copy, sup_hits))

    # Sort chronologically within each fingerprint to build sliding windows accurately
    enriched.sort(
        key=lambda item: (item[0], item[1] is None, item[1] or datetime.max)
    )

    groups: list[DeduplicatedAlertGroup] = []
    current_by_fp: dict[str, list[tuple[datetime | None, dict[str, Any], list[str]]]] = {}

    def _flush_cluster(fp: str, cluster: list[tuple[datetime | None, dict[str, Any], list[str]]]) -> None:
        if not cluster:
            return
        rep = max(cluster, key=lambda c: float(c[1].get("priority_score", 0.0)))[1]
        valid_ts = [str(c[1].get("timestamp") or "") for c in cluster if c[0] is not None]
        first_seen = valid_ts[0] if valid_ts else str(cluster[0][1].get("timestamp") or "")
        last_seen = valid_ts[-1] if valid_ts else str(cluster[-1][1].get("timestamp") or "")
        sup_labels = list(dict.fromkeys(label for c in cluster for label in c[2]))
        groups.append(
            DeduplicatedAlertGroup(
                fingerprint=fp,
                representative=rep,
                repeat_count=len(cluster),
                alert_ids=[str(c[1].get("alert_id") or "") for c in cluster],
                first_seen=first_seen,
                last_seen=last_seen,
                suppressed_by=sup_labels,
            )
        )

    for fp, ts, rec_copy, sup_hits in enriched:
        if fp not in current_by_fp:
            current_by_fp[fp] = [(ts, rec_copy, sup_hits)]
            continue
        cluster = current_by_fp[fp]
        last_ts = cluster[-1][0]
        if ts is not None and last_ts is not None and abs(ts - last_ts) <= window:
            cluster.append((ts, rec_copy, sup_hits))
        else:
            _flush_cluster(fp, cluster)
            current_by_fp[fp] = [(ts, rec_copy, sup_hits)]

    for fp, cluster in current_by_fp.items():
        _flush_cluster(fp, cluster)

    groups.sort(
        key=lambda g: (float(g.representative.get("priority_score", 0.0)), g.repeat_count),
        reverse=True,
    )

    total = len(records)
    unique = len(groups)
    collapsed = total - unique
    pct = round((collapsed / total) * 100.0, 1) if total > 0 else 0.0

    return groups, {
        "total_alerts": total,
        "unique_groups": unique,
        "duplicates_collapsed": collapsed,
        "noise_reduction_pct": pct,
        "suppressed_alerts": suppressed_count,
    }
