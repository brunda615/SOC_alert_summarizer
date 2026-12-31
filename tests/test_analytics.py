"""Unit tests for Overview dashboard aggregations, heatmap, timeline, and Queue filtering."""

from __future__ import annotations

from datetime import date

from analytics.metrics import (
    build_incident_timeline_data,
    build_mitre_heatmap_data,
    build_overview_stats,
    build_top_entities,
    build_volume_over_time,
    filter_queue_records,
)
from grouping.grouper import group_alerts_into_incidents


def _sample_records() -> list[dict]:
    return [
        {
            "alert_id": "a1",
            "timestamp": "2026-11-29T10:00:00Z",
            "host": "web-01",
            "src_ip": "185.220.101.45",
            "user": "root",
            "rule_description": "SSH brute force",
            "summary": "Repeated SSH failures",
            "severity": "High",
            "priority_score": 72.0,
            "case_status": "Investigating",
            "likely_false_positive": False,
            "needs_human_review": True,
            "watchlist_hits": [{"ioc_type": "ip", "value": "185.220.101.45"}],
            "injection_flagged": False,
            "techniques": ["T1110.001"],
            "technique_details": [{"id": "T1110.001", "name": "Password Guessing", "tactics": ["credential-access"]}],
        },
        {
            "alert_id": "a2",
            "timestamp": "2026-11-29T10:15:00Z",
            "host": "web-01",
            "src_ip": "185.220.101.45",
            "user": "deploy",
            "rule_description": "Successful login after brute force",
            "summary": "Account compromised",
            "severity": "Critical",
            "priority_score": 95.0,
            "case_status": "Escalated",
            "likely_false_positive": False,
            "needs_human_review": True,
            "watchlist_hits": [],
            "injection_flagged": True,
            "techniques": ["T1078"],
            "technique_details": [{"id": "T1078", "name": "Valid Accounts", "tactics": ["initial-access"]}],
        },
        {
            "alert_id": "a3",
            "timestamp": "2026-11-30T11:00:00Z",
            "host": "app-02",
            "src_ip": "10.20.99.10",
            "user": "scanner",
            "rule_description": "Nessus scan",
            "summary": "Authorized scan",
            "severity": "Low",
            "priority_score": 6.0,
            "case_status": "False Positive",
            "likely_false_positive": True,
            "needs_human_review": False,
            "watchlist_hits": [],
            "injection_flagged": False,
            "techniques": [],
            "technique_details": [],
        },
    ]


def test_overview_volume_entities_and_heatmap() -> None:
    recs = _sample_records()
    stats = build_overview_stats(recs)
    assert stats["total_alerts"] == 3
    assert stats["needs_human_review"] == 2
    assert stats["watchlist_hits"] == 1
    assert stats["injection_flagged"] == 1
    assert stats["likely_false_positives"] == 1
    assert stats["severity_counts"]["Critical"] == 1
    assert stats["status_counts"]["Escalated"] == 1

    vol = build_volume_over_time(recs, bucket="h")
    assert len(vol) == 2
    assert int(vol["alert_count"].sum()) == 3

    top_hosts = build_top_entities(recs, field="host")
    assert top_hosts.iloc[0]["host"] == "web-01"
    assert int(top_hosts.iloc[0]["count"]) == 2

    heatmap = build_mitre_heatmap_data(recs)
    assert len(heatmap) == 2
    # initial-access comes before credential-access in ATT&CK kill chain order
    assert list(heatmap["tactic"]) == ["initial-access", "credential-access"]


def test_timeline_and_queue_filters() -> None:
    recs = _sample_records()
    incidents = group_alerts_into_incidents(recs, window_minutes=30)
    timeline = build_incident_timeline_data(incidents[0])
    assert list(timeline["alert_id"]) == ["a1", "a2"]
    assert "credential-access" in timeline.iloc[0]["tactics"]

    assert [r["alert_id"] for r in filter_queue_records(recs, severities=["Critical"])] == ["a2"]
    assert [r["alert_id"] for r in filter_queue_records(recs, statuses=["False Positive"])] == ["a3"]
    assert [r["alert_id"] for r in filter_queue_records(recs, fp_filter="Actionable Only")] == ["a1", "a2"]
    assert [r["alert_id"] for r in filter_queue_records(recs, watchlist_only=True)] == ["a1"]
    assert [r["alert_id"] for r in filter_queue_records(recs, injection_only=True)] == ["a2"]
    assert [r["alert_id"] for r in filter_queue_records(recs, search_text="nessus")] == ["a3"]
    assert [r["alert_id"] for r in filter_queue_records(recs, date_from=date(2026, 11, 30))] == ["a3"]


def test_empty_records_analytics() -> None:
    stats = build_overview_stats([])
    assert stats["total_alerts"] == 0
    assert build_volume_over_time([]).empty
    assert build_top_entities([]).empty
    assert build_mitre_heatmap_data([]).empty
