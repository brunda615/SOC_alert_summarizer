"""Unit tests for alert correlation and incident grouping."""

from __future__ import annotations

from grouping.grouper import group_alerts_into_incidents


def test_group_alerts_by_src_ip_and_host_within_window() -> None:
    records = [
        {
            "alert_id": "a1",
            "timestamp": "2026-11-29T10:00:00.000+0000",
            "host": "web-01",
            "src_ip": "185.220.101.45",
            "user": "deploy",
            "rule_description": "SSH brute force",
            "severity": "Medium",
            "priority_score": 45.0,
            "likely_false_positive": False,
            "summary": "Brute force against web-01",
            "techniques": ["T1110.001"],
            "technique_details": [{"id": "T1110.001", "name": "Password Guessing", "tactics": ["credential-access"]}],
            "next_steps": ["Block source IP"],
        },
        {
            "alert_id": "a2",
            "timestamp": "2026-11-29T10:12:00.000+0000",
            "host": "api-02",
            "src_ip": "185.220.101.45",
            "user": "deploy",
            "rule_description": "Successful SSH login",
            "severity": "Critical",
            "priority_score": 95.0,
            "likely_false_positive": False,
            "summary": "Login succeeded on api-02 from same IP",
            "techniques": ["T1078"],
            "technique_details": [{"id": "T1078", "name": "Valid Accounts", "tactics": ["initial-access"]}],
            "next_steps": ["Reset deploy password", "Block source IP"],
        },
        {
            "alert_id": "a3",
            "timestamp": "2026-11-29T12:00:00.000+0000",
            "host": "web-01",
            "src_ip": "185.220.101.45",
            "user": "root",
            "rule_description": "Later scan outside window",
            "severity": "Low",
            "priority_score": 20.0,
            "likely_false_positive": False,
            "summary": "Isolated later event",
            "techniques": ["T1046"],
            "technique_details": [{"id": "T1046", "name": "Network Service Discovery", "tactics": ["discovery"]}],
            "next_steps": ["Monitor IP"],
        },
    ]

    incidents = group_alerts_into_incidents(records, window_minutes=30)
    assert len(incidents) == 2
    assert incidents[0].incident_id == "INC-001"
    assert incidents[0].alert_count == 2
    assert incidents[0].max_severity == "Critical"
    assert set(incidents[0].hosts) == {"web-01", "api-02"}
    assert [t["id"] for t in incidents[0].all_techniques] == ["T1110.001", "T1078"]
    assert incidents[0].recommended_actions == ["Block source IP", "Reset deploy password"]
    assert "Correlated 2 alerts" in incidents[0].combined_summary
    assert incidents[1].alert_count == 1


def test_group_alerts_does_not_merge_missing_host_or_src_ip() -> None:
    records = [
        {
            "alert_id": "x1",
            "timestamp": "2026-11-29T10:00:00Z",
            "host": "",
            "src_ip": "",
            "severity": "Medium",
            "priority_score": 40.0,
            "summary": "Unknown host alert 1",
            "techniques": [],
            "next_steps": [],
        },
        {
            "alert_id": "x2",
            "timestamp": "2026-11-29T10:05:00Z",
            "host": "N/A",
            "src_ip": "-",
            "severity": "Medium",
            "priority_score": 42.0,
            "summary": "Unknown host alert 2",
            "techniques": [],
            "next_steps": [],
        },
    ]
    incidents = group_alerts_into_incidents(records, window_minutes=30)
    assert len(incidents) == 2
