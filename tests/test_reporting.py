"""Unit tests for the incident report exporter."""

from __future__ import annotations

import json
from pathlib import Path

from grouping.grouper import IncidentGroup
from reporting.report import export_incident_report


def _make_incident(incident_id: str, alert_count: int = 2, severity: str = "High") -> IncidentGroup:
    alerts = [
        {
            "alert_id": f"{incident_id}-a{i}",
            "timestamp": f"2026-11-29T10:0{i}:00Z",
            "severity": severity,
            "host": "web-01",
            "rule_description": f"Alert {i}",
        }
        for i in range(alert_count)
    ]
    return IncidentGroup(
        incident_id=incident_id,
        start_time="2026-11-29T10:00:00Z",
        end_time="2026-11-29T10:01:00Z",
        alert_count=alert_count,
        hosts=["web-01"],
        src_ips=["185.1.2.3"],
        users=["deploy"],
        max_severity=severity,
        max_priority_score=72.5,
        all_techniques=[{"id": "T1059.001", "name": "PowerShell", "tactics": ["execution"]}],
        combined_summary="Two correlated alerts on web-01 involving encoded PowerShell.",
        recommended_actions=["Isolate host", "Reset credentials"],
        alerts=alerts,
    )


def test_export_incident_report_creates_md_and_json(tmp_path: Path) -> None:
    incidents = [_make_incident("INC-001", alert_count=2), _make_incident("INC-002", alert_count=1, severity="Low")]
    md_path, json_path = export_incident_report(incidents, output_dir=tmp_path)

    assert md_path.exists() and md_path.suffix == ".md"
    assert json_path.exists() and json_path.suffix == ".json"

    md_text = md_path.read_text(encoding="utf-8")
    assert "INC-001" in md_text
    assert "T1059.001" in md_text
    assert "Isolate host" in md_text
    assert "Disclaimer" in md_text

    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["total_incidents"] == 2
    assert report["incidents"][0]["incident_id"] == "INC-001"
    assert report["incidents"][0]["alert_count"] == 2


def test_export_incident_report_empty_list(tmp_path: Path) -> None:
    md_path, json_path = export_incident_report([], output_dir=tmp_path, report_stem="empty")
    assert md_path.exists()
    report = json.loads(json_path.read_text(encoding="utf-8"))
    assert report["total_incidents"] == 0
    assert report["incidents"] == []
