"""Unit tests for Wazuh alert parsing and normalization."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ingestion.parser import NormalizedAlert, alert_to_text, parse_alert, parse_alerts, parse_timestamp


def test_parse_single_wazuh_alert_dict() -> None:
    raw = {
        "timestamp": "2026-11-29T10:15:00.000+0000",
        "id": "alert-001",
        "rule": {
            "id": "5763",
            "level": 10,
            "description": "SSH brute force detected",
            "mitre": {"id": ["T1110.001", "t1110.001"]},
        },
        "agent": {"name": "web-01", "ip": "10.0.0.10"},
        "data": {"srcip": "185.220.101.45", "dstuser": "root"},
        "full_log": "Failed password for root from 185.220.101.45",
    }
    alert = parse_alert(raw)
    assert isinstance(alert, NormalizedAlert)
    assert alert.alert_id == "alert-001"
    assert alert.rule_id == "5763"
    assert alert.rule_level == 10
    assert alert.host == "web-01"
    assert alert.src_ip == "185.220.101.45"
    assert alert.user == "root"
    assert alert.rule_mitre_ids == ["T1110.001"]
    assert "SSH brute force detected" in alert_to_text(alert)


def test_parse_missing_and_placeholder_fields_gracefully() -> None:
    raw = {
        "rule": None,
        "agent": {"ip": "10.1.1.5"},
        "data": {"srcip": "-", "dstuser": "N/A", "win": {"eventdata": {"targetUserName": "svc_sql"}}},
    }
    alert = parse_alert(raw, index=3)
    assert alert.alert_id.startswith("alert-0003-")
    assert alert.rule_level == 0
    assert alert.rule_id == ""
    assert alert.host == "10.1.1.5"
    assert alert.src_ip == ""
    assert alert.user == "svc_sql"
    assert alert.rule_mitre_ids == []


def test_parse_alerts_supports_json_list_and_jsonl(tmp_path: Path) -> None:
    alert_a = {"id": "a1", "rule": {"id": "1", "level": 5, "description": "One"}}
    alert_b = {"id": "a2", "rule": {"id": "2", "level": "12", "description": "Two", "mitre": {"id": "t1059.001"}}}

    list_results = parse_alerts(json.dumps([alert_a, alert_b]))
    assert [a.alert_id for a in list_results] == ["a1", "a2"]
    assert list_results[1].rule_level == 12
    assert list_results[1].rule_mitre_ids == ["T1059.001"]

    jsonl_file = tmp_path / "alerts.jsonl"
    jsonl_file.write_text(json.dumps(alert_a) + "\n\n" + json.dumps(alert_b) + "\n", encoding="utf-8")
    jsonl_results = parse_alerts(jsonl_file)
    assert [a.alert_id for a in jsonl_results] == ["a1", "a2"]


def test_parse_alerts_rejects_empty_or_malformed_jsonl() -> None:
    with pytest.raises(ValueError):
        parse_alerts("   ")
    with pytest.raises(ValueError):
        parse_alerts('{"id": "ok"}\n{not valid json}')


def test_parse_timestamp_variants() -> None:
    dt1 = parse_timestamp("2026-11-29T10:15:00.000+0000")
    dt2 = parse_timestamp("2026-11-29T10:15:00Z")
    dt3 = parse_timestamp("Nov 29 10:15:00")
    assert dt1 is not None and dt2 is not None and dt3 is not None
    assert dt1 == dt2
    assert parse_timestamp("not-a-timestamp") is None
