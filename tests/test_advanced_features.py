"""Unit tests for advanced SOC features: playbooks, hunt queries, dedup, suppression, kill-chain, entity risk."""

from __future__ import annotations

from pathlib import Path

import pytest

from analysis.hunt_queries import (
    defang_ioc,
    defang_iocs_map,
    generate_sigma_lite_rule,
    generate_wazuh_query,
)
from analysis.playbooks import list_all_playbooks, match_playbooks
from analytics.risk import compute_entity_risk_profiles, lookup_entity_context
from grouping.deduplicator import (
    compute_alert_fingerprint,
    deduplicate_alerts,
    find_matching_suppressions,
)
from grouping.grouper import group_alerts_into_incidents
from grouping.killchain import assess_incident_killchain
from storage.db import (
    delete_suppression_rule,
    list_all_case_history,
    list_suppression_rules,
    upsert_suppression_rule,
)


def test_playbooks_match_specific_technique_and_fallback() -> None:
    pbs = match_playbooks(techniques=["T1003.001"], tactics=["credential-access"])
    assert pbs[0].playbook_id == "PB-003"
    assert len(pbs[0].readonly_commands) >= 1

    fallback = match_playbooks(techniques=[], tactics=[])
    assert fallback[0].playbook_id == "PB-000"
    assert len(list_all_playbooks()) >= 8


def test_hunt_queries_and_defanging() -> None:
    assert defang_ioc("198.51.100.77", "ip") == "198[.]51[.]100[.]77"
    assert defang_ioc("https://evil.example/a", "domain") == "hxxps://evil[.]example/a"
    assert defang_ioc("abcd" * 8, "hash") == "abcd" * 8

    defanged = defang_iocs_map({"ip": ["198.51.100.77"], "domain": ["evil.example"]})
    assert defanged["domain"] == ["evil[.]example"]

    rec = {
        "alert_id": "a-99",
        "rule_id": "92615",
        "rule_description": "Scheduled task created",
        "host": "fin-ws-042",
        "src_ip": "198.51.100.77",
        "user": "m.taylor",
        "severity": "High",
        "techniques": ["T1053.005"],
        "full_log": "Sysmon schtasks.exe created task",
        "iocs": {"domain": ["cdn.example"], "hash": ["a" * 64]},
    }
    wq = generate_wazuh_query(rec)
    assert 'rule.id: "92615"' in wq
    assert 'data.srcip: "198.51.100.77"' in wq
    assert "cdn.example" in wq

    sigma = generate_sigma_lite_rule(rec)
    assert "category: process_creation" in sigma
    assert "attack.t1053.005" in sigma
    assert "level: high" in sigma


def test_deduplication_and_suppression_rules(tmp_path: Path) -> None:
    recs = [
        {
            "alert_id": "d1",
            "timestamp": "2026-11-29T10:00:00Z",
            "rule_id": "5763",
            "rule_description": "Failed password port 44112",
            "host": "web-01",
            "src_ip": "185.220.101.45",
            "user": "root",
            "priority_score": 50.0,
        },
        {
            "alert_id": "d2",
            "timestamp": "2026-11-29T10:04:00Z",
            "rule_id": "5763",
            "rule_description": "Failed password port 51920",
            "host": "web-01",
            "src_ip": "185.220.101.45",
            "user": "root",
            "priority_score": 55.0,
        },
        {
            "alert_id": "d3",
            "timestamp": "2026-11-29T12:00:00Z",
            "rule_id": "5763",
            "rule_description": "Failed password port 60000",
            "host": "web-01",
            "src_ip": "185.220.101.45",
            "user": "root",
            "priority_score": 48.0,
        },
    ]
    assert compute_alert_fingerprint(recs[0]) == compute_alert_fingerprint(recs[1])

    sup_rules = [{"id": 1, "name": "Lab Test", "rule_id": "5763", "src_ip": "185.220.101.45", "enabled": True}]
    assert find_matching_suppressions(recs[0], sup_rules) == ["Lab Test"]

    groups, stats = deduplicate_alerts(recs, window_minutes=15, suppression_rules=sup_rules)
    assert stats["total_alerts"] == 3
    assert stats["unique_groups"] == 2
    assert stats["duplicates_collapsed"] == 1
    assert stats["noise_reduction_pct"] == 33.3
    assert stats["suppressed_alerts"] == 3
    assert groups[0].repeat_count == 2
    assert groups[0].representative["alert_id"] == "d2"

    db_path = tmp_path / "sup.db"
    created = upsert_suppression_rule("Nessus", rule_id="31151", src_ip="10.20.99.10", db_path=db_path)
    assert created["enabled"] is True
    assert len(list_suppression_rules(db_path=db_path)) == 1
    with pytest.raises(ValueError):
        upsert_suppression_rule("EmptyMatchers", db_path=db_path)
    assert delete_suppression_rule(created["id"], db_path=db_path) is True
    assert list_all_case_history(db_path=db_path) == []


def test_killchain_assessment_scores_multi_stage_higher() -> None:
    single = group_alerts_into_incidents(
        [
            {
                "alert_id": "s1",
                "timestamp": "2026-11-29T10:00:00Z",
                "host": "web-01",
                "severity": "Low",
                "priority_score": 20.0,
                "likely_false_positive": True,
                "technique_details": [],
            }
        ]
    )[0]
    campaign = group_alerts_into_incidents(
        [
            {
                "alert_id": "c1",
                "timestamp": "2026-11-29T10:00:00Z",
                "host": "win-01",
                "severity": "High",
                "priority_score": 70.0,
                "technique_details": [{"id": "T1059.001", "name": "PowerShell", "tactics": ["execution"]}],
            },
            {
                "alert_id": "c2",
                "timestamp": "2026-11-29T10:08:00Z",
                "host": "win-01",
                "severity": "Critical",
                "priority_score": 95.0,
                "technique_details": [
                    {"id": "T1003.001", "name": "LSASS", "tactics": ["credential-access"]},
                    {"id": "T1486", "name": "Encrypt", "tactics": ["impact"]},
                ],
            },
        ]
    )[0]

    kc_single = assess_incident_killchain(single)
    kc_camp = assess_incident_killchain(campaign)
    assert kc_single.stage_label == "Likely Benign / Noise"
    assert kc_camp.stage_label == "Late-Stage / Critical Campaign"
    assert kc_camp.progression_score > kc_single.progression_score
    assert kc_camp.tactic_coverage_flags["impact"] is True


def test_entity_risk_profiles_exclude_false_positives() -> None:
    recs = [
        {
            "alert_id": "e1",
            "host": "dc-01",
            "src_ip": "198.51.100.77",
            "user": "admin",
            "severity": "Critical",
            "case_status": "Escalated",
            "likely_false_positive": False,
            "watchlist_hits": [{"ioc_type": "ip", "value": "198.51.100.77"}],
            "injection_flagged": True,
            "technique_details": [{"id": "T1003.001", "tactics": ["credential-access"]}],
        },
        {
            "alert_id": "e2",
            "host": "backup-01",
            "src_ip": "10.20.99.10",
            "user": "svc_backup",
            "severity": "High",
            "case_status": "False Positive",
            "likely_false_positive": True,
            "technique_details": [],
        },
    ]
    profiles = compute_entity_risk_profiles(recs, entity_type="host")
    assert profiles[0].entity_value == "dc-01"
    assert profiles[0].risk_score >= 50.0
    backup_prof = next(p for p in profiles if p.entity_value == "backup-01")
    assert backup_prof.risk_score == 0.0
    assert backup_prof.false_positive_alerts == 1

    ctx = lookup_entity_context(recs, host="dc-01", exclude_alert_id="new-alert")
    assert "host" in ctx and ctx["host"].actionable_alerts == 1
