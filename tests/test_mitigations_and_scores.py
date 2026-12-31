"""Unit tests for MITRE mitigations, watchlist CRUD, and score explanations."""

from __future__ import annotations

from pathlib import Path

import pytest

from mitre.loader import (
    get_mitigations_for_technique,
    load_mitre_mitigations,
    parse_stix_mitigations,
)
from retrieval.base import RetrievedTechnique
from scoring.confidence import compute_confidence
from scoring.scorer import explain_priority_score
from storage.db import delete_watchlist_entry, list_watchlist_entries, upsert_watchlist_entry


def test_parse_stix_mitigations_with_parent_fallback() -> None:
    stix = {
        "objects": [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--parent",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}],
            },
            {
                "type": "course-of-action",
                "id": "course-of-action--1",
                "name": "Execution Prevention",
                "description": "Block unsigned scripts (Citation: Example).",
                "external_references": [{"source_name": "mitre-attack", "external_id": "M1038"}],
            },
            {
                "type": "course-of-action",
                "id": "course-of-action--old",
                "name": "Old Mitigation",
                "x_mitre_deprecated": True,
                "external_references": [{"source_name": "mitre-attack", "external_id": "M9999"}],
            },
            {
                "type": "relationship",
                "relationship_type": "mitigates",
                "source_ref": "course-of-action--1",
                "target_ref": "attack-pattern--parent",
                "description": "Restrict PowerShell execution policy.",
            },
        ]
    }
    mit_map = parse_stix_mitigations(stix)
    assert "T1059" in mit_map
    assert len(mit_map["T1059"]) == 1
    assert mit_map["T1059"][0].mitigation_id == "M1038"

    inherited = get_mitigations_for_technique("T1059.001", mit_map)
    assert len(inherited) == 1
    assert inherited[0].inherited_from == "T1059"


def test_cached_mitre_bundle_loads_mitigations_offline() -> None:
    mit_map = load_mitre_mitigations(offline_only=True)
    assert len(mit_map) > 50
    sample = get_mitigations_for_technique("T1059.001", mit_map)
    assert len(sample) >= 1


def test_watchlist_crud(tmp_path: Path) -> None:
    db_path = tmp_path / "wl.db"
    entry = upsert_watchlist_entry("ip", "185.220.101.45", "Tor Exit", "Brute force", db_path=db_path)
    assert entry["value"] == "185.220.101.45"
    # Updating label keeps single row
    upsert_watchlist_entry("ip", "185.220.101.45", "Blocked Tor Exit", "Updated", db_path=db_path)
    rows = list_watchlist_entries(db_path=db_path)
    assert len(rows) == 1
    assert rows[0]["label"] == "Blocked Tor Exit"

    with pytest.raises(ValueError):
        upsert_watchlist_entry("invalid", "x", db_path=db_path)

    assert delete_watchlist_entry(rows[0]["id"], db_path=db_path) is True
    assert list_watchlist_entries(db_path=db_path) == []


def test_priority_and_confidence_breakdowns() -> None:
    p = explain_priority_score("High", rule_level=12, likely_false_positive=False, technique_count=2)
    assert p.severity_base == 60.0
    assert p.rule_level_points == 12.0
    assert p.technique_points == 5.0
    assert p.score == 77.0
    assert len(p.reasons) >= 4

    p_fp = explain_priority_score("High", rule_level=12, likely_false_positive=True, technique_count=2)
    assert p_fp.fp_multiplier == 0.25
    assert p_fp.score == round(77.0 * 0.25, 2)

    conf = compute_confidence(
        chosen_techniques=["T1059.001", "T1027"],
        candidates=[RetrievedTechnique("T1059.001", "PowerShell", "d", ["execution"], 0.8, 1, "chromadb")],
        out_of_candidates_ids=["T1027"],
        threshold=65.0,
    )
    assert conf.components["out_of_candidate_penalty"] < 0
    assert conf.components["final_score"] == conf.score
