"""Unit tests for priority scoring, ranking, and confidence assessment."""

from __future__ import annotations

from retrieval.base import RetrievedTechnique
from scoring.confidence import compute_confidence
from scoring.scorer import compute_priority_score, rank_alerts


def test_priority_score_ordering_and_fp_reduction() -> None:
    critical = compute_priority_score("Critical", rule_level=14, likely_false_positive=False, technique_count=2)
    high = compute_priority_score("High", rule_level=10, likely_false_positive=False, technique_count=1)
    low = compute_priority_score("Low", rule_level=4, likely_false_positive=False, technique_count=0)
    fp_high = compute_priority_score("High", rule_level=10, likely_false_positive=True, technique_count=1)

    assert critical > high > low
    assert fp_high < high
    assert 0.0 <= fp_high <= 100.0
    assert 0.0 <= critical <= 100.0


def test_rank_alerts_sorts_descending() -> None:
    items = [
        {"alert_id": "low", "priority_score": 15.0, "rule_level": 3, "timestamp": "2026-11-29T08:00:00Z"},
        {"alert_id": "crit", "priority_score": 92.5, "rule_level": 14, "timestamp": "2026-11-29T08:01:00Z"},
        {"alert_id": "med", "priority_score": 48.0, "rule_level": 8, "timestamp": "2026-11-29T08:02:00Z"},
    ]
    ranked = rank_alerts(items)
    assert [item["alert_id"] for item in ranked] == ["crit", "med", "low"]


def test_confidence_high_when_grounded_and_clean() -> None:
    candidates = [
        RetrievedTechnique("T1059.001", "PowerShell", "desc", ["execution"], similarity=0.88, rank=1, source="chromadb"),
        RetrievedTechnique("T1027", "Obfuscation", "desc", ["defense-evasion"], similarity=0.76, rank=2, source="chromadb"),
    ]
    res = compute_confidence(
        chosen_techniques=["T1059.001", "T1027"],
        candidates=candidates,
        hallucinated_ids=[],
        retried=False,
        threshold=65.0,
    )
    assert res.score >= 85.0
    assert res.needs_human_review is False
    assert res.overlap_ratio == 1.0


def test_confidence_drops_and_flags_review_on_hallucinations_and_retry() -> None:
    candidates = [
        RetrievedTechnique("T1059.001", "PowerShell", "desc", ["execution"], similarity=0.72, rank=1, source="chromadb"),
    ]
    res = compute_confidence(
        chosen_techniques=["T1059.001"],
        candidates=candidates,
        hallucinated_ids=["T9999", "T8888"],
        retried=True,
        threshold=65.0,
    )
    assert res.score < 65.0
    assert res.needs_human_review is True
    assert any("hallucinated" in reason.lower() for reason in res.reasons)
    assert any("retry" in reason.lower() for reason in res.reasons)


def test_confidence_handles_benign_fp_vs_unmapped_attack() -> None:
    candidates = [
        RetrievedTechnique("T1046", "Port Scan", "desc", ["discovery"], similarity=0.45, rank=1, source="tfidf"),
    ]
    benign = compute_confidence(
        chosen_techniques=[],
        candidates=candidates,
        likely_false_positive=True,
        threshold=65.0,
    )
    unmapped_attack = compute_confidence(
        chosen_techniques=[],
        candidates=candidates,
        likely_false_positive=False,
        threshold=65.0,
    )
    assert benign.score > unmapped_attack.score
    assert unmapped_attack.needs_human_review is True
