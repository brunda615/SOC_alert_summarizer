"""Find similar previously triaged alerts and their analyst verdicts (advisory only)."""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

import config
from ingestion.parser import NormalizedAlert


def _record_to_text(rec: Mapping[str, Any]) -> str:
    return " ".join(
        [
            str(rec.get("rule_id") or ""),
            str(rec.get("rule_description") or ""),
            str(rec.get("host") or ""),
            str(rec.get("src_ip") or ""),
            str(rec.get("user") or ""),
            str(rec.get("full_log") or ""),
        ]
    ).strip()


def _alert_to_query_text(alert: NormalizedAlert) -> str:
    return " ".join(
        [
            alert.rule_id,
            alert.rule_description,
            alert.host,
            alert.src_ip,
            alert.user,
            alert.full_log,
        ]
    ).strip()


def find_similar_past_alerts(
    alert: NormalizedAlert,
    past_records: Sequence[Mapping[str, Any]],
    top_k: int = config.PAST_ALERTS_TOP_K,
    min_similarity: float = config.PAST_ALERTS_MIN_SIMILARITY,
) -> list[dict[str, Any]]:
    """Return top-k similar past alerts from SQLite records using local TF-IDF cosine similarity.

    Excludes the current ``alert.alert_id`` so an alert never matches itself.
    Strictly advisory for analysts; never called during evaluation.
    """
    if top_k <= 0 or not past_records:
        return []

    eligible = [
        rec for rec in past_records
        if str(rec.get("alert_id") or "") != alert.alert_id and _record_to_text(rec)
    ]
    if not eligible:
        return []

    query_text = _alert_to_query_text(alert)
    if not query_text:
        return []

    corpus = [_record_to_text(rec) for rec in eligible]
    vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2), sublinear_tf=True)
    try:
        matrix = vectorizer.fit_transform(corpus)
        query_vec = vectorizer.transform([query_text])
    except ValueError:
        return []

    sims = cosine_similarity(query_vec, matrix).ravel()
    ranked_indices = sims.argsort()[::-1]

    matches: list[dict[str, Any]] = []
    for idx in ranked_indices:
        score = float(sims[int(idx)])
        if score < float(min_similarity):
            break
        rec = eligible[int(idx)]
        matches.append(
            {
                "alert_id": rec.get("alert_id", ""),
                "timestamp": rec.get("timestamp", ""),
                "similarity": round(score, 4),
                "severity": rec.get("severity", ""),
                "case_status": rec.get("case_status", "New"),
                "likely_false_positive": bool(rec.get("likely_false_positive", False)),
                "techniques": list(rec.get("techniques") or []),
                "rule_description": rec.get("rule_description", ""),
                "analyst_verdict": rec.get("latest_feedback", "") or "No verdict yet",
                "summary": rec.get("summary", ""),
            }
        )
        if len(matches) >= top_k:
            break
    return matches
