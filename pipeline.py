"""End-to-end single-alert and batch triage orchestration pipeline."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

import config
from analysis.iocs import extract_iocs, match_watchlist
from analysis.prompt_guard import PromptInjectionResult, detect_prompt_injection
from ingestion.parser import NormalizedAlert
from llm.ollama_client import OllamaClient, OllamaRawResult
from mitre.loader import MitreTechnique
from retrieval.base import RetrievedTechnique
from retrieval.tfidf_retriever import TfidfMitreRetriever
from retrieval.vector_retriever import ChromaMitreRetriever
from scoring.confidence import ConfidenceResult, compute_confidence
from scoring.scorer import PriorityBreakdown, explain_priority_score, rank_alerts
from validation.validator import ValidatedTriage, validate_triage_output

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class TriagedAlert:
    """Complete triage decision-support result for one normalized alert.

    Attributes:
        alert: Normalized Wazuh alert.
        candidates: Retrieved top-k MITRE ATT&CK candidate techniques.
        validation: Schema-validated and hallucination-filtered LLM output.
        priority_score: Computed numeric triage priority score (0-100).
        confidence: Confidence score (0-100) and human-review flag.
        model: Local Ollama model name used.
        retrieval_method: Active retrieval backend (``chromadb``, ``tfidf``, or ``prompt_only``).
        retried: Whether Ollama JSON output required a retry.
        latency_seconds: Wall time spent in the LLM call.
    """

    alert: NormalizedAlert
    candidates: list[RetrievedTechnique]
    validation: ValidatedTriage
    priority_score: float
    confidence: ConfidenceResult
    model: str
    retrieval_method: str
    retried: bool
    latency_seconds: float
    priority_breakdown: PriorityBreakdown | None = None
    iocs: dict[str, list[str]] = field(default_factory=dict)
    watchlist_hits: list[dict[str, str]] = field(default_factory=list)
    injection_check: PromptInjectionResult | None = None

    def to_flat_dict(self) -> dict[str, Any]:
        """Flatten alert, validation, priority, confidence, IOCs, and safety checks."""
        return {
            "alert_id": self.alert.alert_id,
            "timestamp": self.alert.timestamp,
            "rule_id": self.alert.rule_id,
            "rule_level": self.alert.rule_level,
            "rule_description": self.alert.rule_description,
            "host": self.alert.host,
            "src_ip": self.alert.src_ip,
            "user": self.alert.user,
            "full_log": self.alert.full_log,
            "rule_mitre_ids": list(self.alert.rule_mitre_ids),
            "summary": self.validation.summary,
            "severity": self.validation.severity,
            "likely_false_positive": self.validation.likely_false_positive,
            "fp_reason": self.validation.fp_reason,
            "techniques": list(self.validation.techniques),
            "technique_details": list(self.validation.technique_details),
            "hallucinated_ids": list(self.validation.hallucinated_ids),
            "out_of_candidates_ids": list(self.validation.out_of_candidates_ids),
            "next_steps": list(self.validation.next_steps),
            "validation_warnings": list(self.validation.validation_warnings),
            "priority_score": self.priority_score,
            "priority_breakdown": (
                self.priority_breakdown.to_dict() if self.priority_breakdown is not None else {}
            ),
            "confidence_score": self.confidence.score,
            "confidence_breakdown": dict(self.confidence.components),
            "needs_human_review": self.confidence.needs_human_review,
            "confidence_reasons": list(self.confidence.reasons),
            "iocs": dict(self.iocs),
            "watchlist_hits": list(self.watchlist_hits),
            "injection_flagged": bool(self.injection_check.flagged) if self.injection_check else False,
            "injection_patterns": list(self.injection_check.patterns) if self.injection_check else [],
            "model": self.model,
            "retrieval_method": self.retrieval_method,
            "retried": self.retried,
            "latency_seconds": self.latency_seconds,
            "candidates": [cand.to_dict() for cand in self.candidates],
        }


def retrieve_candidates(
    alert: NormalizedAlert,
    mitre_catalog: Mapping[str, MitreTechnique],
    method: str = "chromadb",
    top_k: int = config.DEFAULT_TOP_K,
    chroma_retriever: ChromaMitreRetriever | None = None,
    tfidf_retriever: TfidfMitreRetriever | None = None,
    allow_fallback: bool = True,
) -> tuple[list[RetrievedTechnique], str]:
    """Retrieve top-k MITRE ATT&CK candidate techniques for a normalized alert."""
    normalized_method = method.strip().lower()
    if normalized_method in {"none", "prompt_only"}:
        return [], "prompt_only"

    if normalized_method == "chromadb":
        try:
            retriever = chroma_retriever or ChromaMitreRetriever(catalog=dict(mitre_catalog))
            return retriever.retrieve(alert, top_k=top_k), "chromadb"
        except Exception as exc:
            if not allow_fallback:
                raise
            logger.warning(
                "ChromaDB retrieval unavailable (%s); falling back to TF-IDF.",
                exc,
            )
            fallback = tfidf_retriever or TfidfMitreRetriever(dict(mitre_catalog))
            return fallback.retrieve(alert, top_k=top_k), "tfidf_fallback"

    if normalized_method == "tfidf":
        retriever = tfidf_retriever or TfidfMitreRetriever(dict(mitre_catalog))
        return retriever.retrieve(alert, top_k=top_k), "tfidf"

    raise ValueError(f"Unsupported retrieval method: {method}")


def triage_alert(
    alert: NormalizedAlert,
    mitre_catalog: Mapping[str, MitreTechnique],
    llm_client: OllamaClient | None = None,
    retrieval_method: str = "chromadb",
    top_k: int = config.DEFAULT_TOP_K,
    temperature: float = config.DEFAULT_TEMPERATURE,
    model: str = config.DEFAULT_MODEL,
    confidence_threshold: float = config.CONFIDENCE_THRESHOLD,
    chroma_retriever: ChromaMitreRetriever | None = None,
    tfidf_retriever: TfidfMitreRetriever | None = None,
    allow_retrieval_fallback: bool = True,
    watchlist_entries: Sequence[Mapping[str, Any]] | None = None,
) -> TriagedAlert:
    """Run the full local RAG triage pipeline on one normalized Wazuh alert."""
    iocs = extract_iocs(alert)
    watchlist_hits = match_watchlist(iocs, watchlist_entries or ())
    injection_check = detect_prompt_injection(alert)

    candidates, active_method = retrieve_candidates(
        alert=alert,
        mitre_catalog=mitre_catalog,
        method=retrieval_method,
        top_k=top_k,
        chroma_retriever=chroma_retriever,
        tfidf_retriever=tfidf_retriever,
        allow_fallback=allow_retrieval_fallback,
    )
    prompt_only = active_method == "prompt_only"

    client = llm_client or OllamaClient(model=model, temperature=temperature)
    raw_result: OllamaRawResult = client.analyze_alert(
        alert=alert,
        candidates=candidates,
        prompt_only=prompt_only,
        model=model,
        temperature=temperature,
    )

    candidate_ids = [c.technique_id for c in candidates] if not prompt_only else None
    validated = validate_triage_output(
        raw_output=raw_result.parsed_json,
        mitre_catalog=mitre_catalog,
        candidate_ids=candidate_ids,
    )

    priority_breakdown = explain_priority_score(
        severity=validated.severity,
        rule_level=alert.rule_level,
        likely_false_positive=validated.likely_false_positive,
        technique_count=len(validated.techniques),
        injection_flagged=injection_check.flagged,
    )

    confidence = compute_confidence(
        chosen_techniques=validated.techniques,
        candidates=candidates,
        hallucinated_ids=validated.hallucinated_ids,
        retried=raw_result.retried,
        likely_false_positive=validated.likely_false_positive,
        threshold=confidence_threshold,
        out_of_candidates_ids=validated.out_of_candidates_ids,
        injection_flagged=injection_check.flagged,
        injection_patterns=injection_check.patterns,
    )

    return TriagedAlert(
        alert=alert,
        candidates=candidates,
        validation=validated,
        priority_score=priority_breakdown.score,
        confidence=confidence,
        model=raw_result.model,
        retrieval_method=active_method,
        retried=raw_result.retried,
        latency_seconds=raw_result.latency_seconds,
        priority_breakdown=priority_breakdown,
        iocs=iocs,
        watchlist_hits=watchlist_hits,
        injection_check=injection_check,
    )


def triage_batch(
    alerts: list[NormalizedAlert],
    mitre_catalog: Mapping[str, MitreTechnique],
    llm_client: OllamaClient | None = None,
    retrieval_method: str = "chromadb",
    top_k: int = config.DEFAULT_TOP_K,
    temperature: float = config.DEFAULT_TEMPERATURE,
    model: str = config.DEFAULT_MODEL,
    confidence_threshold: float = config.CONFIDENCE_THRESHOLD,
    chroma_retriever: ChromaMitreRetriever | None = None,
    tfidf_retriever: TfidfMitreRetriever | None = None,
    progress_callback: Callable[[int, int, TriagedAlert], None] | None = None,
    watchlist_entries: Sequence[Mapping[str, Any]] | None = None,
) -> list[TriagedAlert]:
    """Triage a batch of alerts and return them ranked by descending priority."""
    results: list[TriagedAlert] = []
    total = len(alerts)
    for idx, alert in enumerate(alerts, start=1):
        triaged = triage_alert(
            alert=alert,
            mitre_catalog=mitre_catalog,
            llm_client=llm_client,
            retrieval_method=retrieval_method,
            top_k=top_k,
            temperature=temperature,
            model=model,
            confidence_threshold=confidence_threshold,
            chroma_retriever=chroma_retriever,
            tfidf_retriever=tfidf_retriever,
            watchlist_entries=watchlist_entries,
        )
        results.append(triaged)
        if progress_callback is not None:
            progress_callback(idx, total, triaged)
    return rank_alerts(results)
