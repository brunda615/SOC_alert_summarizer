"""Step-by-step live replay engine with clean handling for slow or failing Ollama calls."""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

import config
from ingestion.parser import NormalizedAlert
from llm.ollama_client import OllamaClient, OllamaConnectionError, OllamaInvalidJSONError
from mitre.loader import MitreTechnique
from pipeline import TriagedAlert, triage_alert
from retrieval.tfidf_retriever import TfidfMitreRetriever
from retrieval.vector_retriever import ChromaMitreRetriever
from storage.db import save_triage_result, upsert_alert


@dataclass(slots=True)
class SimulationStepResult:
    """Outcome of replaying and triaging one alert during live simulation."""

    alert_id: str
    status: str  # "ok", "timeout_or_connection_error", or "invalid_json"
    message: str
    elapsed_seconds: float
    triaged: TriagedAlert | None = None


def process_next_simulation_alert(
    alert: NormalizedAlert,
    mitre_catalog: Mapping[str, MitreTechnique],
    llm_client: OllamaClient,
    retrieval_method: str = "chromadb",
    top_k: int = config.DEFAULT_TOP_K,
    temperature: float = config.DEFAULT_TEMPERATURE,
    model: str = config.DEFAULT_MODEL,
    confidence_threshold: float = config.CONFIDENCE_THRESHOLD,
    chroma_retriever: ChromaMitreRetriever | None = None,
    tfidf_retriever: TfidfMitreRetriever | None = None,
    watchlist_entries: Sequence[Mapping[str, Any]] | None = None,
    db_path: Path | None = config.DB_PATH,
) -> SimulationStepResult:
    """Ingest and triage a single replayed alert, catching slow/failed LLM errors cleanly.

    Always persists the raw alert if ``db_path`` is set, so no arriving alert is
    dropped even when Ollama times out or returns invalid JSON.
    """
    start = time.perf_counter()
    if db_path is not None:
        upsert_alert(alert, source="simulation", db_path=db_path)

    try:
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
            allow_retrieval_fallback=True,
            watchlist_entries=watchlist_entries,
        )
        if db_path is not None:
            save_triage_result(triaged, source="simulation", db_path=db_path)
        elapsed = round(time.perf_counter() - start, 3)
        return SimulationStepResult(
            alert_id=alert.alert_id,
            status="ok",
            message=(
                f"Triaged {alert.alert_id}: {triaged.validation.severity} "
                f"(priority {triaged.priority_score:.1f}, {elapsed:.2f}s)."
            ),
            elapsed_seconds=elapsed,
            triaged=triaged,
        )
    except OllamaConnectionError as exc:
        elapsed = round(time.perf_counter() - start, 3)
        return SimulationStepResult(
            alert_id=alert.alert_id,
            status="timeout_or_connection_error",
            message=f"Alert {alert.alert_id} saved as untriaged (slow/unreachable Ollama): {exc}",
            elapsed_seconds=elapsed,
        )
    except OllamaInvalidJSONError as exc:
        elapsed = round(time.perf_counter() - start, 3)
        return SimulationStepResult(
            alert_id=alert.alert_id,
            status="invalid_json",
            message=f"Alert {alert.alert_id} saved as untriaged (invalid JSON after retry): {exc}",
            elapsed_seconds=elapsed,
        )
