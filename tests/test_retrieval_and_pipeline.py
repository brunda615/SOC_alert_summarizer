"""Unit tests for TF-IDF retrieval and the end-to-end triage pipeline (with mocked LLM)."""

from __future__ import annotations

import json
from typing import Any

from ingestion.parser import parse_alert
from llm.ollama_client import OllamaRawResult
from mitre.loader import MitreTechnique
from pipeline import triage_alert, triage_batch
from retrieval.tfidf_retriever import TfidfMitreRetriever


def _catalog() -> dict[str, MitreTechnique]:
    return {
        "T1059.001": MitreTechnique(
            "T1059.001",
            "PowerShell",
            "Adversaries may abuse PowerShell commands and encoded scripts for execution.",
            ["execution"],
            True,
        ),
        "T1110.001": MitreTechnique(
            "T1110.001",
            "Password Guessing",
            "Adversaries may guess passwords to attempt SSH or RDP brute-force access.",
            ["credential-access"],
            True,
        ),
        "T1003.001": MitreTechnique(
            "T1003.001",
            "LSASS Memory",
            "Adversaries may dump credentials from LSASS process memory.",
            ["credential-access"],
            True,
        ),
        "T1486": MitreTechnique(
            "T1486",
            "Data Encrypted for Impact",
            "Ransomware encrypts files on target systems to interrupt availability.",
            ["impact"],
            False,
        ),
    }


def test_tfidf_retriever_ranks_relevant_technique_first() -> None:
    retriever = TfidfMitreRetriever(_catalog())
    alert = parse_alert(
        {
            "id": "ps-1",
            "rule": {"level": 12, "description": "Encoded PowerShell execution from Word"},
            "full_log": "powershell.exe -EncodedCommand JABj...",
        }
    )
    candidates = retriever.retrieve(alert, top_k=2)
    assert len(candidates) == 2
    assert candidates[0].technique_id == "T1059.001"
    assert candidates[0].source == "tfidf"


def test_triage_alert_and_batch_ranking_with_mocked_llm() -> None:
    catalog = _catalog()
    retriever = TfidfMitreRetriever(catalog)

    class _MockClient:
        def analyze_alert(
            self,
            alert: Any,
            candidates: Any = None,
            prompt_only: bool = False,
            model: str | None = None,
            temperature: float | None = None,
        ) -> OllamaRawResult:
            if "backup" in alert.rule_description.lower():
                payload = {
                    "summary": "Scheduled nightly backup job.",
                    "techniques": [],
                    "severity": "Low",
                    "likely_false_positive": True,
                    "fp_reason": "Routine cron backup task",
                    "next_steps": ["No action required"],
                }
            else:
                payload = {
                    "summary": "Credential dumping against LSASS memory.",
                    "techniques": ["T1003.001", "T9999"],
                    "severity": "Critical",
                    "likely_false_positive": False,
                    "fp_reason": "",
                    "next_steps": ["Isolate host", "Reset privileged credentials"],
                }
            return OllamaRawResult(
                parsed_json=payload,
                raw_text=json.dumps(payload),
                model="llama3.2:3b",
                retried=False,
                latency_seconds=0.1,
            )

    alerts = [
        parse_alert({"id": "fp-1", "rule": {"level": 6, "description": "Nightly backup job"}}),
        parse_alert({"id": "lsass-1", "rule": {"level": 14, "description": "LSASS memory dump"}}),
    ]

    single = triage_alert(
        alerts[1],
        mitre_catalog=catalog,
        llm_client=_MockClient(),  # type: ignore[arg-type]
        retrieval_method="tfidf",
        tfidf_retriever=retriever,
    )
    assert single.validation.techniques == ["T1003.001"]
    assert single.validation.hallucinated_ids == ["T9999"]
    assert single.confidence.needs_human_review is True  # penalized by hallucinated ID

    ranked = triage_batch(
        alerts,
        mitre_catalog=catalog,
        llm_client=_MockClient(),  # type: ignore[arg-type]
        retrieval_method="tfidf",
        tfidf_retriever=retriever,
    )
    assert [r.alert.alert_id for r in ranked] == ["lsass-1", "fp-1"]
