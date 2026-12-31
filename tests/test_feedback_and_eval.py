"""Unit tests for analyst feedback storage and 3-configuration evaluation."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import pytest

from evaluation.run_eval import run_evaluation
from feedback.store import append_feedback, load_feedback, summarize_feedback
from ingestion.parser import NormalizedAlert
from llm.ollama_client import OllamaRawResult
from mitre.loader import MitreTechnique
from retrieval.base import RetrievedTechnique


def test_feedback_append_and_summary(tmp_path: Path) -> None:
    fb_path = tmp_path / "feedback.csv"
    empty = summarize_feedback(fb_path)
    assert empty.total_count == 0
    assert empty.agreement_rate == 0.0

    append_feedback("a1", {"severity": "High"}, "Correct", "Accurate", feedback_path=fb_path)
    append_feedback("a2", {"severity": "Low"}, "Wrong severity", "Should be High", feedback_path=fb_path)
    append_feedback("a3", {"severity": "Medium"}, "Correct", "", feedback_path=fb_path)

    rows = load_feedback(fb_path)
    assert len(rows) == 3

    summary = summarize_feedback(fb_path)
    assert summary.total_count == 3
    assert summary.counts_by_type["Correct"] == 2
    assert summary.counts_by_type["Wrong severity"] == 1
    assert summary.agreement_rate == 66.67

    with pytest.raises(ValueError):
        append_feedback("a4", {}, "InvalidLabel", feedback_path=fb_path)


def test_run_evaluation_with_mocked_llm_and_retrievers(tmp_path: Path) -> None:
    alerts_path = tmp_path / "alerts.jsonl"
    labels_path = tmp_path / "labels.csv"
    results_path = tmp_path / "results.csv"

    alerts = [
        {
            "id": "eval-1",
            "timestamp": "2026-11-29T08:00:00Z",
            "rule": {"id": "91802", "level": 12, "description": "Encoded PowerShell"},
            "agent": {"name": "win-01"},
            "full_log": "powershell.exe -EncodedCommand JABj...",
        },
        {
            "id": "eval-2",
            "timestamp": "2026-11-29T08:05:00Z",
            "rule": {"id": "31151", "level": 8, "description": "Authorized Nessus Scanner"},
            "agent": {"name": "web-01"},
            "data": {"srcip": "10.20.99.10"},
            "full_log": "Nessus scanner probe",
        },
    ]
    alerts_path.write_text("\n".join(json.dumps(a) for a in alerts) + "\n", encoding="utf-8")

    with labels_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "alert_id",
                "scenario",
                "ground_truth_techniques",
                "is_false_positive",
                "ground_truth_severity",
            ],
        )
        writer.writeheader()
        writer.writerow(
            {
                "alert_id": "eval-1",
                "scenario": "office_encoded_powershell",
                "ground_truth_techniques": "T1059.001",
                "is_false_positive": "false",
                "ground_truth_severity": "Critical",
            }
        )
        writer.writerow(
            {
                "alert_id": "eval-2",
                "scenario": "benign_vuln_scanner",
                "ground_truth_techniques": "",
                "is_false_positive": "true",
                "ground_truth_severity": "Low",
            }
        )

    catalog = {
        "T1059.001": MitreTechnique("T1059.001", "PowerShell", "PowerShell execution", ["execution"], True),
        "T1046": MitreTechnique("T1046", "Network Service Discovery", "Port scanning", ["discovery"], False),
    }

    class _MockLLM:
        def analyze_alert(
            self,
            alert: NormalizedAlert,
            candidates: list[RetrievedTechnique] | None = None,
            prompt_only: bool = False,
            model: str | None = None,
            temperature: float | None = None,
        ) -> OllamaRawResult:
            if alert.alert_id == "eval-1":
                techs = ["T1059.001", "T9999"] if prompt_only else ["T1059.001"]
                payload: dict[str, Any] = {
                    "summary": "Suspicious PowerShell execution.",
                    "techniques": techs,
                    "severity": "Critical",
                    "likely_false_positive": False,
                    "fp_reason": "",
                    "next_steps": ["Isolate host"],
                }
            else:
                payload = {
                    "summary": "Authorized vulnerability scan.",
                    "techniques": [],
                    "severity": "Low",
                    "likely_false_positive": True,
                    "fp_reason": "Known internal Nessus scanner",
                    "next_steps": ["Confirm scan schedule"],
                }
            return OllamaRawResult(
                parsed_json=payload,
                raw_text=json.dumps(payload),
                model=model or "llama3.2:3b",
                retried=False,
                latency_seconds=0.05,
            )

    class _FakeChroma:
        def retrieve(self, alert: NormalizedAlert, top_k: int = 5) -> list[RetrievedTechnique]:
            return [
                RetrievedTechnique("T1059.001", "PowerShell", "desc", ["execution"], 0.9, 1, "chromadb"),
            ][:top_k]

    df = run_evaluation(
        alerts_path=alerts_path,
        labels_path=labels_path,
        results_path=results_path,
        models=["llama3.2:3b"],
        mitre_catalog=catalog,
        llm_client=_MockLLM(),  # type: ignore[arg-type]
        chroma_retriever=_FakeChroma(),  # type: ignore[arg-type]
    )

    assert results_path.exists()
    assert len(df) == 3
    prompt_row = df[df["config_key"] == "prompt_only"].iloc[0]
    chroma_row = df[df["config_key"] == "chromadb"].iloc[0]
    assert prompt_row["hallucinated_id_count"] == 1
    assert chroma_row["hallucinated_id_count"] == 0
    assert chroma_row["technique_f1"] == 1.0
    assert chroma_row["fp_detection_accuracy"] == 1.0
    assert chroma_row["severity_agreement"] == 1.0
