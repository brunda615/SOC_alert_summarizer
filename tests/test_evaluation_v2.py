"""Unit tests for Phase 5 evaluation v2: confusion matrix, leakage checks, deterministic data."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import pytest

from data.generate_alerts import generate_dataset
from evaluation.run_eval import (
    check_alert_for_label_leakage,
    compute_severity_confusion_matrix,
    run_evaluation,
    strip_rule_mitre_hints,
)
from ingestion.parser import NormalizedAlert, parse_alert
from llm.ollama_client import OllamaRawResult
from mitre.loader import MitreTechnique
from retrieval.base import RetrievedTechnique


def test_strip_rule_hints_and_detect_label_leakage() -> None:
    alert = parse_alert(
        {
            "id": "leak-1",
            "rule": {
                "id": "1",
                "level": 10,
                "description": "Test referencing T1059.001",
                "mitre": {"id": ["T1059.001"]},
            },
            "full_log": "Command matched technique T1027 in rule",
        }
    )
    stripped = strip_rule_mitre_hints(alert)
    assert alert.rule_mitre_ids == ["T1059.001"]
    assert stripped.rule_mitre_ids == []
    assert "mitre" not in stripped.raw_alert.get("rule", {})
    assert "T1059.001" not in stripped.rule_description
    assert "T1027" not in stripped.full_log

    leaky = parse_alert(
        {
            "id": "leak-2",
            "ground_truth_severity": "Critical",
            "rule": {"id": "1", "level": 10, "description": "Test", "is_false_positive": "false"},
        }
    )
    issues = check_alert_for_label_leakage(leaky)
    assert "ground_truth_severity" in issues
    assert "rule.is_false_positive" in issues


def test_confusion_matrix_and_eval_metadata(tmp_path: Path) -> None:
    records = [
        {"gt_severity": "Critical", "pred_severity": "Critical", "json_error": False},
        {"gt_severity": "Critical", "pred_severity": "High", "json_error": False},
        {"gt_severity": "Low", "pred_severity": "Low", "json_error": False},
        {"gt_severity": "Low", "pred_severity": "Medium", "json_error": True},
    ]
    cm = compute_severity_confusion_matrix(records)
    assert int(cm.loc["Critical", "Critical"]) == 1
    assert int(cm.loc["Critical", "High"]) == 1
    assert int(cm.loc["Low", "Low"]) == 1
    assert int(cm.loc["Low", "Medium"]) == 0  # JSON error excluded

    alerts_path = tmp_path / "alerts.jsonl"
    labels_path = tmp_path / "labels.csv"
    results_path = tmp_path / "results.csv"
    alerts = [
        {
            "id": "ev-1",
            "timestamp": "2026-11-29T08:00:00Z",
            "rule": {"id": "91802", "level": 12, "description": "PowerShell", "mitre": {"id": ["T1059.001"]}},
            "full_log": "powershell -EncodedCommand ZABv",
        }
    ]
    alerts_path.write_text("\n".join(json.dumps(a) for a in alerts) + "\n", encoding="utf-8")
    with labels_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["alert_id", "scenario", "ground_truth_techniques", "is_false_positive", "ground_truth_severity"],
        )
        writer.writeheader()
        writer.writerow(
            {
                "alert_id": "ev-1",
                "scenario": "ps",
                "ground_truth_techniques": "T1059.001",
                "is_false_positive": "false",
                "ground_truth_severity": "Critical",
            }
        )

    seen_rule_hints: list[list[str]] = []

    class _MockLLM:
        def analyze_alert(self, alert: NormalizedAlert, candidates=None, prompt_only=False, model=None, temperature=None):
            seen_rule_hints.append(list(alert.rule_mitre_ids))
            payload = {
                "summary": "PowerShell command.",
                "techniques": ["T1059.001"],
                "severity": "High",
                "likely_false_positive": False,
                "fp_reason": "",
                "next_steps": ["Check logs"],
            }
            return OllamaRawResult(payload, json.dumps(payload), model or "llama3.2:3b", False, 0.04)

    class _FakeChroma:
        def retrieve(self, alert: NormalizedAlert, top_k: int = 5):
            return [RetrievedTechnique("T1059.001", "PowerShell", "d", ["execution"], 0.9, 1, "chromadb")]

    catalog = {
        "T1059.001": MitreTechnique("T1059.001", "PowerShell", "PowerShell", ["execution"], True),
    }

    df = run_evaluation(
        alerts_path=alerts_path,
        labels_path=labels_path,
        results_path=results_path,
        models=["llama3.2:3b"],
        mitre_catalog=catalog,
        llm_client=_MockLLM(),  # type: ignore[arg-type]
        chroma_retriever=_FakeChroma(),  # type: ignore[arg-type]
        strip_mitre_hints=True,
    )
    assert all(hints == [] for hints in seen_rule_hints)
    assert df["dataset_type"].eq("manual").all()
    assert (tmp_path / "severity_confusion.csv").exists()
    assert (tmp_path / "predictions.csv").exists()
    meta = json.loads((tmp_path / "metadata.json").read_text(encoding="utf-8"))
    assert meta["data_source"] == "manual"
    assert meta["strip_mitre_hints"] is True
    assert meta["verified_zero_mitre_ids_after_strip"] is True
    assert meta["leakage_guards"]["labels_passed_to_model"] is False
    assert meta["leakage_guards"]["analyst_feedback_used"] is False


def test_eval_rejects_leaky_alert_file(tmp_path: Path) -> None:
    alerts_path = tmp_path / "leaky.jsonl"
    labels_path = tmp_path / "labels.csv"
    alerts_path.write_text(json.dumps({"id": "x1", "ground_truth_severity": "High"}) + "\n", encoding="utf-8")
    with labels_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["alert_id", "scenario", "ground_truth_techniques", "is_false_positive", "ground_truth_severity"],
        )
        writer.writeheader()
        writer.writerow(
            {"alert_id": "x1", "scenario": "s", "ground_truth_techniques": "", "is_false_positive": "false", "ground_truth_severity": "High"}
        )

    with pytest.raises(ValueError, match="leakage"):
        run_evaluation(
            alerts_path=alerts_path,
            labels_path=labels_path,
            results_path=tmp_path / "r.csv",
            mitre_catalog={"T1046": MitreTechnique("T1046", "Scan", "Scan", ["discovery"], False)},
        )


def test_generate_dataset_is_deterministic(tmp_path: Path) -> None:
    a1, _ = generate_dataset(count=100, seed=7, alerts_path=tmp_path / "a1.jsonl", labels_path=tmp_path / "l1.csv")
    a2, _ = generate_dataset(count=100, seed=7, alerts_path=tmp_path / "a2.jsonl", labels_path=tmp_path / "l2.csv")
    assert [x["agent"]["id"] for x in a1] == [x["agent"]["id"] for x in a2]
