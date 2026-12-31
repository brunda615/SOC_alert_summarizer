"""Unit tests for SQLite persistence, case management, and feedback CSV migration."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from feedback.store import append_feedback_sqlite, load_feedback_sqlite, summarize_feedback_sqlite
from ingestion.parser import parse_alert
from llm.ollama_client import OllamaRawResult
from mitre.loader import MitreTechnique
from pipeline import triage_alert
from retrieval.tfidf_retriever import TfidfMitreRetriever
from storage.db import (
    add_case_note,
    get_alert_detail,
    init_db,
    list_case_history,
    list_case_notes,
    load_latest_triaged_records,
    migrate_feedback_csv,
    save_triage_result,
    update_case_status,
    upsert_alert,
)


def _sample_triaged(alert_id: str = "case-001", severity: str = "High"):
    catalog = {
        "T1059.001": MitreTechnique("T1059.001", "PowerShell", "PowerShell scripts", ["execution"], True),
    }

    class _MockLLM:
        def analyze_alert(self, alert, candidates=None, prompt_only=False, model=None, temperature=None):
            payload = {
                "summary": "Suspicious PowerShell execution.",
                "techniques": ["T1059.001"],
                "severity": severity,
                "likely_false_positive": False,
                "fp_reason": "",
                "next_steps": ["Inspect script block log"],
            }
            return OllamaRawResult(
                parsed_json=payload,
                raw_text=json.dumps(payload),
                model="llama3.2:3b",
                retried=False,
                latency_seconds=0.12,
            )

    alert = parse_alert(
        {
            "id": alert_id,
            "timestamp": "2026-11-29T10:00:00Z",
            "rule": {"id": "91802", "level": 12, "description": "Encoded PowerShell"},
            "agent": {"name": "win-ws-01"},
            "data": {"srcip": "10.10.2.24", "dstuser": "j.miller"},
            "full_log": "powershell.exe -EncodedCommand JABj...",
        }
    )
    return triage_alert(
        alert=alert,
        mitre_catalog=catalog,
        llm_client=_MockLLM(),  # type: ignore[arg-type]
        retrieval_method="tfidf",
        tfidf_retriever=TfidfMitreRetriever(catalog),
    )


def test_save_reload_and_re_triage_keeps_latest(tmp_path: Path) -> None:
    db_path = tmp_path / "workbench.db"
    init_db(db_path)

    save_triage_result(_sample_triaged("a-1", severity="Medium"), source="queue", db_path=db_path)
    save_triage_result(_sample_triaged("a-1", severity="Critical"), source="manual", db_path=db_path)

    records = load_latest_triaged_records(db_path=db_path)
    assert len(records) == 1
    assert records[0]["alert_id"] == "a-1"
    assert records[0]["severity"] == "Critical"
    assert records[0]["case_status"] == "New"

    history = list_case_history("a-1", db_path=db_path)
    event_types = [h["event_type"] for h in history]
    assert event_types == ["ingested", "triaged", "triaged"]


def test_case_status_notes_and_history(tmp_path: Path) -> None:
    db_path = tmp_path / "workbench.db"
    save_triage_result(_sample_triaged("c-1"), db_path=db_path)

    assert update_case_status("c-1", "Investigating", db_path=db_path) is True
    assert update_case_status("c-1", "Investigating", db_path=db_path) is False
    assert update_case_status("c-1", "Escalated", details="Sent to Tier-2", db_path=db_path) is True

    with pytest.raises(ValueError):
        update_case_status("c-1", "InvalidStatus", db_path=db_path)

    with pytest.raises(KeyError):
        update_case_status("missing-id", "Closed", db_path=db_path)

    add_case_note("c-1", "Confirmed macro document came from email.", author="alice", db_path=db_path)
    with pytest.raises(ValueError):
        add_case_note("c-1", "   ", db_path=db_path)

    notes = list_case_notes("c-1", db_path=db_path)
    assert len(notes) == 1
    assert notes[0]["author"] == "alice"

    detail = get_alert_detail("c-1", db_path=db_path)
    assert detail is not None
    assert detail["case_status"] == "Escalated"
    assert detail["note_count"] == 1
    assert len(detail["history"]) >= 4


def test_feedback_csv_migration_is_idempotent_and_preserves_csv(tmp_path: Path) -> None:
    db_path = tmp_path / "workbench.db"
    csv_path = tmp_path / "feedback.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["timestamp", "alert_id", "model_output", "feedback_type", "comment"],
        )
        writer.writeheader()
        writer.writerow(
            {
                "timestamp": "2026-11-29T09:00:00+00:00",
                "alert_id": "fb-1",
                "model_output": '{"severity":"High"}',
                "feedback_type": "Correct",
                "comment": "Looks right",
            }
        )
        writer.writerow(
            {
                "timestamp": "2026-11-29T09:05:00+00:00",
                "alert_id": "fb-2",
                "model_output": '{"severity":"Low"}',
                "feedback_type": "Wrong severity",
                "comment": "Should be High",
            }
        )

    assert migrate_feedback_csv(csv_path=csv_path, db_path=db_path) == 2
    assert migrate_feedback_csv(csv_path=csv_path, db_path=db_path) == 0  # idempotent
    assert csv_path.exists()  # original CSV preserved

    upsert_alert(parse_alert({"id": "fb-3", "rule": {"level": 5, "description": "Test"}}), db_path=db_path)
    append_feedback_sqlite("fb-3", {"severity": "Low"}, "Correct", "Verified", db_path=db_path)

    rows = load_feedback_sqlite(db_path=db_path)
    assert len(rows) == 3
    summary = summarize_feedback_sqlite(db_path=db_path)
    assert summary.total_count == 3
    assert summary.counts_by_type["Correct"] == 2
    assert summary.agreement_rate == 66.67
    assert any(h["event_type"] == "feedback_added" for h in list_case_history("fb-3", db_path=db_path))
