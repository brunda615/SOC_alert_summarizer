"""Unit tests for Phase 4 workflow features: simulation, PDF export, and similar past alerts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from grouping.grouper import IncidentGroup
from ingestion.parser import parse_alert
from llm.ollama_client import OllamaConnectionError, OllamaInvalidJSONError, OllamaRawResult
from mitre.loader import MitreMitigation, MitreTechnique
from reporting.report import build_incident_pdf_bytes, export_incident_pdf
from retrieval.past_alerts import find_similar_past_alerts
from retrieval.tfidf_retriever import TfidfMitreRetriever
from simulation.replayer import process_next_simulation_alert
from storage.db import load_latest_triaged_records


def test_find_similar_past_alerts_excludes_self_and_returns_verdict() -> None:
    current = parse_alert(
        {
            "id": "cur-1",
            "rule": {"id": "5763", "level": 10, "description": "SSH brute force trying to access"},
            "agent": {"name": "web-01"},
            "data": {"srcip": "185.220.101.45", "dstuser": "root"},
            "full_log": "Failed password for invalid user root from 185.220.101.45",
        }
    )
    past = [
        {
            "alert_id": "cur-1",  # must be excluded
            "rule_id": "5763",
            "rule_description": "SSH brute force trying to access",
            "host": "web-01",
            "src_ip": "185.220.101.45",
            "user": "root",
            "full_log": "Failed password for invalid user root from 185.220.101.45",
            "latest_feedback": "Correct",
            "case_status": "Closed",
            "techniques": ["T1110.001"],
        },
        {
            "alert_id": "old-ssh",
            "rule_id": "5763",
            "rule_description": "SSH brute force password failure",
            "host": "web-02",
            "src_ip": "185.220.101.45",
            "user": "root",
            "full_log": "Failed password for root from 185.220.101.45 ssh2",
            "severity": "Medium",
            "case_status": "Escalated",
            "latest_feedback": "Correct",
            "techniques": ["T1110.001"],
        },
        {
            "alert_id": "old-backup",
            "rule_id": "87901",
            "rule_description": "Nightly backup job finished",
            "host": "nas-01",
            "full_log": "cron restic backup completed",
            "severity": "Low",
            "case_status": "False Positive",
            "latest_feedback": "Correct",
            "techniques": [],
        },
    ]

    matches = find_similar_past_alerts(current, past, top_k=3)
    assert len(matches) == 1
    assert matches[0]["alert_id"] == "old-ssh"
    assert matches[0]["analyst_verdict"] == "Correct"
    assert matches[0]["case_status"] == "Escalated"


def test_simulation_handles_ok_timeout_and_invalid_json(tmp_path: Path) -> None:
    db_path = tmp_path / "sim.db"
    catalog = {
        "T1110.001": MitreTechnique("T1110.001", "Password Guessing", "SSH brute force", ["credential-access"], True),
    }
    tfidf = TfidfMitreRetriever(catalog)
    alert = parse_alert(
        {
            "id": "sim-1",
            "timestamp": "2026-11-29T10:00:00Z",
            "rule": {"id": "5763", "level": 10, "description": "SSH brute force"},
            "agent": {"name": "web-01"},
            "full_log": "Failed password for root",
        }
    )

    class _OkLLM:
        def analyze_alert(self, *args: Any, **kwargs: Any) -> OllamaRawResult:
            payload = {
                "summary": "Brute force SSH login failures.",
                "techniques": ["T1110.001"],
                "severity": "Medium",
                "likely_false_positive": False,
                "fp_reason": "",
                "next_steps": ["Check source IP logs"],
            }
            return OllamaRawResult(payload, json.dumps(payload), "llama3.2:3b", False, 0.05)

    class _TimeoutLLM:
        def analyze_alert(self, *args: Any, **kwargs: Any) -> OllamaRawResult:
            raise OllamaConnectionError("Timed out waiting for Ollama")

    class _BadJsonLLM:
        def analyze_alert(self, *args: Any, **kwargs: Any) -> OllamaRawResult:
            raise OllamaInvalidJSONError("Invalid JSON after retry")

    ok_res = process_next_simulation_alert(
        alert, catalog, _OkLLM(), retrieval_method="tfidf", tfidf_retriever=tfidf, db_path=db_path  # type: ignore[arg-type]
    )
    assert ok_res.status == "ok"
    assert len(load_latest_triaged_records(db_path=db_path)) == 1

    alert2 = parse_alert({"id": "sim-2", "rule": {"id": "1", "level": 5, "description": "Slow alert"}})
    timeout_res = process_next_simulation_alert(
        alert2, catalog, _TimeoutLLM(), retrieval_method="tfidf", tfidf_retriever=tfidf, db_path=db_path  # type: ignore[arg-type]
    )
    assert timeout_res.status == "timeout_or_connection_error"

    alert3 = parse_alert({"id": "sim-3", "rule": {"id": "1", "level": 5, "description": "Bad JSON alert"}})
    bad_res = process_next_simulation_alert(
        alert3, catalog, _BadJsonLLM(), retrieval_method="tfidf", tfidf_retriever=tfidf, db_path=db_path  # type: ignore[arg-type]
    )
    assert bad_res.status == "invalid_json"


def test_export_incident_pdf_contains_valid_header_and_content(tmp_path: Path) -> None:
    inc = IncidentGroup(
        incident_id="INC-001",
        start_time="2026-11-29T10:00:00Z",
        end_time="2026-11-29T10:05:00Z",
        alert_count=1,
        hosts=["win-ws-014"],
        src_ips=["185.220.101.45"],
        users=["j.miller"],
        max_severity="Critical",
        max_priority_score=95.0,
        all_techniques=[{"id": "T1059.001", "name": "PowerShell", "tactics": ["execution"]}],
        combined_summary="Office spawned encoded PowerShell — likely macro malware.",
        recommended_actions=["Review PowerShell logs", "Check email attachment"],
        alerts=[
            {
                "alert_id": "a1",
                "timestamp": "2026-11-29T10:00:00Z",
                "severity": "Critical",
                "case_status": "Escalated",
                "rule_description": "Office spawned PowerShell",
                "technique_details": [{"id": "T1059.001", "tactics": ["execution"]}],
                "iocs": {"ip": ["185.220.101.45"], "domain": ["evil.example"]},
                "watchlist_hits": [{"ioc_type": "ip", "value": "185.220.101.45", "label": "Tor Exit", "reason": "Known attacker"}],
            }
        ],
    )
    pdf_bytes = build_incident_pdf_bytes(
        [inc],
        notes_by_alert={"a1": [{"author": "alice", "created_at": "2026-11-29T10:10:00Z", "note": "Escalated to Tier-2."}]},
        mitigations_by_tech={"T1059.001": [MitreMitigation("M1038", "Execution Prevention", "Block unsigned scripts")]},
    )
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 800

    out_path = export_incident_pdf([inc], tmp_path / "report.pdf")
    assert out_path.exists() and out_path.read_bytes().startswith(b"%PDF")
