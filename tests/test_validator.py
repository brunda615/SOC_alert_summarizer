"""Unit tests for output validation, hallucinated ID removal, MITRE parsing, and mocked Ollama client."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import requests

from ingestion.parser import parse_alert
from llm.ollama_client import OllamaClient, OllamaConnectionError, OllamaInvalidJSONError
from mitre.loader import MitreTechnique, download_stix_bundle, parse_stix_techniques
from validation.validator import validate_triage_output


@pytest.fixture
def sample_catalog() -> dict[str, MitreTechnique]:
    return {
        "T1059.001": MitreTechnique(
            technique_id="T1059.001",
            name="PowerShell",
            description="Adversaries may abuse PowerShell commands and scripts.",
            tactics=["execution"],
            is_subtechnique=True,
        ),
        "T1027": MitreTechnique(
            technique_id="T1027",
            name="Obfuscated Files or Information",
            description="Adversaries may attempt to make an executable or file difficult to discover.",
            tactics=["defense-evasion"],
            is_subtechnique=False,
        ),
        "T1110.001": MitreTechnique(
            technique_id="T1110.001",
            name="Password Guessing",
            description="Adversaries with no prior knowledge of legitimate credentials may guess passwords.",
            tactics=["credential-access"],
            is_subtechnique=True,
        ),
    }


def test_validator_removes_hallucinated_ids_and_normalizes_schema(
    sample_catalog: dict[str, MitreTechnique],
) -> None:
    raw = {
        "summary": "  Encoded PowerShell executed from Word. ",
        "techniques": ["t1059.001", "T9999.001", "T1027", "T1059.001", "T0000"],
        "severity": "critical",
        "likely_false_positive": "false",
        "fp_reason": "",
        "next_steps": ["Isolate host", "Kill powershell.exe", "Isolate host"],
    }
    validated = validate_triage_output(
        raw_output=raw,
        mitre_catalog=sample_catalog,
        candidate_ids=["T1059.001"],
    )
    assert validated.techniques == ["T1059.001", "T1027"]
    assert validated.hallucinated_ids == ["T9999.001", "T0000"]
    assert validated.out_of_candidates_ids == ["T1027"]
    assert validated.severity == "Critical"
    assert validated.likely_false_positive is False
    assert validated.next_steps == ["Isolate host", "Kill powershell.exe"]
    assert validated.technique_details[0]["name"] == "PowerShell"


def test_validator_handles_missing_fields_safely(
    sample_catalog: dict[str, MitreTechnique],
) -> None:
    validated = validate_triage_output(
        raw_output={"severity": "EXTREME", "likely_false_positive": True, "techniques": None},
        mitre_catalog=sample_catalog,
    )
    assert validated.severity == "Medium"
    assert validated.likely_false_positive is True
    assert validated.fp_reason != ""
    assert len(validated.next_steps) == 1
    assert len(validated.validation_warnings) >= 3


def test_parse_stix_skips_revoked_and_deprecated_techniques() -> None:
    stix = {
        "objects": [
            {
                "type": "attack-pattern",
                "name": "Active Technique",
                "description": "Valid technique (Citation: MITRE 2024).",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1046"}],
                "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "discovery"}],
            },
            {
                "type": "attack-pattern",
                "name": "Revoked Technique",
                "revoked": True,
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1001"}],
            },
            {
                "type": "attack-pattern",
                "name": "Deprecated Technique",
                "x_mitre_deprecated": True,
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1002"}],
            },
        ]
    }
    parsed = parse_stix_techniques(stix)
    assert [t.technique_id for t in parsed] == ["T1046"]
    assert "(Citation:" not in parsed[0].description


def test_download_stix_offline_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache_file = tmp_path / "enterprise-attack.json"
    cache_file.write_text(json.dumps({"objects": [{"type": "attack-pattern"}]}), encoding="utf-8")

    def _fail_get(*args: Any, **kwargs: Any) -> Any:
        raise requests.ConnectionError("No internet")

    monkeypatch.setattr("mitre.loader.requests.get", _fail_get)
    bundle = download_stix_bundle(cache_path=cache_file, force_refresh=True)
    assert "objects" in bundle


def test_ollama_client_retries_once_on_invalid_json() -> None:
    class _FakeResp:
        def __init__(self, status_code: int, payload: dict[str, Any]) -> None:
            self.status_code = status_code
            self._payload = payload
            self.text = json.dumps(payload)

        def json(self) -> dict[str, Any]:
            return self._payload

    class _FakeSession:
        def __init__(self) -> None:
            self.calls = 0

        def post(self, *args: Any, **kwargs: Any) -> _FakeResp:
            self.calls += 1
            if self.calls == 1:
                return _FakeResp(200, {"message": {"content": "NOT VALID JSON {"}})
            valid = {
                "summary": "Parsed on retry",
                "techniques": ["T1059.001"],
                "severity": "High",
                "likely_false_positive": False,
                "fp_reason": "",
                "next_steps": ["Inspect script"],
            }
            return _FakeResp(200, {"message": {"content": json.dumps(valid)}})

    client = OllamaClient(session=_FakeSession(), max_retries=1)  # type: ignore[arg-type]
    alert = parse_alert({"id": "a1", "rule": {"description": "PowerShell"}})
    res = client.analyze_alert(alert)
    assert res.retried is True
    assert res.parsed_json["summary"] == "Parsed on retry"


def test_ollama_client_raises_clear_error_when_down_or_repeated_invalid_json() -> None:
    class _DownSession:
        def post(self, *args: Any, **kwargs: Any) -> Any:
            raise requests.ConnectionError("Connection refused")

    client_down = OllamaClient(session=_DownSession())  # type: ignore[arg-type]
    alert = parse_alert({"id": "a1", "rule": {"description": "Test"}})
    with pytest.raises(OllamaConnectionError, match="not reachable"):
        client_down.analyze_alert(alert)

    class _BadJsonSession:
        def post(self, *args: Any, **kwargs: Any) -> Any:
            class _R:
                status_code = 200
                text = "broken"

                @staticmethod
                def json() -> dict[str, Any]:
                    return {"message": {"content": "still not json"}}

            return _R()

    client_bad = OllamaClient(session=_BadJsonSession(), max_retries=1)  # type: ignore[arg-type]
    with pytest.raises(OllamaInvalidJSONError):
        client_bad.analyze_alert(alert)
