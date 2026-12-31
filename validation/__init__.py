"""Strict validation of LLM triage outputs against schema and MITRE ATT&CK IDs."""

from validation.validator import ValidatedTriage, validate_triage_output

__all__ = [
    "ValidatedTriage",
    "validate_triage_output",
]
