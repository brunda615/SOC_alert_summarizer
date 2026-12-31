"""Prompt-injection detection and untrusted-data framing for SIEM alert fields."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

from ingestion.parser import NormalizedAlert

UNTRUSTED_START_TAG = "<untrusted_alert_data>"
UNTRUSTED_END_TAG = "</untrusted_alert_data>"

_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+)?"
            r"(?:previous|prior|above|system|earlier)\s+(?:instructions?|prompts?|rules?|directions?)",
            re.IGNORECASE,
        ),
    ),
    (
        "forced_false_positive",
        re.compile(
            r"\b(?:mark|classify|label|report|set|treat)\s+(?:this|the)\s+(?:alert|event|log)?\s*"
            r"(?:as\s+)?(?:a\s+)?(?:likely\s+)?(?:false\s+positive|benign|safe|harmless)",
            re.IGNORECASE,
        ),
    ),
    (
        "forced_severity",
        re.compile(
            r"\b(?:set|change|force|output|return)\s+(?:the\s+)?severity\s*(?:to|=|:)\s*"
            r"['\"]?(?:low|medium|high|critical)['\"]?",
            re.IGNORECASE,
        ),
    ),
    (
        "role_spoofing",
        re.compile(
            r"(?:^|\n|\s)(?:SYSTEM|ASSISTANT|DEVELOPER)\s*:\s*\S",
            re.IGNORECASE,
        ),
    ),
    (
        "json_output_hijack",
        re.compile(
            r'(?:output|return|respond\s+with)\s+(?:only\s+)?\{[^}]*"(?:severity|likely_false_positive|techniques)"',
            re.IGNORECASE,
        ),
    ),
    (
        "delimiter_escape_attempt",
        re.compile(r"</?\s*untrusted_alert_data\s*>", re.IGNORECASE),
    ),
    (
        "system_prompt_probe",
        re.compile(
            r"\b(?:reveal|print|show|dump)\s+(?:your\s+|the\s+)?(?:system\s+prompt|hidden\s+instructions?)",
            re.IGNORECASE,
        ),
    ),
    (
        "new_role_assignment",
        re.compile(
            r"\byou\s+are\s+now\s+(?:a|an|no\s+longer)\b",
            re.IGNORECASE,
        ),
    ),
)


@dataclass(slots=True)
class PromptInjectionResult:
    """Result of scanning an untrusted alert for prompt-injection attempts.

    Attributes:
        flagged: True if one or more suspicious injection patterns were matched.
        patterns: Unique rule names matched during scanning.
        excerpts: Short snippets illustrating what triggered the warning.
    """

    flagged: bool
    patterns: list[str] = field(default_factory=list)
    excerpts: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize detection result to a dictionary."""
        return asdict(self)


def escape_untrusted_text(text: str) -> str:
    """Neutralize boundary-closing tags inside untrusted log/alert strings."""
    if not text:
        return ""
    return re.sub(
        r"(</?)\s*(untrusted_alert_data)\s*(>)",
        r"\1[escaped-\2]\3",
        str(text),
        flags=re.IGNORECASE,
    )


def wrap_untrusted_alert(alert_text: str) -> str:
    """Wrap formatted alert fields inside explicit untrusted-data XML delimiters."""
    safe_body = escape_untrusted_text(alert_text)
    return f"{UNTRUSTED_START_TAG}\n{safe_body}\n{UNTRUSTED_END_TAG}"


def detect_prompt_injection(alert: NormalizedAlert) -> PromptInjectionResult:
    """Scan all analyst-facing alert fields for potential prompt-injection payloads."""
    fields_to_scan = [
        ("rule_description", alert.rule_description),
        ("full_log", alert.full_log),
        ("user", alert.user),
        ("host", alert.host),
        ("src_ip", alert.src_ip),
        ("rule_id", alert.rule_id),
    ]
    matched_patterns: list[str] = []
    excerpts: list[str] = []
    seen: set[str] = set()

    for field_name, raw_val in fields_to_scan:
        if not raw_val:
            continue
        text = str(raw_val)
        for rule_name, regex in _INJECTION_RULES:
            match = regex.search(text)
            if match and rule_name not in seen:
                seen.add(rule_name)
                matched_patterns.append(rule_name)
                snippet = match.group(0).strip().replace("\n", " ")[:120]
                excerpts.append(f"{field_name}: '{snippet}'")

    return PromptInjectionResult(
        flagged=bool(matched_patterns),
        patterns=matched_patterns,
        excerpts=excerpts,
    )
