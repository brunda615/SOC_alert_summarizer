"""Schema validation and MITRE ATT&CK hallucination filtering for LLM outputs."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Mapping

import config
from mitre.loader import MitreTechnique

_SEVERITY_LOOKUP = {level.lower(): level for level in config.ALLOWED_SEVERITIES}


@dataclass(slots=True)
class ValidatedTriage:
    """Validated triage result guaranteed to satisfy the application schema.

    Attributes:
        summary: Plain-English alert explanation.
        techniques: Validated active MITRE ATT&CK IDs only.
        technique_details: Enriched dicts containing ``id``, ``name``, and ``tactics``.
        hallucinated_ids: Technique IDs returned by the LLM not found in MITRE data.
        out_of_candidates_ids: Valid MITRE IDs returned outside retrieved candidates.
        raw_techniques: Unfiltered technique IDs parsed from raw LLM output.
        severity: Validated severity (``Low``, ``Medium``, ``High``, or ``Critical``).
        likely_false_positive: Boolean false-positive classification.
        fp_reason: Explanation when flagged as a likely false positive.
        next_steps: List of recommended Tier-1 analyst actions.
        validation_warnings: Non-fatal normalization or schema warnings.
    """

    summary: str
    techniques: list[str]
    technique_details: list[dict[str, Any]]
    hallucinated_ids: list[str]
    out_of_candidates_ids: list[str]
    raw_techniques: list[str]
    severity: str
    likely_false_positive: bool
    fp_reason: str
    next_steps: list[str]
    validation_warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize validated triage object to a dictionary."""
        return asdict(self)


def _normalize_bool(value: Any, warnings: list[str]) -> bool:
    """Convert raw false-positive field into a strict bool."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "yes", "1"}:
            warnings.append(f"Coerced string likely_false_positive='{value}' to True.")
            return True
        if lowered in {"false", "no", "0", ""}:
            warnings.append(f"Coerced string likely_false_positive='{value}' to False.")
            return False
    warnings.append(f"Invalid likely_false_positive value ({value!r}); defaulted to False.")
    return False


def _normalize_severity(value: Any, warnings: list[str]) -> str:
    """Validate and normalize severity to Low/Medium/High/Critical."""
    if isinstance(value, str):
        matched = _SEVERITY_LOOKUP.get(value.strip().lower())
        if matched:
            return matched
    warnings.append(f"Invalid severity ({value!r}); defaulted to 'Medium'.")
    return "Medium"


def _normalize_string_list(
    value: Any,
    field_name: str,
    warnings: list[str],
    uppercase: bool = False,
) -> list[str]:
    """Normalize a list field into unique non-empty strings preserving order."""
    if value is None:
        return []
    if isinstance(value, str):
        items = [value] if value.strip() else []
        if items:
            warnings.append(f"Coerced single string '{field_name}' to list.")
    elif isinstance(value, list):
        items = [str(item) for item in value if item is not None]
    else:
        warnings.append(f"Expected list for '{field_name}', got {type(value).__name__}.")
        return []

    seen: set[str] = set()
    cleaned: list[str] = []
    for item in items:
        text = item.strip()
        if uppercase:
            text = text.upper()
        if text and text not in seen:
            seen.add(text)
            cleaned.append(text)
    return cleaned


def validate_triage_output(
    raw_output: Mapping[str, Any],
    mitre_catalog: Mapping[str, MitreTechnique] | set[str],
    candidate_ids: Iterable[str] | None = None,
) -> ValidatedTriage:
    """Validate raw LLM output against the SOC triage schema and MITRE catalog.

    Any technique ID not present in ``mitre_catalog`` is removed from ``techniques``
    and recorded in ``hallucinated_ids``.

    Args:
        raw_output: Parsed JSON dictionary produced by the LLM.
        mitre_catalog: Mapping of valid MITRE technique ID -> ``MitreTechnique`` or a
            set of valid uppercase MITRE IDs.
        candidate_ids: Optional iterable of retrieved candidate technique IDs.

    Returns:
        A strictly validated ``ValidatedTriage`` instance.

    Raises:
        TypeError: If ``raw_output`` is not a mapping.
    """
    if not isinstance(raw_output, Mapping):
        raise TypeError(f"Expected mapping for raw_output, got {type(raw_output).__name__}")

    warnings: list[str] = []

    raw_summary = raw_output.get("summary")
    if isinstance(raw_summary, str) and raw_summary.strip():
        summary = raw_summary.strip()
    else:
        summary = "No plain-English summary provided by the model."
        warnings.append("Missing or empty 'summary'; used fallback text.")

    severity = _normalize_severity(raw_output.get("severity"), warnings)
    likely_fp = _normalize_bool(raw_output.get("likely_false_positive", False), warnings)

    raw_fp_reason = raw_output.get("fp_reason")
    fp_reason = raw_fp_reason.strip() if isinstance(raw_fp_reason, str) else ""
    if likely_fp and not fp_reason:
        fp_reason = "Model marked alert as likely false positive without an explicit reason."
        warnings.append("Missing 'fp_reason' while likely_false_positive=True.")

    next_steps = _normalize_string_list(
        raw_output.get("next_steps"),
        field_name="next_steps",
        warnings=warnings,
        uppercase=False,
    )
    if not next_steps:
        next_steps = ["Verify alert context and raw logs with the affected host owner."]
        warnings.append("Missing or empty 'next_steps'; used default Tier-1 guidance.")

    raw_techniques = _normalize_string_list(
        raw_output.get("techniques"),
        field_name="techniques",
        warnings=warnings,
        uppercase=True,
    )

    if isinstance(mitre_catalog, Mapping):
        valid_ids = {key.strip().upper() for key in mitre_catalog.keys()}
        tech_map: Mapping[str, MitreTechnique] | None = {
            key.strip().upper(): val for key, val in mitre_catalog.items()
        }
    else:
        valid_ids = {item.strip().upper() for item in mitre_catalog}
        tech_map = None

    cand_set = (
        {cid.strip().upper() for cid in candidate_ids if cid}
        if candidate_ids is not None
        else None
    )

    valid_techniques: list[str] = []
    technique_details: list[dict[str, Any]] = []
    hallucinated_ids: list[str] = []
    out_of_candidates_ids: list[str] = []

    for tech_id in raw_techniques:
        if tech_id not in valid_ids:
            hallucinated_ids.append(tech_id)
            warnings.append(f"Removed hallucinated MITRE technique ID: {tech_id}")
            continue

        if cand_set is not None and tech_id not in cand_set:
            out_of_candidates_ids.append(tech_id)

        valid_techniques.append(tech_id)
        if tech_map is not None and tech_id in tech_map:
            tech_obj = tech_map[tech_id]
            technique_details.append(
                {
                    "id": tech_obj.technique_id,
                    "name": tech_obj.name,
                    "tactics": list(tech_obj.tactics),
                }
            )
        else:
            technique_details.append({"id": tech_id, "name": tech_id, "tactics": []})

    return ValidatedTriage(
        summary=summary,
        techniques=valid_techniques,
        technique_details=technique_details,
        hallucinated_ids=hallucinated_ids,
        out_of_candidates_ids=out_of_candidates_ids,
        raw_techniques=raw_techniques,
        severity=severity,
        likely_false_positive=likely_fp,
        fp_reason=fp_reason,
        next_steps=next_steps,
        validation_warnings=warnings,
    )
