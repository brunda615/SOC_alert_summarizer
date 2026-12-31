"""Parser for normalizing Wazuh-style SIEM JSON alerts."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_PLACEHOLDER_VALUES = {"", "-", "none", "null", "n/a", "unknown"}


@dataclass(slots=True)
class NormalizedAlert:
    """Normalized representation of a Wazuh SIEM alert.

    Attributes:
        alert_id: Unique alert identifier.
        timestamp: Alert timestamp string (ISO-8601 when available).
        rule_id: Wazuh rule identifier.
        rule_level: Wazuh rule severity level (typically 0-15).
        rule_description: Human-readable rule description.
        host: Affected host or agent name.
        src_ip: Source IP address associated with the alert, if present.
        user: Username associated with the alert, if present.
        full_log: Raw log payload or fallback message text.
        rule_mitre_ids: Any MITRE ATT&CK technique IDs supplied by the rule.
        raw_alert: Original unnormalized JSON dictionary.
    """

    alert_id: str
    timestamp: str
    rule_id: str
    rule_level: int
    rule_description: str
    host: str
    src_ip: str
    user: str
    full_log: str
    rule_mitre_ids: list[str] = field(default_factory=list)
    raw_alert: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert normalized alert fields to a JSON-serializable dictionary."""
        return asdict(self)


def _clean_str(value: Any) -> str:
    """Return a trimmed string or empty string for missing/placeholder values."""
    if value is None:
        return ""
    text = str(value).strip()
    if text.lower() in _PLACEHOLDER_VALUES:
        return ""
    return text


def _safe_int(value: Any, default: int = 0) -> int:
    """Safely convert numeric values to int without raising."""
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _nested_get(mapping: Any, *keys: str) -> Any:
    """Safely traverse nested dicts without raising on missing or non-dict values."""
    current = mapping
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _first_non_empty(candidates: list[Any]) -> str:
    """Return the first meaningful string value from candidate fields."""
    for candidate in candidates:
        if isinstance(candidate, dict):
            continue
        cleaned = _clean_str(candidate)
        if cleaned:
            return cleaned
    return ""


def _extract_mitre_ids(rule: dict[str, Any]) -> list[str]:
    """Extract and deduplicate rule-provided MITRE ATT&CK IDs."""
    raw_ids = _nested_get(rule, "mitre", "id")
    if raw_ids is None:
        return []
    if isinstance(raw_ids, str):
        items = [raw_ids]
    elif isinstance(raw_ids, list):
        items = [str(item) for item in raw_ids if item is not None]
    else:
        return []

    seen: set[str] = set()
    normalized: list[str] = []
    for item in items:
        tech_id = item.strip().upper()
        if tech_id and tech_id not in seen:
            seen.add(tech_id)
            normalized.append(tech_id)
    return normalized


def _fallback_alert_id(raw: dict[str, Any], index: int | None) -> str:
    """Generate a deterministic alert ID when the raw alert omits `id`."""
    try:
        canonical = json.dumps(raw, sort_keys=True, default=str)
    except TypeError:
        canonical = str(raw)
    digest = hashlib.sha1(canonical.encode("utf-8")).hexdigest()[:10]
    if index is not None:
        return f"alert-{index:04d}-{digest[:6]}"
    return f"alert-{digest}"


def parse_timestamp(ts: str) -> datetime | None:
    """Parse common Wazuh/ISO-8601 timestamps into timezone-aware UTC datetimes.

    Args:
        ts: Timestamp string (e.g. ``2026-11-30T10:15:00.000+0000`` or ``...Z``).

    Returns:
        UTC-normalized ``datetime`` if valid, otherwise ``None``.
    """
    cleaned = _clean_str(ts)
    if not cleaned:
        return None

    normalized = cleaned
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    # Handle compact offsets like +0000 or -0530
    if len(normalized) >= 5 and normalized[-5] in {"+", "-"} and normalized[-4:].isdigit():
        normalized = normalized[:-2] + ":" + normalized[-2:]

    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
            try:
                dt = datetime.strptime(cleaned, fmt)
                break
            except ValueError:
                continue
        else:
            # Syslog timestamps omit the year; supply current UTC year to avoid Python 3.14+ deprecation warning.
            year = datetime.now(timezone.utc).year
            try:
                dt = datetime.strptime(f"{year} {cleaned}", "%Y %b %d %H:%M:%S")
            except ValueError:
                return None

    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_alert(raw: dict[str, Any], index: int | None = None) -> NormalizedAlert:
    """Normalize a single raw Wazuh-style JSON alert dictionary.

    Args:
        raw: Raw Wazuh alert dictionary.
        index: Optional positional index used when synthesizing missing IDs.

    Returns:
        A ``NormalizedAlert`` instance with safe defaults for missing fields.

    Raises:
        TypeError: If ``raw`` is not a dictionary.
    """
    if not isinstance(raw, dict):
        raise TypeError(f"Expected alert dict, got {type(raw).__name__}")

    rule = raw.get("rule")
    if not isinstance(rule, dict):
        rule = {}

    agent = raw.get("agent")
    if not isinstance(agent, dict):
        agent = {}

    manager = raw.get("manager")
    if not isinstance(manager, dict):
        manager = {}

    data = raw.get("data")
    if not isinstance(data, dict):
        data = {}

    win_eventdata = _nested_get(data, "win", "eventdata")
    if not isinstance(win_eventdata, dict):
        win_eventdata = {}

    win_system = _nested_get(data, "win", "system")
    if not isinstance(win_system, dict):
        win_system = {}

    alert_id = _first_non_empty([raw.get("id"), raw.get("alert_id")])
    if not alert_id:
        alert_id = _fallback_alert_id(raw, index)

    timestamp = _first_non_empty(
        [raw.get("timestamp"), raw.get("@timestamp"), win_system.get("systemTime")]
    )

    rule_id = _first_non_empty([rule.get("id"), raw.get("rule_id")])
    rule_level = _safe_int(rule.get("level", raw.get("rule_level")), default=0)
    rule_description = _first_non_empty(
        [rule.get("description"), raw.get("rule_description"), win_system.get("message")]
    )

    host_field = raw.get("host")
    host_from_dict = (
        _first_non_empty([host_field.get("name"), host_field.get("hostname")])
        if isinstance(host_field, dict)
        else host_field
    )
    host = _first_non_empty(
        [
            agent.get("name"),
            host_from_dict,
            win_system.get("computer"),
            agent.get("ip"),
            manager.get("name"),
        ]
    )

    src_ip = _first_non_empty(
        [
            data.get("srcip"),
            data.get("src_ip"),
            data.get("source_ip"),
            win_eventdata.get("ipAddress"),
            win_eventdata.get("sourceAddress"),
            raw.get("src_ip"),
            raw.get("srcip"),
        ]
    )

    user = _first_non_empty(
        [
            data.get("dstuser"),
            data.get("srcuser"),
            data.get("user"),
            win_eventdata.get("targetUserName"),
            win_eventdata.get("subjectUserName"),
            raw.get("user"),
        ]
    )

    full_log = _first_non_empty(
        [
            raw.get("full_log"),
            raw.get("message"),
            win_system.get("message"),
            win_eventdata.get("commandLine"),
            data.get("command"),
            data.get("url"),
        ]
    )
    if not full_log and data:
        full_log = json.dumps(data, sort_keys=True, default=str)

    return NormalizedAlert(
        alert_id=alert_id,
        timestamp=timestamp,
        rule_id=rule_id,
        rule_level=rule_level,
        rule_description=rule_description,
        host=host,
        src_ip=src_ip,
        user=user,
        full_log=full_log,
        rule_mitre_ids=_extract_mitre_ids(rule),
        raw_alert=raw,
    )


def _looks_like_file_path(value: str) -> bool:
    """Return True when a string looks like a local filesystem path rather than JSON."""
    stripped = value.strip()
    if not stripped or len(stripped) > 512 or "\n" in stripped:
        return False
    return not stripped.startswith(("{", "["))


def parse_alerts(
    source: str | Path | dict[str, Any] | list[dict[str, Any]],
) -> list[NormalizedAlert]:
    """Parse single alert JSON, JSON array, or JSONL input into normalized alerts.

    Args:
        source: Path to a JSON/JSONL file, raw JSON/JSONL text, a single dict,
            or a list of alert dicts.

    Returns:
        List of ``NormalizedAlert`` objects.

    Raises:
        FileNotFoundError: If ``source`` is a ``Path`` that does not exist.
        ValueError: If input is empty or contains invalid JSON.
    """
    if isinstance(source, dict):
        return [parse_alert(source, index=0)]

    if isinstance(source, list):
        return [parse_alert(item, index=idx) for idx, item in enumerate(source)]

    if isinstance(source, Path):
        if not source.exists():
            raise FileNotFoundError(f"Alert file not found: {source}")
        text = source.read_text(encoding="utf-8")
    elif isinstance(source, str):
        if _looks_like_file_path(source):
            candidate = Path(source.strip())
            if candidate.exists() and candidate.is_file():
                text = candidate.read_text(encoding="utf-8")
            else:
                text = source
        else:
            text = source
    else:
        raise TypeError(f"Unsupported alert source type: {type(source).__name__}")

    cleaned = text.lstrip("\ufeff").strip()
    if not cleaned:
        raise ValueError("Alert input is empty.")

    try:
        decoded = json.loads(cleaned)
    except json.JSONDecodeError:
        decoded = None

    if decoded is not None:
        if isinstance(decoded, dict):
            return [parse_alert(decoded, index=0)]
        if isinstance(decoded, list):
            if not decoded:
                raise ValueError("Alert JSON list is empty.")
            return [parse_alert(item, index=idx) for idx, item in enumerate(decoded)]
        raise ValueError(f"Expected JSON object or list, got {type(decoded).__name__}")

    # Fallback: parse as JSON Lines (JSONL)
    alerts: list[NormalizedAlert] = []
    for line_no, raw_line in enumerate(cleaned.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid JSON on line {line_no}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"Line {line_no} is not a JSON object.")
        alerts.append(parse_alert(obj, index=len(alerts)))

    if not alerts:
        raise ValueError("No valid alert records found in input.")
    return alerts


def alert_to_text(alert: NormalizedAlert) -> str:
    """Format a normalized alert as a compact text block for retrieval and prompting."""
    mitre_str = ", ".join(alert.rule_mitre_ids) if alert.rule_mitre_ids else "None"
    parts = [
        f"Alert ID: {alert.alert_id}",
        f"Timestamp: {alert.timestamp or 'N/A'}",
        f"Rule ID: {alert.rule_id or 'N/A'} (Level {alert.rule_level})",
        f"Rule Description: {alert.rule_description or 'N/A'}",
        f"Host: {alert.host or 'N/A'}",
        f"Source IP: {alert.src_ip or 'N/A'}",
        f"User: {alert.user or 'N/A'}",
        f"Rule MITRE Hints: {mitre_str}",
        f"Full Log: {alert.full_log or 'N/A'}",
    ]
    return "\n".join(parts)
