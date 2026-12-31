"""CSV-backed analyst feedback store and model-agreement metrics."""

from __future__ import annotations

import csv
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import config

FEEDBACK_COLUMNS: tuple[str, ...] = (
    "timestamp",
    "alert_id",
    "model_output",
    "feedback_type",
    "comment",
)


@dataclass(slots=True)
class FeedbackSummary:
    """Aggregated analyst feedback counts and model-agreement rate.

    Attributes:
        total_count: Total recorded feedback entries.
        counts_by_type: Dictionary mapping each feedback type to its count.
        agreement_rate: Percentage (0-100) of entries marked ``Correct``.
    """

    total_count: int
    counts_by_type: dict[str, int]
    agreement_rate: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize summary to a dictionary."""
        return asdict(self)


def append_feedback(
    alert_id: str,
    model_output: dict[str, Any] | str,
    feedback_type: str,
    comment: str = "",
    feedback_path: Path = config.FEEDBACK_PATH,
    timestamp: str | None = None,
) -> dict[str, str]:
    """Append an analyst feedback record to ``data/feedback.csv``.

    Args:
        alert_id: Identifier of the triaged alert.
        model_output: Validated model triage output (dict or JSON string).
        feedback_type: One of ``config.FEEDBACK_TYPES``.
        comment: Optional free-text analyst note.
        feedback_path: Destination CSV path.
        timestamp: Optional ISO-8601 UTC timestamp override.

    Returns:
        The written row dictionary.

    Raises:
        ValueError: If ``feedback_type`` is not one of ``config.FEEDBACK_TYPES``.
    """
    cleaned_type = feedback_type.strip()
    if cleaned_type not in config.FEEDBACK_TYPES:
        raise ValueError(
            f"Unsupported feedback_type '{feedback_type}'. Expected one of {config.FEEDBACK_TYPES}."
        )

    feedback_path = Path(feedback_path)
    feedback_path.parent.mkdir(parents=True, exist_ok=True)
    file_exists = feedback_path.exists() and feedback_path.stat().st_size > 0

    serialized_output = (
        model_output
        if isinstance(model_output, str)
        else json.dumps(model_output, sort_keys=True, default=str)
    )
    row = {
        "timestamp": timestamp or datetime.now(timezone.utc).isoformat(),
        "alert_id": str(alert_id).strip(),
        "model_output": serialized_output,
        "feedback_type": cleaned_type,
        "comment": str(comment or "").strip(),
    }

    with feedback_path.open("a", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(FEEDBACK_COLUMNS))
        if not file_exists:
            writer.writeheader()
        writer.writerow(row)

    return row


def load_feedback(feedback_path: Path = config.FEEDBACK_PATH) -> list[dict[str, str]]:
    """Load all recorded analyst feedback rows from CSV."""
    feedback_path = Path(feedback_path)
    if not feedback_path.exists():
        return []
    with feedback_path.open("r", newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        return [dict(row) for row in reader]


def summarize_feedback(feedback_path: Path = config.FEEDBACK_PATH) -> FeedbackSummary:
    """Compute counts per feedback category and overall analyst-model agreement rate."""
    rows = load_feedback(feedback_path=feedback_path)
    counts = {ftype: 0 for ftype in config.FEEDBACK_TYPES}
    for row in rows:
        ftype = str(row.get("feedback_type") or "").strip()
        if ftype in counts:
            counts[ftype] += 1
        elif ftype:
            counts[ftype] = counts.get(ftype, 0) + 1

    total = len(rows)
    correct = counts.get("Correct", 0)
    agreement_rate = round((correct / total) * 100.0, 2) if total > 0 else 0.0
    return FeedbackSummary(
        total_count=total,
        counts_by_type=counts,
        agreement_rate=agreement_rate,
    )


def append_feedback_sqlite(
    alert_id: str,
    model_output: dict[str, Any] | str,
    feedback_type: str,
    comment: str = "",
    db_path: Path = config.DB_PATH,
    timestamp: str | None = None,
) -> dict[str, str]:
    """Append an analyst feedback record to SQLite (preserving CSV API above)."""
    from storage.db import append_feedback_db

    return append_feedback_db(
        alert_id=alert_id,
        model_output=model_output,
        feedback_type=feedback_type,
        comment=comment,
        db_path=db_path,
        timestamp=timestamp,
    )


def load_feedback_sqlite(db_path: Path = config.DB_PATH) -> list[dict[str, str]]:
    """Load all recorded analyst feedback rows from SQLite."""
    from storage.db import load_feedback_db

    return load_feedback_db(db_path=db_path)


def summarize_feedback_sqlite(db_path: Path = config.DB_PATH) -> FeedbackSummary:
    """Compute feedback counts and analyst-model agreement rate from SQLite."""
    from storage.db import summarize_feedback_db

    raw = summarize_feedback_db(db_path=db_path)
    return FeedbackSummary(
        total_count=int(raw["total_count"]),
        counts_by_type=dict(raw["counts_by_type"]),
        agreement_rate=float(raw["agreement_rate"]),
    )
