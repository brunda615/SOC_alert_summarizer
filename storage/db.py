"""SQLite persistence layer for alerts, triage results, cases, notes, history, and feedback."""

from __future__ import annotations

import csv
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import config
from ingestion.parser import NormalizedAlert


def _utc_now() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def get_connection(db_path: Path = config.DB_PATH) -> sqlite3.Connection:
    """Open a SQLite connection configured with row dicts and foreign keys."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def init_db(db_path: Path = config.DB_PATH) -> Path:
    """Create all required tables and indexes if they do not already exist."""
    status_sql = ", ".join(f"'{s}'" for s in config.CASE_STATUSES)
    with get_connection(db_path) as conn:
        conn.executescript(
            f"""
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL DEFAULT '',
                rule_id TEXT NOT NULL DEFAULT '',
                rule_level INTEGER NOT NULL DEFAULT 0,
                rule_description TEXT NOT NULL DEFAULT '',
                host TEXT NOT NULL DEFAULT '',
                src_ip TEXT NOT NULL DEFAULT '',
                user TEXT NOT NULL DEFAULT '',
                full_log TEXT NOT NULL DEFAULT '',
                rule_mitre_ids_json TEXT NOT NULL DEFAULT '[]',
                raw_alert_json TEXT NOT NULL DEFAULT '{{}}',
                source TEXT NOT NULL DEFAULT 'manual',
                ingested_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS triage_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT NOT NULL,
                summary TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL DEFAULT 'Medium',
                likely_false_positive INTEGER NOT NULL DEFAULT 0,
                fp_reason TEXT NOT NULL DEFAULT '',
                techniques_json TEXT NOT NULL DEFAULT '[]',
                technique_details_json TEXT NOT NULL DEFAULT '[]',
                hallucinated_ids_json TEXT NOT NULL DEFAULT '[]',
                out_of_candidates_ids_json TEXT NOT NULL DEFAULT '[]',
                next_steps_json TEXT NOT NULL DEFAULT '[]',
                candidates_json TEXT NOT NULL DEFAULT '[]',
                validation_warnings_json TEXT NOT NULL DEFAULT '[]',
                priority_score REAL NOT NULL DEFAULT 0.0,
                priority_breakdown_json TEXT NOT NULL DEFAULT '{{}}',
                confidence_score REAL NOT NULL DEFAULT 0.0,
                confidence_breakdown_json TEXT NOT NULL DEFAULT '{{}}',
                needs_human_review INTEGER NOT NULL DEFAULT 0,
                confidence_reasons_json TEXT NOT NULL DEFAULT '[]',
                iocs_json TEXT NOT NULL DEFAULT '{{}}',
                watchlist_hits_json TEXT NOT NULL DEFAULT '[]',
                injection_flagged INTEGER NOT NULL DEFAULT 0,
                injection_patterns_json TEXT NOT NULL DEFAULT '[]',
                model TEXT NOT NULL DEFAULT '',
                retrieval_method TEXT NOT NULL DEFAULT '',
                retried INTEGER NOT NULL DEFAULT 0,
                latency_seconds REAL NOT NULL DEFAULT 0.0,
                created_at TEXT NOT NULL,
                FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_triage_alert_id ON triage_results(alert_id, id DESC);

            CREATE TABLE IF NOT EXISTS cases (
                alert_id TEXT PRIMARY KEY,
                status TEXT NOT NULL DEFAULT 'New' CHECK(status IN ({status_sql})),
                updated_at TEXT NOT NULL,
                FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS case_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT NOT NULL,
                author TEXT NOT NULL DEFAULT 'Tier-1 Analyst',
                note TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_case_notes_alert ON case_notes(alert_id, id DESC);

            CREATE TABLE IF NOT EXISTS case_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                old_value TEXT NOT NULL DEFAULT '',
                new_value TEXT NOT NULL DEFAULT '',
                details TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                FOREIGN KEY (alert_id) REFERENCES alerts(alert_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_case_history_alert ON case_history(alert_id, id ASC);

            CREATE TABLE IF NOT EXISTS feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                alert_id TEXT NOT NULL,
                model_output TEXT NOT NULL,
                feedback_type TEXT NOT NULL,
                comment TEXT NOT NULL DEFAULT '',
                UNIQUE(timestamp, alert_id, feedback_type, comment)
            );

            CREATE TABLE IF NOT EXISTS migrations (
                key TEXT PRIMARY KEY,
                applied_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS watchlist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ioc_type TEXT NOT NULL,
                value TEXT NOT NULL,
                label TEXT NOT NULL DEFAULT 'Watchlisted',
                reason TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                UNIQUE(ioc_type, value)
            );

            CREATE TABLE IF NOT EXISTS suppression_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                rule_id TEXT NOT NULL DEFAULT '',
                host TEXT NOT NULL DEFAULT '',
                src_ip TEXT NOT NULL DEFAULT '',
                user TEXT NOT NULL DEFAULT '',
                reason TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            """
        )
    return Path(db_path)


def _json_dumps(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


def _json_loads(raw: str | None, fallback: Any) -> Any:
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return fallback


def upsert_alert(
    alert: NormalizedAlert,
    source: str = "manual",
    db_path: Path = config.DB_PATH,
) -> bool:
    """Insert or update a normalized alert and ensure it has a case record.

    Returns:
        True if the alert was newly inserted, False if it already existed.
    """
    init_db(db_path)
    now = _utc_now()
    with get_connection(db_path) as conn:
        existing = conn.execute(
            "SELECT 1 FROM alerts WHERE alert_id = ?",
            (alert.alert_id,),
        ).fetchone()
        is_new = existing is None

        conn.execute(
            """
            INSERT INTO alerts (
                alert_id, timestamp, rule_id, rule_level, rule_description,
                host, src_ip, user, full_log, rule_mitre_ids_json,
                raw_alert_json, source, ingested_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(alert_id) DO UPDATE SET
                timestamp = excluded.timestamp,
                rule_id = excluded.rule_id,
                rule_level = excluded.rule_level,
                rule_description = excluded.rule_description,
                host = excluded.host,
                src_ip = excluded.src_ip,
                user = excluded.user,
                full_log = excluded.full_log,
                rule_mitre_ids_json = excluded.rule_mitre_ids_json,
                raw_alert_json = excluded.raw_alert_json,
                source = excluded.source
            """,
            (
                alert.alert_id,
                alert.timestamp,
                alert.rule_id,
                int(alert.rule_level),
                alert.rule_description,
                alert.host,
                alert.src_ip,
                alert.user,
                alert.full_log,
                _json_dumps(list(alert.rule_mitre_ids)),
                _json_dumps(alert.raw_alert),
                source,
                now,
            ),
        )
        conn.execute(
            """
            INSERT OR IGNORE INTO cases (alert_id, status, updated_at)
            VALUES (?, 'New', ?)
            """,
            (alert.alert_id, now),
        )
        if is_new:
            conn.execute(
                """
                INSERT INTO case_history (alert_id, event_type, old_value, new_value, details, created_at)
                VALUES (?, 'ingested', '', 'New', ?, ?)
                """,
                (alert.alert_id, f"Alert ingested via {source}.", now),
            )
    return is_new


def save_triage_result(
    triaged: Any,
    source: str = "manual",
    db_path: Path = config.DB_PATH,
) -> int:
    """Persist a ``TriagedAlert`` (and its underlying alert/case) to SQLite.

    Returns:
        The newly created ``triage_results.id`` primary key.
    """
    init_db(db_path)
    alert: NormalizedAlert = triaged.alert
    upsert_alert(alert, source=source, db_path=db_path)

    flat = triaged.to_flat_dict()
    val = triaged.validation
    conf = triaged.confidence
    now = _utc_now()

    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO triage_results (
                alert_id, summary, severity, likely_false_positive, fp_reason,
                techniques_json, technique_details_json, hallucinated_ids_json,
                out_of_candidates_ids_json, next_steps_json, candidates_json,
                validation_warnings_json, priority_score, priority_breakdown_json,
                confidence_score, confidence_breakdown_json, needs_human_review,
                confidence_reasons_json, iocs_json, watchlist_hits_json,
                injection_flagged, injection_patterns_json, model, retrieval_method,
                retried, latency_seconds, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert.alert_id,
                val.summary,
                val.severity,
                int(bool(val.likely_false_positive)),
                val.fp_reason,
                _json_dumps(list(val.techniques)),
                _json_dumps(list(val.technique_details)),
                _json_dumps(list(val.hallucinated_ids)),
                _json_dumps(list(val.out_of_candidates_ids)),
                _json_dumps(list(val.next_steps)),
                _json_dumps(flat.get("candidates", [])),
                _json_dumps(list(val.validation_warnings)),
                float(triaged.priority_score),
                _json_dumps(flat.get("priority_breakdown", {})),
                float(conf.score),
                _json_dumps(flat.get("confidence_breakdown", {})),
                int(bool(conf.needs_human_review)),
                _json_dumps(list(conf.reasons)),
                _json_dumps(flat.get("iocs", {})),
                _json_dumps(flat.get("watchlist_hits", [])),
                int(bool(flat.get("injection_flagged", False))),
                _json_dumps(flat.get("injection_patterns", [])),
                triaged.model,
                triaged.retrieval_method,
                int(bool(triaged.retried)),
                float(triaged.latency_seconds),
                now,
            ),
        )
        triage_id = int(cursor.lastrowid)
        conn.execute(
            """
            INSERT INTO case_history (alert_id, event_type, old_value, new_value, details, created_at)
            VALUES (?, 'triaged', '', ?, ?, ?)
            """,
            (
                alert.alert_id,
                val.severity,
                (
                    f"Triaged with {triaged.model} ({triaged.retrieval_method}): "
                    f"priority={triaged.priority_score:.1f}, confidence={conf.score:.1f}."
                ),
                now,
            ),
        )
    return triage_id


def _row_to_record(row: sqlite3.Row) -> dict[str, Any]:
    """Convert a joined alert + triage + case SQLite row into a flat record dict."""
    return {
        "alert_id": row["alert_id"],
        "timestamp": row["timestamp"],
        "rule_id": row["rule_id"],
        "rule_level": int(row["rule_level"]),
        "rule_description": row["rule_description"],
        "host": row["host"],
        "src_ip": row["src_ip"],
        "user": row["user"],
        "full_log": row["full_log"],
        "rule_mitre_ids": _json_loads(row["rule_mitre_ids_json"], []),
        "source": row["source"],
        "triage_id": row["triage_id"],
        "summary": row["summary"],
        "severity": row["severity"],
        "likely_false_positive": bool(row["likely_false_positive"]),
        "fp_reason": row["fp_reason"],
        "techniques": _json_loads(row["techniques_json"], []),
        "technique_details": _json_loads(row["technique_details_json"], []),
        "hallucinated_ids": _json_loads(row["hallucinated_ids_json"], []),
        "out_of_candidates_ids": _json_loads(row["out_of_candidates_ids_json"], []),
        "next_steps": _json_loads(row["next_steps_json"], []),
        "candidates": _json_loads(row["candidates_json"], []),
        "validation_warnings": _json_loads(row["validation_warnings_json"], []),
        "priority_score": float(row["priority_score"]),
        "priority_breakdown": _json_loads(row["priority_breakdown_json"], {}),
        "confidence_score": float(row["confidence_score"]),
        "confidence_breakdown": _json_loads(row["confidence_breakdown_json"], {}),
        "needs_human_review": bool(row["needs_human_review"]),
        "confidence_reasons": _json_loads(row["confidence_reasons_json"], []),
        "iocs": _json_loads(row["iocs_json"], {}),
        "watchlist_hits": _json_loads(row["watchlist_hits_json"], []),
        "injection_flagged": bool(row["injection_flagged"]),
        "injection_patterns": _json_loads(row["injection_patterns_json"], []),
        "model": row["model"],
        "retrieval_method": row["retrieval_method"],
        "retried": bool(row["retried"]),
        "latency_seconds": float(row["latency_seconds"]),
        "triaged_at": row["triaged_at"],
        "case_status": row["case_status"],
        "case_updated_at": row["case_updated_at"],
        "note_count": int(row["note_count"]),
        "latest_feedback": row["latest_feedback"] or "",
    }


def load_latest_triaged_records(
    db_path: Path = config.DB_PATH,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    """Load the latest triage result per alert, ordered by priority score descending."""
    init_db(db_path)
    sql = """
        SELECT
            a.alert_id, a.timestamp, a.rule_id, a.rule_level, a.rule_description,
            a.host, a.src_ip, a.user, a.full_log, a.rule_mitre_ids_json, a.source,
            t.id AS triage_id, t.summary, t.severity, t.likely_false_positive,
            t.fp_reason, t.techniques_json, t.technique_details_json,
            t.hallucinated_ids_json, t.out_of_candidates_ids_json, t.next_steps_json,
            t.candidates_json, t.validation_warnings_json,
            t.priority_score, t.priority_breakdown_json,
            t.confidence_score, t.confidence_breakdown_json,
            t.needs_human_review, t.confidence_reasons_json,
            t.iocs_json, t.watchlist_hits_json,
            t.injection_flagged, t.injection_patterns_json,
            t.model, t.retrieval_method, t.retried, t.latency_seconds,
            t.created_at AS triaged_at,
            COALESCE(c.status, 'New') AS case_status,
            COALESCE(c.updated_at, a.ingested_at) AS case_updated_at,
            (SELECT COUNT(*) FROM case_notes n WHERE n.alert_id = a.alert_id) AS note_count,
            (
                SELECT f.feedback_type FROM feedback f
                WHERE f.alert_id = a.alert_id
                ORDER BY f.id DESC LIMIT 1
            ) AS latest_feedback
        FROM alerts a
        JOIN triage_results t ON t.id = (
            SELECT MAX(t2.id) FROM triage_results t2 WHERE t2.alert_id = a.alert_id
        )
        LEFT JOIN cases c ON c.alert_id = a.alert_id
        ORDER BY t.priority_score DESC, a.rule_level DESC, a.timestamp DESC
    """
    params: tuple[Any, ...] = ()
    if limit is not None and limit > 0:
        sql += " LIMIT ?"
        params = (int(limit),)

    with get_connection(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [_row_to_record(row) for row in rows]


def get_alert_detail(
    alert_id: str,
    db_path: Path = config.DB_PATH,
) -> dict[str, Any] | None:
    """Return full alert record, notes, and change history for one ``alert_id``."""
    init_db(db_path)
    records = load_latest_triaged_records(db_path=db_path)
    matched = next((rec for rec in records if rec["alert_id"] == alert_id), None)
    if matched is None:
        return None
    matched["notes"] = list_case_notes(alert_id, db_path=db_path)
    matched["history"] = list_case_history(alert_id, db_path=db_path)
    return matched


def update_case_status(
    alert_id: str,
    new_status: str,
    details: str = "",
    db_path: Path = config.DB_PATH,
) -> bool:
    """Update a case's workflow status and record the transition in ``case_history``.

    Returns:
        True if status changed, False if unchanged.
    """
    cleaned = new_status.strip()
    if cleaned not in config.CASE_STATUSES:
        raise ValueError(
            f"Unsupported case status '{new_status}'. Expected one of {config.CASE_STATUSES}."
        )
    init_db(db_path)
    now = _utc_now()
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT status FROM cases WHERE alert_id = ?",
            (alert_id,),
        ).fetchone()
        if row is None:
            exists = conn.execute(
                "SELECT 1 FROM alerts WHERE alert_id = ?",
                (alert_id,),
            ).fetchone()
            if exists is None:
                raise KeyError(f"Alert '{alert_id}' not found in database.")
            old_status = "New"
            conn.execute(
                "INSERT INTO cases (alert_id, status, updated_at) VALUES (?, ?, ?)",
                (alert_id, cleaned, now),
            )
        else:
            old_status = str(row["status"])
            if old_status == cleaned:
                return False
            conn.execute(
                "UPDATE cases SET status = ?, updated_at = ? WHERE alert_id = ?",
                (cleaned, now, alert_id),
            )

        conn.execute(
            """
            INSERT INTO case_history (alert_id, event_type, old_value, new_value, details, created_at)
            VALUES (?, 'status_change', ?, ?, ?, ?)
            """,
            (
                alert_id,
                old_status,
                cleaned,
                details.strip() or f"Case status changed from {old_status} to {cleaned}.",
                now,
            ),
        )
    return True


def add_case_note(
    alert_id: str,
    note: str,
    author: str = "Tier-1 Analyst",
    db_path: Path = config.DB_PATH,
) -> dict[str, Any]:
    """Attach an analyst note to a case and record it in ``case_history``."""
    cleaned_note = note.strip()
    if not cleaned_note:
        raise ValueError("Analyst note cannot be empty.")
    init_db(db_path)
    now = _utc_now()
    with get_connection(db_path) as conn:
        exists = conn.execute(
            "SELECT 1 FROM alerts WHERE alert_id = ?",
            (alert_id,),
        ).fetchone()
        if exists is None:
            raise KeyError(f"Alert '{alert_id}' not found in database.")

        cursor = conn.execute(
            """
            INSERT INTO case_notes (alert_id, author, note, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (alert_id, author.strip() or "Tier-1 Analyst", cleaned_note, now),
        )
        note_id = int(cursor.lastrowid)
        conn.execute(
            "UPDATE cases SET updated_at = ? WHERE alert_id = ?",
            (now, alert_id),
        )
        snippet = cleaned_note[:120] + ("..." if len(cleaned_note) > 120 else "")
        conn.execute(
            """
            INSERT INTO case_history (alert_id, event_type, old_value, new_value, details, created_at)
            VALUES (?, 'note_added', '', ?, ?, ?)
            """,
            (alert_id, author.strip() or "Tier-1 Analyst", f"Note added: {snippet}", now),
        )
    return {
        "id": note_id,
        "alert_id": alert_id,
        "author": author.strip() or "Tier-1 Analyst",
        "note": cleaned_note,
        "created_at": now,
    }


def list_case_notes(
    alert_id: str,
    db_path: Path = config.DB_PATH,
) -> list[dict[str, Any]]:
    """Return all analyst notes for an alert ordered newest first."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, alert_id, author, note, created_at
            FROM case_notes
            WHERE alert_id = ?
            ORDER BY id DESC
            """,
            (alert_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def list_case_history(
    alert_id: str,
    db_path: Path = config.DB_PATH,
) -> list[dict[str, Any]]:
    """Return chronological audit trail entries for a case."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, alert_id, event_type, old_value, new_value, details, created_at
            FROM case_history
            WHERE alert_id = ?
            ORDER BY id ASC
            """,
            (alert_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def append_feedback_db(
    alert_id: str,
    model_output: dict[str, Any] | str,
    feedback_type: str,
    comment: str = "",
    db_path: Path = config.DB_PATH,
    timestamp: str | None = None,
) -> dict[str, str]:
    """Append an analyst feedback entry into SQLite and record it in case history."""
    cleaned_type = feedback_type.strip()
    if cleaned_type not in config.FEEDBACK_TYPES:
        raise ValueError(
            f"Unsupported feedback_type '{feedback_type}'. Expected one of {config.FEEDBACK_TYPES}."
        )

    init_db(db_path)
    ts = timestamp or _utc_now()
    serialized_output = (
        model_output
        if isinstance(model_output, str)
        else json.dumps(model_output, sort_keys=True, default=str)
    )
    cleaned_alert_id = str(alert_id).strip()
    cleaned_comment = str(comment or "").strip()

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT OR IGNORE INTO feedback (timestamp, alert_id, model_output, feedback_type, comment)
            VALUES (?, ?, ?, ?, ?)
            """,
            (ts, cleaned_alert_id, serialized_output, cleaned_type, cleaned_comment),
        )
        # Only log to case_history if the alert exists in SQLite (feedback may also be imported from old CSV).
        exists = conn.execute(
            "SELECT 1 FROM alerts WHERE alert_id = ?",
            (cleaned_alert_id,),
        ).fetchone()
        if exists is not None:
            conn.execute(
                """
                INSERT INTO case_history (alert_id, event_type, old_value, new_value, details, created_at)
                VALUES (?, 'feedback_added', '', ?, ?, ?)
                """,
                (
                    cleaned_alert_id,
                    cleaned_type,
                    f"Analyst feedback: {cleaned_type}"
                    + (f" — {cleaned_comment}" if cleaned_comment else ""),
                    ts,
                ),
            )

    return {
        "timestamp": ts,
        "alert_id": cleaned_alert_id,
        "model_output": serialized_output,
        "feedback_type": cleaned_type,
        "comment": cleaned_comment,
    }


def load_feedback_db(db_path: Path = config.DB_PATH) -> list[dict[str, str]]:
    """Load all feedback rows from SQLite in insertion order."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT timestamp, alert_id, model_output, feedback_type, comment FROM feedback ORDER BY id ASC"
        ).fetchall()
    return [dict(row) for row in rows]


def summarize_feedback_db(db_path: Path = config.DB_PATH) -> dict[str, Any]:
    """Compute feedback counts and analyst-model agreement rate from SQLite."""
    rows = load_feedback_db(db_path=db_path)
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
    return {
        "total_count": total,
        "counts_by_type": counts,
        "agreement_rate": agreement_rate,
    }


def migrate_feedback_csv(
    csv_path: Path = config.FEEDBACK_PATH,
    db_path: Path = config.DB_PATH,
) -> int:
    """Idempotently migrate rows from ``data/feedback.csv`` into SQLite.

    The original CSV file is left untouched as a backup. Duplicate rows are
    skipped using the ``UNIQUE(timestamp, alert_id, feedback_type, comment)``
    constraint, so calling this repeatedly is safe.

    Returns:
        Number of newly imported rows.
    """
    init_db(db_path)
    source = Path(csv_path)
    if not source.exists() or source.stat().st_size == 0:
        return 0

    imported = 0
    with source.open("r", newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        with get_connection(db_path) as conn:
            for row in reader:
                alert_id = str(row.get("alert_id") or "").strip()
                feedback_type = str(row.get("feedback_type") or "").strip()
                if not alert_id or not feedback_type:
                    continue
                ts = str(row.get("timestamp") or "").strip() or _utc_now()
                model_output = str(row.get("model_output") or "{}")
                comment = str(row.get("comment") or "").strip()
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO feedback (timestamp, alert_id, model_output, feedback_type, comment)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (ts, alert_id, model_output, feedback_type, comment),
                )
                imported += int(cur.rowcount > 0)

            conn.execute(
                """
                INSERT OR REPLACE INTO migrations (key, applied_at)
                VALUES ('feedback_csv_v1', ?)
                """,
                (_utc_now(),),
            )
    return imported


def upsert_watchlist_entry(
    ioc_type: str,
    value: str,
    label: str = "Watchlisted",
    reason: str = "",
    db_path: Path = config.DB_PATH,
) -> dict[str, Any]:
    """Add or update an entry in the local editable IOC watchlist."""
    norm_type = ioc_type.strip().lower()
    if norm_type not in config.IOC_TYPES:
        raise ValueError(
            f"Unsupported IOC type '{ioc_type}'. Expected one of {config.IOC_TYPES}."
        )
    norm_value = value.strip()
    if not norm_value:
        raise ValueError("Watchlist value cannot be empty.")

    init_db(db_path)
    now = _utc_now()
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO watchlist (ioc_type, value, label, reason, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(ioc_type, value) DO UPDATE SET
                label = excluded.label,
                reason = excluded.reason
            """,
            (norm_type, norm_value.lower(), label.strip() or "Watchlisted", reason.strip(), now),
        )
        row = conn.execute(
            "SELECT id, ioc_type, value, label, reason, created_at FROM watchlist WHERE ioc_type = ? AND value = ?",
            (norm_type, norm_value.lower()),
        ).fetchone()
    return dict(row)


def list_watchlist_entries(db_path: Path = config.DB_PATH) -> list[dict[str, Any]]:
    """Return all entries from the local IOC watchlist."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT id, ioc_type, value, label, reason, created_at FROM watchlist ORDER BY ioc_type ASC, value ASC"
        ).fetchall()
    return [dict(row) for row in rows]


def delete_watchlist_entry(entry_id: int, db_path: Path = config.DB_PATH) -> bool:
    """Delete a watchlist entry by primary key. Returns True if a row was removed."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        cur = conn.execute("DELETE FROM watchlist WHERE id = ?", (int(entry_id),))
    return cur.rowcount > 0


def list_all_case_history(db_path: Path = config.DB_PATH) -> list[dict[str, Any]]:
    """Return full chronological audit log across all cases for compliance CSV export."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, alert_id, event_type, old_value, new_value, details, created_at
            FROM case_history
            ORDER BY id DESC
            """
        ).fetchall()
    return [dict(row) for row in rows]


def upsert_suppression_rule(
    name: str,
    rule_id: str = "",
    host: str = "",
    src_ip: str = "",
    user: str = "",
    reason: str = "",
    enabled: bool = True,
    db_path: Path = config.DB_PATH,
) -> dict[str, Any]:
    """Create or update an auditable alert suppression/allowlist rule."""
    clean_name = name.strip()
    if not clean_name:
        raise ValueError("Suppression rule name cannot be empty.")
    if not any(v.strip() for v in (rule_id, host, src_ip, user)):
        raise ValueError("Suppression rule must specify at least one matcher (rule_id, host, src_ip, or user).")

    init_db(db_path)
    now = _utc_now()
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO suppression_rules (name, rule_id, host, src_ip, user, reason, enabled, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
                rule_id = excluded.rule_id,
                host = excluded.host,
                src_ip = excluded.src_ip,
                user = excluded.user,
                reason = excluded.reason,
                enabled = excluded.enabled
            """,
            (
                clean_name,
                rule_id.strip(),
                host.strip(),
                src_ip.strip(),
                user.strip(),
                reason.strip(),
                int(bool(enabled)),
                now,
            ),
        )
        row = conn.execute(
            "SELECT id, name, rule_id, host, src_ip, user, reason, enabled, created_at FROM suppression_rules WHERE name = ?",
            (clean_name,),
        ).fetchone()
    item = dict(row)
    item["enabled"] = bool(item["enabled"])
    return item


def list_suppression_rules(db_path: Path = config.DB_PATH) -> list[dict[str, Any]]:
    """Return all local alert suppression/allowlist rules."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        rows = conn.execute(
            "SELECT id, name, rule_id, host, src_ip, user, reason, enabled, created_at FROM suppression_rules ORDER BY name ASC"
        ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["enabled"] = bool(item["enabled"])
        result.append(item)
    return result


def delete_suppression_rule(rule_pk: int, db_path: Path = config.DB_PATH) -> bool:
    """Delete a suppression rule by primary key."""
    init_db(db_path)
    with get_connection(db_path) as conn:
        cur = conn.execute("DELETE FROM suppression_rules WHERE id = ?", (int(rule_pk),))
    return cur.rowcount > 0

