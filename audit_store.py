"""
audit_store.py - Zero-dependency SQLite audit log for SOC triage decisions.

Persists every TriageDecision with its timestamp, verdict, severity, risk score,
prompt-injection flags, and full JSON payload for compliance and Tier-2 review.
"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any


def get_db_path() -> Path:
    configured = os.getenv("TRIAGE_DB_PATH", "").strip()
    if configured:
        return Path(configured)
    return Path(__file__).parent / "triage_audit.db"


def _connect(db_path: Path | str) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS triage_decisions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            verdict TEXT NOT NULL,
            severity TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            prompt_injection_detected INTEGER NOT NULL,
            guardrail_override_applied INTEGER NOT NULL,
            timestamp_utc TEXT NOT NULL,
            payload_json TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def record_decision(decision_dict: dict[str, Any], db_path: Path | str | None = None) -> None:
    """Insert a serialized TriageDecision into the SQLite audit log."""
    target = db_path if db_path is not None else get_db_path()
    with closing(_connect(target)) as conn:
        with conn:
            conn.execute(
                """
                INSERT INTO triage_decisions (
                    alert_id, rule_id, verdict, severity, risk_score,
                    prompt_injection_detected, guardrail_override_applied,
                    timestamp_utc, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(decision_dict.get("alert_id", "")),
                    str(decision_dict.get("rule_id", "")),
                    str(decision_dict.get("verdict", "")),
                    str(decision_dict.get("severity", "")),
                    int(decision_dict.get("risk_score", 0)),
                    int(bool(decision_dict.get("prompt_injection_detected", False))),
                    int(bool(decision_dict.get("guardrail_override_applied", False))),
                    str(decision_dict.get("timestamp_utc", "")),
                    json.dumps(decision_dict),
                ),
            )


def get_recent_decisions(limit: int = 25, db_path: Path | str | None = None) -> list[dict[str, Any]]:
    """Return the most recent triage decisions from the SQLite audit log."""
    target = db_path if db_path is not None else get_db_path()
    safe_limit = max(1, min(limit, 200))
    with closing(_connect(target)) as conn:
        rows = conn.execute(
            "SELECT payload_json FROM triage_decisions ORDER BY id DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
    return [json.loads(row["payload_json"]) for row in rows]
