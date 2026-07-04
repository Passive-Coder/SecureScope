"""Durable scan, feedback, and learned-rule storage.

SQLite is the zero-configuration development backend. Set
``SECURESCOPE_DB_PATH`` to a persistent volume in containers. The rest of the
application talks to this typed store, so a managed database adapter can be
introduced without changing the API or scanner contracts.
"""

from __future__ import annotations

import json
import os
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock

from .models import (
    FeedbackAction,
    FeedbackRecord,
    Finding,
    LearningRun,
    RulePack,
    Scan,
)
from .rules import load_core_rulepack

_ACTION_DELTAS = {
    FeedbackAction.accepted: 0.04,
    FeedbackAction.rejected: -0.10,
    FeedbackAction.suppressed: -0.14,
    FeedbackAction.snoozed: -0.03,
}


def _database_path() -> Path:
    configured = os.environ.get("SECURESCOPE_DB_PATH")
    if configured:
        path = Path(configured).expanduser()
    else:
        path = Path(tempfile.gettempdir()) / f"securescope-{os.getuid()}.db"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


class ScanStore:
    def __init__(self, path: Path | None = None) -> None:
        self._path = path or _database_path()
        self._lock = RLock()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self._path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    finding_id TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    reason TEXT,
                    recorded_at TEXT NOT NULL,
                    applied INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS rule_weights (
                    rule_id TEXT PRIMARY KEY,
                    weight REAL NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            connection.execute(
                "INSERT OR IGNORE INTO metadata(key, value) VALUES('learning_revision', '0')"
            )

    @staticmethod
    def _decode_scan(payload: str) -> Scan:
        return Scan.model_validate_json(payload)

    @staticmethod
    def _encode_scan(scan: Scan) -> str:
        return scan.model_dump_json(by_alias=True)

    def add(self, scan: Scan) -> Scan:
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO scans(id, created_at, payload)
                VALUES(?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    created_at=excluded.created_at,
                    payload=excluded.payload
                """,
                (scan.id, scan.created_at.isoformat(), self._encode_scan(scan)),
            )
        return scan

    def list(self, limit: int = 100) -> list[Scan]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT payload FROM scans ORDER BY created_at DESC LIMIT ?",
                (max(1, min(limit, 1000)),),
            ).fetchall()
        return [self._decode_scan(row["payload"]) for row in rows]

    def get(self, scan_id: str) -> Scan | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
        return self._decode_scan(row["payload"]) if row else None

    def latest(self) -> Scan | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT payload FROM scans ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
        return self._decode_scan(row["payload"]) if row else None

    def find_finding(self, finding_id: str) -> tuple[Scan, Finding] | None:
        for scan in self.list(limit=1000):
            for finding in scan.findings:
                if finding.id == finding_id:
                    return scan, finding
        return None

    def record_action(
        self,
        finding_id: str,
        action: FeedbackAction,
        reason: str | None,
        actor: str = "developer",
    ) -> FeedbackRecord | None:
        match = self.find_finding(finding_id)
        if match is None:
            return None
        scan, finding = match
        recorded_at = datetime.now(timezone.utc)
        finding.action = action

        with self._lock, self._connect() as connection:
            connection.execute(
                """
                INSERT INTO feedback(
                    finding_id, rule_id, action, actor, reason, recorded_at, applied
                ) VALUES(?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    finding_id,
                    finding.rule_id,
                    action.value,
                    actor[:120],
                    reason,
                    recorded_at.isoformat(),
                ),
            )
            connection.execute(
                "UPDATE scans SET payload = ? WHERE id = ?",
                (self._encode_scan(scan), scan.id),
            )

        return FeedbackRecord(
            finding_id=finding_id,
            rule_id=finding.rule_id,
            action=action,
            actor=actor,
            reason=reason,
            recorded_at=recorded_at,
            next_rule_pack=self.rule_pack().version,
            applied=False,
        )

#     def list_feedback(self, limit: int = 200) -> list[FeedbackRecord]:
#         with self._connect() as connection:
#             rows = connection.execute(
#                 """
#                 SELECT finding_id, rule_id, action, actor, reason, recorded_at, applied
#                 FROM feedback ORDER BY recorded_at DESC LIMIT ?
#                 """,
#                 (max(1, min(limit, 1000)),),
#             ).fetchall()
#         version = self.rule_pack().version
#         return [
#             FeedbackRecord(
#                 finding_id=row["finding_id"],
#                 rule_id=row["rule_id"],
#                 action=FeedbackAction(row["action"]),
#                 actor=row["actor"],
#                 reason=row["reason"],
#                 recorded_at=datetime.fromisoformat(row["recorded_at"]),
#                 next_rule_pack=version,
#                 applied=bool(row["applied"]),
#             )
#             for row in rows
#         ]

    @property
    def feedback_count(self) -> int:
        with self._connect() as connection:
            row = connection.execute("SELECT COUNT(*) AS count FROM feedback").fetchone()
        return int(row["count"]) if row else 0

    def rule_weights(self) -> dict[str, float]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT rule_id, weight FROM rule_weights ORDER BY rule_id"
            ).fetchall()
        return {str(row["rule_id"]): float(row["weight"]) for row in rows}

    def run_learning(self) -> LearningRun:
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                """
                SELECT id, rule_id, action
                FROM feedback
                WHERE applied = 0
                ORDER BY id
                """
            ).fetchall()
            deltas: dict[str, float] = {}
            for row in rows:
                action = FeedbackAction(row["action"])
                deltas[row["rule_id"]] = deltas.get(row["rule_id"], 0.0) + _ACTION_DELTAS[
                    action
                ]

            now = datetime.now(timezone.utc).isoformat()
            for rule_id, delta in deltas.items():
                current = connection.execute(
                    "SELECT weight FROM rule_weights WHERE rule_id = ?", (rule_id,)
                ).fetchone()
                previous = float(current["weight"]) if current else 1.0
                weight = round(max(0.50, min(1.50, previous + delta)), 3)
                connection.execute(
                    """
                    INSERT INTO rule_weights(rule_id, weight, updated_at)
                    VALUES(?, ?, ?)
                    ON CONFLICT(rule_id) DO UPDATE SET
                        weight=excluded.weight,
                        updated_at=excluded.updated_at
                    """,
                    (rule_id, weight, now),
                )

            if rows:
                ids = [int(row["id"]) for row in rows]
                placeholders = ",".join("?" for _ in ids)
                connection.execute(
                    f"UPDATE feedback SET applied = 1 WHERE id IN ({placeholders})", ids
                )
                current = connection.execute(
                    "SELECT value FROM metadata WHERE key = 'learning_revision'"
                ).fetchone()
                revision = int(current["value"] if current else "0") + 1
                connection.execute(
                    """
                    INSERT INTO metadata(key, value) VALUES('learning_revision', ?)
                    ON CONFLICT(key) DO UPDATE SET value=excluded.value
                    """,
                    (str(revision),),
                )

        pack = self.rule_pack()
        return LearningRun(
            processed=len(rows),
            updated_rules=len(deltas),
            rule_pack=pack.version,
            weights=pack.weights,
        )

    def rule_pack(self) -> RulePack:
        core = load_core_rulepack()
        with self._connect() as connection:
            row = connection.execute(
                "SELECT value FROM metadata WHERE key = 'learning_revision'"
            ).fetchone()
        revision = int(row["value"] if row else "0")
        weights = self.rule_weights()
        return RulePack(
            version=f"{core.version}+learn.{revision}",
            rules=len(core.dependency_rules) + len(core.pattern_rules),
            tuned_signals=self.feedback_count,
            last_updated=datetime.now(timezone.utc),
            weights=weights,
        )

#     def export_state(self) -> dict[str, object]:
#         return {
#             "scans": [
#                 json.loads(scan.model_dump_json(by_alias=True)) for scan in self.list()
#             ],
#             "feedback": [
#                 # json.loads(item.model_dump_json(by_alias=True))
#                 # for item in self.list_feedback()
#             ],
#             "rulePack": json.loads(self.rule_pack().model_dump_json(by_alias=True)),
#         }


store = ScanStore()
