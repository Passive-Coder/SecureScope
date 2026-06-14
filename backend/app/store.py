"""Shared in-memory scan/feedback store.

Used by both the REST API (:mod:`app.main`) and the GraphQL API
(:mod:`app.graphql_api`). The deck names PostgreSQL + S3 as the production
persistence layer; this store is the dev/default backend behind the same typed
models, so a database adapter can be dropped in without touching callers.
"""

from __future__ import annotations

from datetime import datetime, timezone
from threading import Lock

from .models import (
    FeedbackAction,
    FeedbackRecord,
    Finding,
    RulePack,
    Scan,
)


class ScanStore:
    def __init__(self) -> None:
        self._lock = Lock()
        self._scans: dict[str, Scan] = {}
        self._feedback: list[FeedbackRecord] = []
        self._rule_pack_version = 18

    def add(self, scan: Scan) -> Scan:
        with self._lock:
            self._scans[scan.id] = scan
        return scan

    def list(self) -> list[Scan]:
        return sorted(
            self._scans.values(), key=lambda scan: scan.created_at, reverse=True
        )

    def get(self, scan_id: str) -> Scan | None:
        return self._scans.get(scan_id)

    def latest(self) -> Scan | None:
        if not self._scans:
            return None
        return max(self._scans.values(), key=lambda scan: scan.created_at)

    def find_finding(self, finding_id: str) -> Finding | None:
        for scan in self._scans.values():
            for finding in scan.findings:
                if finding.id == finding_id:
                    return finding
        return None

    def record_action(
        self, finding_id: str, action: FeedbackAction, reason: str | None
    ) -> FeedbackRecord | None:
        finding = self.find_finding(finding_id)
        if finding is None:
            return None
        with self._lock:
            finding.action = action
            if action in {
                FeedbackAction.accepted,
                FeedbackAction.rejected,
                FeedbackAction.suppressed,
            }:
                self._rule_pack_version += 1
            record = FeedbackRecord(
                finding_id=finding_id,
                action=action,
                reason=reason,
                recorded_at=datetime.now(timezone.utc),
                next_rule_pack=f"v{self._rule_pack_version}",
            )
            self._feedback.append(record)
        return record

    @property
    def feedback_count(self) -> int:
        return len(self._feedback)

    def rule_pack(self) -> RulePack:
        return RulePack(
            version=f"v{self._rule_pack_version}",
            rules=284,
            tuned_signals=len(self._feedback),
            last_updated=datetime.now(timezone.utc),
        )


store = ScanStore()
