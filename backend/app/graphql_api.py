"""GraphQL API (Stage 06) built with Strawberry.

Exposes the same scan/finding data as the REST API at ``/graphql``. Mounting
is optional: :mod:`app.main` guards the import so a missing strawberry install
never breaks the REST service.
"""

from __future__ import annotations

from typing import Optional

import strawberry

from .store import store


@strawberry.type
class Remediation:
    available: bool
    validated: bool
    summary: str
    diff: str


@strawberry.type
class Finding:
    id: str
    title: str
    severity: str
    score: float
    confidence: str
    reachable: bool
    package: str
    installed_version: str
    fixed_version: Optional[str]
    file: str
    line: int
    cwe: str
    rule_id: str
    purl: Optional[str]
    evidence: str
    description: str
    remediation: Remediation


@strawberry.type
class ScanSummary:
    critical: int
    high: int
    medium: int
    low: int
    reachable: int
    fix_ready: int


@strawberry.type
class Scan:
    id: str
    repository: str
    branch: str
    commit: str
    status: str
    verdict: str
    score: int
    summary: ScanSummary
    findings: list[Finding]


def _to_finding(model) -> Finding:
    return Finding(
        id=model.id,
        title=model.title,
        severity=model.severity.value,
        score=model.score,
        confidence=model.confidence,
        reachable=model.reachable,
        package=model.package,
        installed_version=model.installed_version,
        fixed_version=model.fixed_version,
        file=model.file,
        line=model.line,
        cwe=model.cwe,
        rule_id=model.rule_id,
        purl=model.purl,
        evidence=model.evidence,
        description=model.description,
        remediation=Remediation(
            available=model.remediation.available,
            validated=model.remediation.validated,
            summary=model.remediation.summary,
            diff=model.remediation.diff,
        ),
    )


def _to_scan(model) -> Scan:
    return Scan(
        id=model.id,
        repository=model.repository,
        branch=model.branch,
        commit=model.commit,
        status=model.status,
        verdict=model.verdict,
        score=model.score,
        summary=ScanSummary(
            critical=model.summary.critical,
            high=model.summary.high,
            medium=model.summary.medium,
            low=model.summary.low,
            reachable=model.summary.reachable,
            fix_ready=model.summary.fix_ready,
        ),
        findings=[_to_finding(f) for f in model.findings],
    )


@strawberry.type
class Query:
    @strawberry.field
    def scans(self) -> list[Scan]:
        return [_to_scan(scan) for scan in store.list()]

    @strawberry.field
    def latest_scan(self) -> Optional[Scan]:
        latest = store.latest()
        return _to_scan(latest) if latest else None

    @strawberry.field
    def scan(self, id: str) -> Optional[Scan]:
        found = store.get(id)
        return _to_scan(found) if found else None

    @strawberry.field
    def findings(self, scan_id: Optional[str] = None) -> list[Finding]:
        target = store.get(scan_id) if scan_id else store.latest()
        if target is None:
            return []
        return [_to_finding(f) for f in target.findings]


schema = strawberry.Schema(query=Query)
