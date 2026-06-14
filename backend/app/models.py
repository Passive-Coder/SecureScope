from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


def to_camel(value: str) -> str:
    first, *rest = value.split("_")
    return first + "".join(part.capitalize() for part in rest)


class ApiModel(BaseModel):
    model_config = ConfigDict(
        alias_generator=to_camel,
        populate_by_name=True,
        serialize_by_alias=True,
    )


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


class FeedbackAction(str, Enum):
    accepted = "accepted"
    rejected = "rejected"
    suppressed = "suppressed"
    snoozed = "snoozed"


class ScanRequest(ApiModel):
    repository: str = Field(min_length=3, max_length=240)
    branch: str = Field(default="main", min_length=1, max_length=120)
    fail_on: Severity = Severity.high

    @field_validator("repository")
    @classmethod
    def repository_must_be_safe(cls, value: str) -> str:
        value = value.strip()
        if value.startswith("-") or any(char in value for char in "\n\r\t"):
            raise ValueError("repository contains unsupported characters")
        return value


class FindingActionRequest(ApiModel):
    action: FeedbackAction
    reason: str | None = Field(default=None, max_length=500)


class RiskFactors(ApiModel):
    cvss: float
    reachability: float
    exposure: float
    environment: float


class Remediation(ApiModel):
    available: bool
    validated: bool
    summary: str
    diff: str


class Finding(ApiModel):
    id: str
    title: str
    severity: Severity
    score: float
    confidence: Literal["high", "medium", "low"]
    reachable: bool
    package: str
    installed_version: str
    fixed_version: str | None
    file: str
    line: int
    cwe: str
    rule_id: str
    evidence: str
    description: str
    reachability_path: list[str]
    factors: RiskFactors
    remediation: Remediation
    purl: str | None = None
    references: list[str] = Field(default_factory=list)
    action: FeedbackAction | None = None


class ScanStage(ApiModel):
    number: int
    name: str
    short_name: str
    contract: str
    status: Literal["complete", "running", "pending", "partial"]
    duration_ms: int | None
    detail: str


class ScanSummary(ApiModel):
    critical: int
    high: int
    medium: int
    low: int
    reachable: int
    fix_ready: int


class Scan(ApiModel):
    id: str
    repository: str
    branch: str
    commit: str
    created_at: datetime
    completed_at: datetime
    status: Literal["complete", "running", "failed"]
    verdict: Literal["pass", "warn", "fail"]
    fail_on: Severity
    score: int
    summary: ScanSummary
    stages: list[ScanStage]
    findings: list[Finding]


class FeedbackRecord(ApiModel):
    finding_id: str
    action: FeedbackAction
    reason: str | None
    recorded_at: datetime
    next_rule_pack: str


class RulePack(ApiModel):
    version: str
    rules: int
    tuned_signals: int
    last_updated: datetime

