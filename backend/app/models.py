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
    offline: bool = False
    validate_patches: bool = False

    # --- Dynamic sandbox (DAST) controls -------------------------------- #
    # ``sandbox`` toggles the dynamic stage; ``sandbox_engine`` picks how the
    # target is isolated: a hardened Docker container or a Firecracker microVM.
    sandbox: bool = False
    sandbox_engine: Literal["docker", "firecracker"] = "docker"
    attack_injection: bool = False
    attacks: list[str] = Field(default_factory=list)

    # --- Developer-uploaded YAML ---------------------------------------- #
    # Raw contents of an uploaded custom rule pack (``.securescope/rules.yml``)
    # and/or gate config (``securescope.yml``).  When present they are written
    # into the materialised repository before rule loading so they take effect.
    rules_yaml: str | None = Field(default=None, max_length=262_144)
    config_yaml: str | None = Field(default=None, max_length=262_144)

    @field_validator("repository")
    @classmethod
    def repository_must_be_safe(cls, value: str) -> str:
        value = value.strip()
        if value.startswith("-") or any(char in value for char in "\n\r\t"):
            raise ValueError("repository contains unsupported characters")
        return value

    @field_validator("attacks")
    @classmethod
    def drop_unknown_attacks(cls, value: list[str]) -> list[str]:
        """Keep only recognised attack ids, preserving the caller's order."""
        from .config import valid_attack_ids

        valid = valid_attack_ids()
        return [a for a in value if a in valid]


class FindingActionRequest(ApiModel):
    action: FeedbackAction
    reason: str | None = Field(default=None, max_length=500)
    actor: str = Field(default="developer", min_length=1, max_length=120)


class RiskFactors(ApiModel):
    cvss: float
    reachability: float
    exposure: float
    environment: float
    rule_weight: float = 1.0


class Remediation(ApiModel):
    available: bool
    validated: bool
    summary: str
    diff: str
    patch_id: str | None = None
    validation_status: Literal["passed", "review", "failed", "skipped"] = "review"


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
    source: Literal["sast", "sca", "dast"] = "sast"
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


class ProjectProfile(ApiModel):
    languages: dict[str, int]
    frameworks: list[str]
    package_managers: list[str]
    build_systems: list[str]
    root_markers: list[str]
    file_count: int
    loc: int
    dependency_count: int
    import_count: int
    fingerprint: str


class PatchValidation(ApiModel):
    status: Literal["passed", "review", "failed", "skipped"]
    command: str | None = None
    duration_ms: int | None = None
    output: str = ""


class PatchBundle(ApiModel):
    id: str
    finding_id: str
    title: str
    body: str
    commit_message: str
    patch: str
    files: list[str]
    checklist: list[str]
    validation: PatchValidation


class DastLifecycleStep(ApiModel):
    key: str
    label: str
    status: Literal["done", "active", "skipped", "failed", "pending"]
    detail: str = ""


class DastReport(ApiModel):
    """Live/replayable record of the dynamic sandbox stage.

    Powers the interactive "sandbox execution" view in the dashboard: the
    engine used, the microVM lifecycle it reached, and the streamed boot +
    attack-injection log.
    """

    engine: Literal["docker", "firecracker"]
    enabled: bool
    scanner_ran: bool
    target_healthy: bool
    duration_ms: int
    # Lifecycle stages the sandbox actually reached, in order, each with a
    # terminal status — drives the animated timeline in the UI.
    lifecycle: list[DastLifecycleStep] = Field(default_factory=list)
    logs: list[str] = Field(default_factory=list)
    attacks_run: list[str] = Field(default_factory=list)
    finding_count: int = 0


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
    profile: ProjectProfile
    rule_pack: str
    warnings: list[str] = Field(default_factory=list)
    summary: ScanSummary
    stages: list[ScanStage]
    findings: list[Finding]
    patches: list[PatchBundle] = Field(default_factory=list)
    dast: DastReport | None = None


class FeedbackRecord(ApiModel):
    finding_id: str
    rule_id: str
    action: FeedbackAction
    actor: str = "developer"
    reason: str | None
    recorded_at: datetime
    next_rule_pack: str
    applied: bool = False


class LearningRun(ApiModel):
    processed: int
    updated_rules: int
    rule_pack: str
    weights: dict[str, float]


class RulePack(ApiModel):
    version: str
    rules: int
    tuned_signals: int
    last_updated: datetime
    weights: dict[str, float] = Field(default_factory=dict)
