"""Patch generation and local validation for Stage 05."""

from __future__ import annotations

import difflib
import hashlib
import shlex
import shutil
import subprocess
import tempfile
import time
import tomllib
from pathlib import Path

from .models import Finding, PatchBundle, PatchValidation


def _replace_dependency(text: str, finding: Finding) -> str | None:
    if not finding.fixed_version or not finding.installed_version:
        return None
    lines = text.splitlines(keepends=True)
    index = max(0, min(len(lines) - 1, finding.line - 1))
    candidates = [index, *range(len(lines))]
    seen: set[int] = set()
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        line = lines[candidate]
        if finding.package.lower() not in line.lower():
            continue
        if finding.installed_version not in line:
            continue
        lines[candidate] = line.replace(
            finding.installed_version, finding.fixed_version, 1
        )
        return "".join(lines)
    return None


def _replace_source(text: str, finding: Finding) -> str | None:
    replacements = {
        "SS-DESERIALIZE-YAML-001": ("yaml.load(", "yaml.safe_load("),
        "SS-TLS-VERIFY-001": ("verify=False", "verify=True"),
        "SS-CONFIG-DEBUG-001": ("debug: true", "debug: false"),
        "SS-CRYPTO-WEAK-HASH-001": ("md5(", "sha256("),
        "SS-AUTH-JWT-VERIFY-001": ("verify_signature\": False", "verify_signature\": True"),
    }
    replacement = replacements.get(finding.rule_id)
    if replacement is None:
        return None
    before, after = replacement
    lines = text.splitlines(keepends=True)
    index = max(0, min(len(lines) - 1, finding.line - 1))
    if before.lower() in lines[index].lower():
        start = lines[index].lower().index(before.lower())
        lines[index] = lines[index][:start] + after + lines[index][start + len(before) :]
        return "".join(lines)
    return None


def _proposed_text(root: Path, finding: Finding) -> tuple[Path, str, str] | None:
    target = (root / finding.file).resolve()
    try:
        target.relative_to(root.resolve())
    except ValueError:
        return None
    if not target.is_file():
        return None
    try:
        original = target.read_text(encoding="utf-8")
    except OSError:
        return None
    proposed = (
        _replace_dependency(original, finding)
        if finding.package != "application"
        else _replace_source(original, finding)
    )
    if not proposed or proposed == original:
        return None
    return target, original, proposed


def _diff(relative: str, original: str, proposed: str) -> str:
    return "".join(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            proposed.splitlines(keepends=True),
            fromfile=f"a/{relative}",
            tofile=f"b/{relative}",
        )
    )


def _validation_command(root: Path, target: Path, configured: str | None) -> list[str] | None:
    if configured:
        return shlex.split(configured)
    suffix = target.suffix.lower()
    if suffix == ".py":
        return ["python", "-m", "compileall", "-q", "."]
    if suffix == ".js":
        return ["node", "--check", target.resolve().relative_to(root.resolve()).as_posix()]
    if suffix in {".json"}:
        return ["python", "-m", "json.tool", target.resolve().relative_to(root.resolve()).as_posix()]
    return None


def _validate(
    root: Path,
    target: Path,
    proposed: str,
    configured_command: str | None,
) -> PatchValidation:
    command = _validation_command(root, target, configured_command)
    suffix = target.suffix.lower()
    if command is None and suffix in {".yaml", ".yml", ".toml"}:
        started = time.perf_counter()
        try:
            if suffix == ".toml":
                tomllib.loads(proposed)
            else:
                import yaml

                yaml.safe_load(proposed)
        except Exception as exc:
            return PatchValidation(
                status="failed",
                duration_ms=round((time.perf_counter() - started) * 1000),
                output=str(exc)[:2000],
            )
        return PatchValidation(
            status="passed",
            duration_ms=round((time.perf_counter() - started) * 1000),
            output="Configuration parsed successfully.",
        )
    if command is None:
        return PatchValidation(
            status="review",
            output="No deterministic local validation command was available.",
        )

    with tempfile.TemporaryDirectory(prefix="securescope-patch-") as temp_dir:
        sandbox = Path(temp_dir) / "repo"
        shutil.copytree(
            root,
            sandbox,
            ignore=shutil.ignore_patterns(
                ".git", ".next", "node_modules", ".venv", "__pycache__"
            ),
        )
        sandbox_target = sandbox / target.resolve().relative_to(root.resolve())
        sandbox_target.parent.mkdir(parents=True, exist_ok=True)
        sandbox_target.write_text(proposed, encoding="utf-8")
        started = time.perf_counter()
        try:
            result = subprocess.run(
                command,
                cwd=sandbox,
                capture_output=True,
                text=True,
                timeout=90,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return PatchValidation(
                status="failed",
                command=shlex.join(command),
                duration_ms=round((time.perf_counter() - started) * 1000),
                output=str(exc)[:2000],
            )
        output = "\n".join(part for part in (result.stdout, result.stderr) if part).strip()
        return PatchValidation(
            status="passed" if result.returncode == 0 else "failed",
            command=shlex.join(command),
            duration_ms=round((time.perf_counter() - started) * 1000),
            output=output[:4000],
        )


def build_patch_bundles(
    root: Path,
    findings: list[Finding],
    *,
    validate: bool,
    validation_command: str | None,
) -> list[PatchBundle]:
    bundles: list[PatchBundle] = []
    for finding in findings:
        proposal = _proposed_text(root, finding)
        if proposal is None:
            finding.remediation.validated = False
            finding.remediation.validation_status = "review"
            continue
        target, original, proposed = proposal
        patch = _diff(finding.file, original, proposed)
        digest = hashlib.sha256(
            f"{finding.id}:{finding.file}:{patch}".encode()
        ).hexdigest()[:12]
        patch_id = f"patch_{digest}"
        validation = (
            _validate(root, target, proposed, validation_command)
            if validate
            else PatchValidation(
                status="review",
                output="Patch generated. Enable patch validation to run the repository check.",
            )
        )
        finding.remediation.patch_id = patch_id
        finding.remediation.diff = patch
        finding.remediation.validated = validation.status == "passed"
        finding.remediation.validation_status = validation.status
        title = f"fix: remediate {finding.rule_id.lower()}"
        bundles.append(
            PatchBundle(
                id=patch_id,
                finding_id=finding.id,
                title=title,
                body=(
                    f"Resolves {finding.title} at {finding.file}:{finding.line}.\n\n"
                    f"{finding.remediation.summary}"
                ),
                commit_message=title,
                patch=patch,
                files=[finding.file],
                checklist=[
                    "Review the generated diff and dependency compatibility.",
                    "Confirm the finding no longer reproduces.",
                    "Run the repository test and build commands before merge.",
                ],
                validation=validation,
            )
        )
    return bundles
