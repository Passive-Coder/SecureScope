from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import tomllib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable

from . import osv as osv_client
from .config import ScopeConfig, load_config, path_is_ignored
from .entropy import high_entropy_tokens
from .models import (
    Finding,
    Remediation,
    RiskFactors,
    Scan,
    ScanRequest,
    ScanStage,
    ScanSummary,
    Severity,
)
from .purl import to_purl
from .rules import DependencyRule, PatternRule, RulePack, load_rulepack

SEVERITY_RANK = {
    Severity.low: 0,
    Severity.medium: 1,
    Severity.high: 2,
    Severity.critical: 3,
}

SEVERITY_BASE_SCORE = {
    Severity.critical: 9.4,
    Severity.high: 8.1,
    Severity.medium: 5.7,
    Severity.low: 3.2,
}

EXCLUDED_DIRS = {
    ".git",
    ".hg",
    ".mypy_cache",
    ".next",
    ".pytest_cache",
    ".tox",
    ".venv",
    ".vendor",
    "__pycache__",
    "build",
    "coverage",
    "dist",
    "env",
    "node_modules",
    "spec",
    "target",
    "test",
    "tests",
    "venv",
    "vendor",
}

TEXT_EXTENSIONS = {
    ".cfg",
    ".conf",
    ".cs",
    ".css",
    ".env",
    ".go",
    ".html",
    ".ini",
    ".java",
    ".js",
    ".json",
    ".jsx",
    ".kt",
    ".lock",
    ".php",
    ".properties",
    ".py",
    ".rb",
    ".rs",
    ".sh",
    ".sql",
    ".toml",
    ".ts",
    ".tsx",
    ".txt",
    ".xml",
    ".yaml",
    ".yml",
}

NAMED_TEXT_FILES = {
    ".env",
    ".env.example",
    "Dockerfile",
    "Gemfile",
    "Gemfile.lock",
    "Pipfile",
    "Pipfile.lock",
    "go.mod",
    "go.sum",
    "package-lock.json",
    "package.json",
    "pnpm-lock.yaml",
    "poetry.lock",
    "pyproject.toml",
    "requirements.txt",
    "yarn.lock",
}

MAX_TEXT_FILE_BYTES = 750_000
MAX_SOURCE_FILES = 6_000

# Lockfiles store high-entropy integrity digests (e.g. npm "integrity":
# "sha512-..."), which are not secrets. Entropy-based secret detection skips
# them to avoid false positives on every pinned hash.
LOCKFILES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "Pipfile.lock",
    "go.sum",
    "composer.lock",
    "Cargo.lock",
}


@dataclass(frozen=True)
class SourceFile:
    path: Path
    relative: str
    text: str
    line_count: int


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    version: str
    file: str
    line: int
    source: str


@dataclass
class RepositoryProfile:
    root: Path
    source_files: list[SourceFile]
    file_count: int
    loc: int
    languages: dict[str, int]
    dependencies: list[Dependency] = field(default_factory=list)
    imports: set[str] = field(default_factory=set)


IMPORT_ALIASES = {
    "python": {
        "django": {"django"},
        "flask": {"flask"},
        "jinja2": {"jinja2"},
        "pyyaml": {"yaml"},
        "python-multipart": {"multipart"},
        "requests": {"requests"},
        "urllib3": {"urllib3"},
    },
    "npm": {
        "axios": {"axios"},
        "express": {"express"},
        "jsonwebtoken": {"jsonwebtoken", "jwt"},
        "lodash": {"lodash"},
        "minimist": {"minimist"},
    },
}

SECRET_ASSIGNMENT_RE = re.compile(
    r"""(?ix)
    \b(?P<name>[a-z0-9_.-]*(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|client[_-]?secret)[a-z0-9_.-]*)\b
    \s*[:=]\s*
    (?P<quote>["'])
    (?P<value>[^"']{8,})
    (?P=quote)
    """
)
SQL_KEYWORD_RE = re.compile(r"\b(select|insert|update|delete|where|from)\b", re.I)


def _run(command: list[str], cwd: Path | None = None, timeout: int = 120) -> str:
    completed = subprocess.run(
        command,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        check=False,
        text=True,
        timeout=timeout,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        raise RuntimeError(detail or f"{command[0]} exited with {completed.returncode}")
    return completed.stdout.strip()


def _is_github_slug(value: str) -> bool:
    return re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", value) is not None


def _materialize_repository(repository: str, branch: str, workspace: Path) -> Path:
    candidate = Path(repository).expanduser()
    if candidate.exists() and candidate.is_dir():
        return candidate.resolve()

    if _is_github_slug(repository):
        clone_url = f"https://github.com/{repository}.git"
    elif repository.startswith(("https://", "http://", "git@")):
        clone_url = repository
    else:
        raise ValueError(
            "Repository must be an existing local directory, owner/repo, or Git URL."
        )

    target = workspace / "repo"
    command = ["git", "clone", "--depth", "1", "--branch", branch, clone_url, str(target)]
    try:
        _run(command, timeout=180)
    except RuntimeError:
        if branch != "main":
            raise
        if target.exists():
            shutil.rmtree(target)
        _run(["git", "clone", "--depth", "1", clone_url, str(target)], timeout=180)
    return target


def _is_scan_file(path: Path) -> bool:
    if path.name in NAMED_TEXT_FILES:
        return True
    if path.name.startswith(".env"):
        return True
    if path.suffix.lower() in TEXT_EXTENSIONS:
        return True
    return path.name.startswith("requirements") and path.suffix == ".txt"


def _is_excluded(path: Path, root: Path) -> bool:
    try:
        relative_parts = path.relative_to(root).parts
    except ValueError:
        return True
    return any(
        part in EXCLUDED_DIRS
        or part.startswith(".venv")
        or part.endswith(".egg-info")
        for part in relative_parts
    )


def _read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_TEXT_FILE_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data:
        return None
    return data.decode("utf-8", errors="replace")


def _language_for(path: str) -> str:
    suffix = Path(path).suffix.lower()
    name = Path(path).name
    if suffix == ".py" or name in {"requirements.txt", "pyproject.toml"}:
        return "Python"
    if suffix in {".js", ".jsx", ".ts", ".tsx"} or name in {
        "package.json",
        "package-lock.json",
    }:
        return "JavaScript"
    if suffix in {".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".env"}:
        return "Config"
    if suffix == ".java":
        return "Java"
    if suffix == ".go":
        return "Go"
    if suffix == ".rb":
        return "Ruby"
    if suffix == ".php":
        return "PHP"
    if suffix == ".cs":
        return "C#"
    return "Other"


def _profile_repository(root: Path, ignore: list[str] | None = None) -> RepositoryProfile:
    source_files: list[SourceFile] = []
    file_count = 0
    loc = 0
    languages: dict[str, int] = {}
    ignore = ignore or []

    for path in sorted(root.rglob("*")):
        if len(source_files) >= MAX_SOURCE_FILES:
            break
        if _is_excluded(path, root) or not path.is_file() or path.is_symlink():
            continue
        if not _is_scan_file(path):
            continue
        relative = path.relative_to(root).as_posix()
        if path_is_ignored(relative, ignore):
            continue
        text = _read_text(path)
        if text is None:
            continue
        lines = text.splitlines()
        line_count = sum(1 for line in lines if line.strip())
        source_files.append(
            SourceFile(
                path=path,
                relative=relative,
                text=text,
                line_count=line_count,
            )
        )
        file_count += 1
        loc += line_count
        language = _language_for(relative)
        languages[language] = languages.get(language, 0) + 1

    profile = RepositoryProfile(
        root=root,
        source_files=source_files,
        file_count=file_count,
        loc=loc,
        languages=dict(sorted(languages.items(), key=lambda item: item[0])),
    )
    profile.dependencies = _extract_dependencies(profile)
    profile.imports = _extract_imports(profile)
    return profile


def _resolve_commit(root: Path, profile: RepositoryProfile | None = None) -> str:
    try:
        return _run(["git", "rev-parse", "--short", "HEAD"], cwd=root, timeout=10)[:12]
    except Exception:
        files = profile.source_files if profile else []
        digest = hashlib.sha1()
        for source in files[:500]:
            digest.update(source.relative.encode())
            digest.update(source.text.encode(errors="ignore"))
        return digest.hexdigest()[:7]


def _normalize_package_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _clean_version(value: str | None) -> str:
    if not value:
        return ""
    value = value.strip().strip("\"'")
    value = re.sub(r"^[~^<>=! ]+", "", value)
    value = value.split("||", 1)[0].split(",", 1)[0].strip()
    return value


def _version_tuple(value: str) -> tuple[int, ...] | None:
    match = re.search(r"\d+(?:\.\d+){0,4}", value)
    if not match:
        return None
    return tuple(int(part) for part in match.group(0).split("."))


def _version_lt(current: str, fixed: str) -> bool:
    current_tuple = _version_tuple(current)
    fixed_tuple = _version_tuple(fixed)
    if current_tuple is None or fixed_tuple is None:
        return False
    width = max(len(current_tuple), len(fixed_tuple))
    return current_tuple + (0,) * (width - len(current_tuple)) < fixed_tuple + (
        0,
    ) * (width - len(fixed_tuple))


def _find_line(text: str, needle: str) -> int:
    for index, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return index
    return 1


def _extract_requirements(source: SourceFile) -> list[Dependency]:
    dependencies: list[Dependency] = []
    for index, raw_line in enumerate(source.text.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--")):
            continue
        match = re.match(
            r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*([<>=!~]{1,2})?\s*([^;,\s]+)?",
            line,
        )
        if not match:
            continue
        name, operator, version = match.groups()
        if operator and version:
            dependencies.append(
                Dependency(
                    ecosystem="python",
                    name=_normalize_package_name(name),
                    version=_clean_version(version),
                    file=source.relative,
                    line=index,
                    source=operator,
                )
            )
    return dependencies


def _extract_pyproject(source: SourceFile) -> list[Dependency]:
    try:
        data = tomllib.loads(source.text)
    except tomllib.TOMLDecodeError:
        return []

    dependencies: list[Dependency] = []

    project_deps = data.get("project", {}).get("dependencies", [])
    if isinstance(project_deps, list):
        for item in project_deps:
            if not isinstance(item, str):
                continue
            match = re.match(r"^([A-Za-z0-9_.-]+).*?([0-9]+(?:\.[0-9]+)+)", item)
            if match:
                dependencies.append(
                    Dependency(
                        ecosystem="python",
                        name=_normalize_package_name(match.group(1)),
                        version=match.group(2),
                        file=source.relative,
                        line=_find_line(source.text, match.group(1)),
                        source="project",
                    )
                )

    poetry_deps = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    if isinstance(poetry_deps, dict):
        for name, spec in poetry_deps.items():
            if name.lower() == "python":
                continue
            version = spec if isinstance(spec, str) else spec.get("version", "")
            cleaned = _clean_version(str(version))
            if cleaned:
                dependencies.append(
                    Dependency(
                        ecosystem="python",
                        name=_normalize_package_name(name),
                        version=cleaned,
                        file=source.relative,
                        line=_find_line(source.text, name),
                        source="poetry",
                    )
                )
    return dependencies


def _extract_package_json(source: SourceFile) -> list[Dependency]:
    try:
        data = json.loads(source.text)
    except json.JSONDecodeError:
        return []
    dependencies: list[Dependency] = []
    for block_name in ("dependencies", "devDependencies", "optionalDependencies"):
        block = data.get(block_name, {})
        if not isinstance(block, dict):
            continue
        for name, version in block.items():
            cleaned = _clean_version(str(version))
            if not cleaned:
                continue
            dependencies.append(
                Dependency(
                    ecosystem="npm",
                    name=name.lower(),
                    version=cleaned,
                    file=source.relative,
                    line=_find_line(source.text, f'"{name}"'),
                    source=block_name,
                )
            )
    return dependencies


def _extract_package_lock(source: SourceFile) -> list[Dependency]:
    try:
        data = json.loads(source.text)
    except json.JSONDecodeError:
        return []

    dependencies: list[Dependency] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for path, package in packages.items():
            if not path.startswith("node_modules/") or not isinstance(package, dict):
                continue
            name = package.get("name") or path.removeprefix("node_modules/")
            version = package.get("version")
            if isinstance(name, str) and isinstance(version, str):
                dependencies.append(
                    Dependency(
                        ecosystem="npm",
                        name=name.lower(),
                        version=version,
                        file=source.relative,
                        line=_find_line(source.text, f'"{name}"'),
                        source="package-lock",
                    )
                )
    legacy = data.get("dependencies")
    if isinstance(legacy, dict):
        for name, package in legacy.items():
            if isinstance(package, dict) and isinstance(package.get("version"), str):
                dependencies.append(
                    Dependency(
                        ecosystem="npm",
                        name=name.lower(),
                        version=package["version"],
                        file=source.relative,
                        line=_find_line(source.text, f'"{name}"'),
                        source="package-lock",
                    )
                )
    return dependencies


def _extract_dependencies(profile: RepositoryProfile) -> list[Dependency]:
    dependencies: list[Dependency] = []
    for source in profile.source_files:
        name = Path(source.relative).name
        if name.startswith("requirements") and name.endswith(".txt"):
            dependencies.extend(_extract_requirements(source))
        elif name == "pyproject.toml":
            dependencies.extend(_extract_pyproject(source))
        elif name == "package.json":
            dependencies.extend(_extract_package_json(source))
        elif name == "package-lock.json":
            dependencies.extend(_extract_package_lock(source))
    return dependencies


def _extract_imports(profile: RepositoryProfile) -> set[str]:
    imports: set[str] = set()
    for source in profile.source_files:
        suffix = Path(source.relative).suffix.lower()
        if suffix == ".py":
            try:
                tree = ast.parse(source.text)
            except SyntaxError:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imports.add(alias.name.split(".")[0].lower())
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imports.add(node.module.split(".")[0].lower())
        elif suffix in {".js", ".jsx", ".ts", ".tsx"}:
            for match in re.finditer(
                r"""(?:from\s+["']([^"']+)["']|require\(["']([^"']+)["']\))""",
                source.text,
            ):
                value = (match.group(1) or match.group(2) or "").split("/")[0]
                if value and not value.startswith("."):
                    imports.add(value.lower())
    return imports


def _mask_secret(value: str) -> str:
    if len(value) <= 10:
        return value[:2] + "..." + value[-2:]
    return value[:4] + "..." + value[-4:]


def _looks_like_placeholder(value: str, line: str) -> bool:
    lowered = value.lower()
    line_lower = line.lower()
    if "process.env" in line_lower or "os.environ" in line_lower:
        return True
    if any(char in value for char in {"*", "•", "<", ">", "{", "}"}):
        return True
    placeholders = (
        "changeme",
        "change-me",
        "dummy",
        "example",
        "fake",
        "placeholder",
        "sample",
        "test",
        "your_",
        "your-",
    )
    return any(token in lowered for token in placeholders)


def _is_comment(line: str) -> bool:
    stripped = line.strip()
    return stripped.startswith(("#", "//", "/*", "*"))


def _score(severity: Severity, reachable: bool, confidence: str) -> float:
    score = SEVERITY_BASE_SCORE[severity]
    if not reachable:
        score *= 0.72
    if confidence == "medium":
        score *= 0.92
    elif confidence == "low":
        score *= 0.80
    return round(min(10.0, max(0.1, score)), 1)


def _finding_id(rule_id: str, file: str, line: int, evidence: str) -> str:
    digest = hashlib.sha1(f"{rule_id}:{file}:{line}:{evidence}".encode()).hexdigest()
    return f"SS-{digest[:8].upper()}"


def _make_finding(
    *,
    title: str,
    severity: Severity,
    confidence: str,
    reachable: bool,
    package: str,
    installed_version: str,
    fixed_version: str | None,
    file: str,
    line: int,
    cwe: str,
    rule_id: str,
    evidence: str,
    description: str,
    reachability_path: list[str],
    remediation_summary: str,
    remediation_diff: str,
    remediation_validated: bool,
    purl: str | None = None,
    references: list[str] | None = None,
) -> Finding:
    contextual_score = _score(severity, reachable, confidence)
    return Finding(
        id=_finding_id(rule_id, file, line, evidence),
        title=title,
        severity=severity,
        score=contextual_score,
        confidence=confidence,  # type: ignore[arg-type]
        reachable=reachable,
        package=package,
        installed_version=installed_version,
        fixed_version=fixed_version,
        file=file,
        line=line,
        cwe=cwe,
        rule_id=rule_id,
        evidence=evidence[:600],
        description=description,
        reachability_path=reachability_path,
        purl=purl,
        references=references or [],
        factors=RiskFactors(
            cvss=SEVERITY_BASE_SCORE[severity],
            reachability=1.0 if reachable else 0.55,
            exposure=0.95 if reachable else 0.70,
            environment=0.95 if severity in {Severity.critical, Severity.high} else 0.85,
        ),
        remediation=Remediation(
            available=bool(remediation_summary),
            validated=remediation_validated,
            summary=remediation_summary,
            diff=remediation_diff,
        ),
    )


def _dependency_is_reachable(dependency: Dependency, imports: set[str]) -> bool:
    aliases = IMPORT_ALIASES.get(dependency.ecosystem, {}).get(
        dependency.name,
        {dependency.name.replace("-", "_"), dependency.name},
    )
    return bool({alias.lower() for alias in aliases} & imports)


def _dependency_findings(
    dependencies: Iterable[Dependency],
    imports: set[str],
    rules: list[DependencyRule],
    skip: set[tuple[str, str]] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    skip = skip or set()
    rule_map = {(rule.ecosystem, rule.package): rule for rule in rules}
    seen: set[tuple[str, str, str]] = set()
    for dependency in dependencies:
        normalized_name = (
            _normalize_package_name(dependency.name)
            if dependency.ecosystem == "python"
            else dependency.name.lower()
        )
        if (dependency.ecosystem, normalized_name) in skip:
            continue
        rule = rule_map.get((dependency.ecosystem, normalized_name))
        if not rule or not _version_lt(dependency.version, rule.fixed_version):
            continue
        dedupe_key = (dependency.ecosystem, normalized_name, rule.rule_id)
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        reachable = _dependency_is_reachable(dependency, imports)
        confidence = "high" if dependency.source in {"==", "package-lock"} else "medium"
        purl = to_purl(dependency.ecosystem, dependency.name, dependency.version)
        findings.append(
            _make_finding(
                title=rule.title,
                severity=rule.severity,
                confidence=confidence,
                reachable=reachable,
                package=dependency.name,
                installed_version=dependency.version,
                fixed_version=rule.fixed_version,
                file=dependency.file,
                line=dependency.line,
                cwe=rule.cwe,
                rule_id=rule.rule_id,
                evidence=(
                    f"{purl} ({dependency.source} {dependency.version}) "
                    f"is below fixed baseline {rule.fixed_version}"
                ),
                description=rule.description,
                purl=purl,
                reachability_path=[
                    f"{dependency.file}:{dependency.line}",
                    "Dependency manifest",
                    "Imported by source code" if reachable else "No import found in scanned source",
                ],
                remediation_summary=(
                    f"Upgrade {dependency.name} to {rule.fixed_version} or newer."
                ),
                remediation_diff=(
                    f"- {dependency.name}=={dependency.version}\n"
                    f"+ {dependency.name}>={rule.fixed_version}"
                ),
                remediation_validated=False,
            )
        )
    return findings


def _osv_findings(
    dependencies: Iterable[Dependency],
    imports: set[str],
    *,
    offline: bool,
) -> tuple[list[Finding], set[tuple[str, str]]]:
    """Query OSV.dev for each unique dependency and build findings.

    Returns the findings plus the set of ``(ecosystem, name)`` pairs OSV
    covered, so the bundled baseline rules can skip those packages.
    """
    unique: dict[tuple[str, str, str], Dependency] = {}
    for dependency in dependencies:
        normalized = (
            _normalize_package_name(dependency.name)
            if dependency.ecosystem == "python"
            else dependency.name.lower()
        )
        key = (dependency.ecosystem, normalized, dependency.version)
        unique.setdefault(key, dependency)

    osv_map = osv_client.query_packages(list(unique.keys()), offline=offline)

    findings: list[Finding] = []
    covered: set[tuple[str, str]] = set()
    for key, vulns in osv_map.items():
        if not vulns:
            continue
        ecosystem, name, version = key
        dependency = unique[key]
        covered.add((ecosystem, name))
        reachable = _dependency_is_reachable(dependency, imports)
        purl = to_purl(ecosystem, name, version)
        for vuln in vulns:
            try:
                severity = Severity(vuln.severity)
            except ValueError:
                severity = Severity.medium
            fixed = vuln.fixed_version
            summary = vuln.summary or f"{name} affected by {vuln.primary_id}"
            findings.append(
                _make_finding(
                    title=f"{vuln.primary_id}: {summary}"[:160],
                    severity=severity,
                    confidence="high",
                    reachable=reachable,
                    package=name,
                    installed_version=version,
                    fixed_version=fixed,
                    file=dependency.file,
                    line=dependency.line,
                    cwe=vuln.cwe,
                    rule_id=f"SS-OSV-{vuln.primary_id}",
                    evidence=f"{purl} is affected by {vuln.primary_id} (CVSS {vuln.cvss_score}).",
                    description=vuln.details or summary,
                    purl=purl,
                    references=[vuln.reference],
                    reachability_path=[
                        f"{dependency.file}:{dependency.line}",
                        f"OSV advisory {vuln.id}",
                        "Imported by source code" if reachable else "No import found in scanned source",
                    ],
                    remediation_summary=(
                        f"Upgrade {name} to {fixed} or newer." if fixed
                        else f"Upgrade {name} to a release that fixes {vuln.primary_id}."
                    ),
                    remediation_diff=(
                        f"- {name}=={version}\n+ {name}>={fixed}" if fixed
                        else f"- {name}=={version}\n+ {name}>=<patched>"
                    ),
                    remediation_validated=False,
                )
            )
    return findings, covered


def _line_window(lines: list[str], index: int, radius: int = 4) -> str:
    start = max(0, index - radius)
    end = min(len(lines), index + radius + 1)
    return "\n".join(lines[start:end])


def _pattern_findings(
    source: SourceFile, pattern_rules: list[PatternRule]
) -> list[tuple[int, PatternRule, str]]:
    """Evaluate single-line YAML pattern rules over a source file.

    Returns ``(line_number, rule, evidence)`` tuples for emission.
    """
    hits: list[tuple[int, PatternRule, str]] = []
    suffix = Path(source.relative).suffix.lower()
    lines = source.text.splitlines()
    for index, line in enumerate(lines, start=1):
        is_comment = _is_comment(line)
        for rule in pattern_rules:
            if rule.skip_comments and is_comment:
                continue
            if not rule.matches_language(suffix):
                continue
            matched = rule.match(line)
            if not matched:
                continue
            if rule.mask and isinstance(matched, re.Match):
                secret = matched.group(0)
                evidence = line.replace(secret, _mask_secret(secret)).strip()
            else:
                evidence = line.strip()
            hits.append((index, rule, evidence))
    return hits


def _source_findings(
    profile: RepositoryProfile,
    commit: str,
    pattern_rules: list[PatternRule],
    entropy_threshold: float,
) -> list[Finding]:
    findings: list[Finding] = []

    def emit(
        source: SourceFile,
        line_number: int,
        *,
        title: str,
        severity: Severity,
        confidence: str,
        reachable: bool,
        cwe: str,
        rule_id: str,
        evidence: str,
        description: str,
        remediation_summary: str,
        remediation_diff: str,
        remediation_validated: bool = False,
        path: list[str] | None = None,
    ) -> None:
        findings.append(
            _make_finding(
                title=title,
                severity=severity,
                confidence=confidence,
                reachable=reachable,
                package="application",
                installed_version=commit,
                fixed_version=None,
                file=source.relative,
                line=line_number,
                cwe=cwe,
                rule_id=rule_id,
                evidence=evidence.strip()[:600],
                description=description,
                reachability_path=path
                or [
                    f"{source.relative}:{line_number}",
                    "Static source rule",
                    "Manual validation recommended",
                ],
                remediation_summary=remediation_summary,
                remediation_diff=remediation_diff,
                remediation_validated=remediation_validated,
            )
        )

    for source in profile.source_files:
        lines = source.text.splitlines()
        suffix = Path(source.relative).suffix.lower()
        lower_text = source.text.lower()
        is_lockfile = Path(source.relative).name in LOCKFILES or suffix == ".lock"

        # --- YAML-driven single-line pattern rules (Stage 03 rule engine) ---
        secret_lines: set[int] = set()
        for line_number, rule, evidence in _pattern_findings(source, pattern_rules):
            emit(
                source,
                line_number,
                title=rule.title,
                severity=rule.severity,
                confidence=rule.confidence,
                reachable=True,
                cwe=rule.cwe,
                rule_id=rule.rule_id,
                evidence=evidence,
                description=rule.description,
                remediation_summary=rule.remediation_summary,
                remediation_diff=rule.remediation_diff,
                remediation_validated=rule.validated,
            )
            if rule.cwe == "CWE-798":
                secret_lines.add(line_number)

        # --- Cross-line / structural rules kept in code ---
        if (
            "allow_origins" in lower_text
            and "allow_credentials" in lower_text
            and re.search(r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]", source.text)
            and re.search(r"allow_credentials\s*=\s*True", source.text)
        ):
            line_number = next(
                (i for i, line in enumerate(lines, start=1) if "allow_origins" in line),
                1,
            )
            emit(
                source,
                line_number,
                title="CORS permits credentialed requests from any origin",
                severity=Severity.high,
                confidence="high",
                reachable=True,
                cwe="CWE-942",
                rule_id="SS-CONFIG-CORS-001",
                evidence=_line_window(lines, line_number - 1, radius=3),
                description=(
                    "Credentialed CORS with a wildcard origin allows hostile "
                    "sites to make authenticated browser requests if a browser "
                    "or framework accepts the configuration."
                ),
                remediation_summary=(
                    "Replace the wildcard with the exact production dashboard "
                    "origin list."
                ),
                remediation_diff=(
                    "- allow_origins=[\"*\"]\n"
                    "+ allow_origins=[\"https://your-console.example\"]"
                ),
            )

        if (
            "credentials" in lower_text
            and "origin" in lower_text
            and re.search(r"origin\s*:\s*['\"]\*['\"]", source.text)
            and re.search(r"credentials\s*:\s*true", source.text, re.I)
        ):
            line_number = next(
                (i for i, line in enumerate(lines, start=1) if "origin" in line),
                1,
            )
            emit(
                source,
                line_number,
                title="Express CORS allows credentialed wildcard origins",
                severity=Severity.high,
                confidence="high",
                reachable=True,
                cwe="CWE-942",
                rule_id="SS-CONFIG-CORS-002",
                evidence=_line_window(lines, line_number - 1, radius=3),
                description=(
                    "The CORS configuration combines wildcard origins with "
                    "credentialed requests."
                ),
                remediation_summary="Restrict CORS origins to trusted hosts.",
                remediation_diff="- origin: '*'\n+ origin: ['https://your-console.example']",
            )

        for index, line in enumerate(lines, start=1):
            if _is_comment(line):
                continue
            lowered = line.lower()

            # Named secret assignment (regex) with placeholder filtering. Skip
            # lines a more specific provider rule already flagged as a secret.
            assignment = SECRET_ASSIGNMENT_RE.search(line)
            if (
                assignment
                and index not in secret_lines
                and not _looks_like_placeholder(assignment.group("value"), line)
            ):
                name = assignment.group("name")
                value = assignment.group("value")
                secret_lines.add(index)
                emit(
                    source,
                    index,
                    title="Hardcoded secret or credential",
                    severity=Severity.high,
                    confidence="medium",
                    reachable=True,
                    cwe="CWE-798",
                    rule_id="SS-SECRET-GENERIC-001",
                    evidence=f'{name} = "{_mask_secret(value)}"',
                    description=(
                        "A secret-like variable is assigned a literal value. "
                        "Static scanners cannot prove whether it is live, so it "
                        "should be treated as exposed until rotated."
                    ),
                    remediation_summary=(
                        "Move the value to environment-backed secret storage "
                        "and rotate any deployed credential."
                    ),
                    remediation_diff=(
                        f'- {name} = "{_mask_secret(value)}"\n'
                        f'+ {name} = os.environ["{name.upper().replace("-", "_")}"]'
                    ),
                )

            # Shannon-entropy secret detection (Stage 02: entropy >= threshold).
            if (
                not is_lockfile
                and index not in secret_lines
                and ("=" in line or ":" in line)
                and "://" not in line
                and ("\"" in line or "'" in line)
            ):
                for token, entropy in high_entropy_tokens(line, entropy_threshold):
                    if _looks_like_placeholder(token, line):
                        continue
                    secret_lines.add(index)
                    emit(
                        source,
                        index,
                        title="High-entropy string resembling a secret",
                        severity=Severity.medium,
                        confidence="low",
                        reachable=True,
                        cwe="CWE-798",
                        rule_id="SS-SECRET-ENTROPY-001",
                        evidence=line.replace(token, _mask_secret(token)).strip(),
                        description=(
                            f"A high-entropy token (Shannon entropy {entropy} "
                            "bits/char) was found. High-entropy literals are "
                            "frequently leaked API keys or tokens."
                        ),
                        remediation_summary=(
                            "Confirm whether this is a credential; if so, rotate "
                            "it and load it from a managed secret store."
                        ),
                        remediation_diff="- hardcoded high-entropy value\n+ managed secret reference",
                    )
                    break

            sql_sink = (
                ".execute(" in lowered
                or "db.query(" in lowered
                or ".raw(" in lowered
                or "sequelize.query(" in lowered
            )
            if (
                sql_sink
                and SQL_KEYWORD_RE.search(line)
                and (
                    " + " in line
                    or ".format(" in lowered
                    or "f\"" in line
                    or "f'" in line
                    or "${" in line
                    or "req." in lowered
                    or "request." in lowered
                )
            ):
                emit(
                    source,
                    index,
                    title="SQL query composed with dynamic input",
                    severity=Severity.high,
                    confidence="high",
                    reachable=True,
                    cwe="CWE-89",
                    rule_id="SS-TAINT-SQL-001",
                    evidence=line.strip(),
                    description=(
                        "A SQL execution sink is fed a dynamically composed "
                        "query. Use parameter binding instead of string "
                        "composition."
                    ),
                    remediation_summary="Replace string-built SQL with a parameterized query.",
                    remediation_diff=(
                        "- db.execute(\"SELECT ... \" + user_input)\n"
                        "+ db.execute(\"SELECT ... WHERE id = ?\", [user_input])"
                    ),
                    remediation_validated=True,
                    path=[f"{source.relative}:{index}", "SQL sink", "Dynamic input"],
                )

            command_sink = (
                "os.system(" in lowered
                or "subprocess." in lowered
                or "child_process.exec" in lowered
                or " exec(" in lowered
            )
            if command_sink and (
                "shell=true" in lowered
                or " + " in line
                or "req." in lowered
                or "request." in lowered
                or "${" in line
            ):
                emit(
                    source,
                    index,
                    title="Command execution uses dynamic input",
                    severity=Severity.critical,
                    confidence="high",
                    reachable=True,
                    cwe="CWE-78",
                    rule_id="SS-TAINT-CMD-001",
                    evidence=line.strip(),
                    description=(
                        "A command execution sink appears to receive dynamic "
                        "input. Avoid shells and pass validated arguments as an "
                        "array."
                    ),
                    remediation_summary=(
                        "Use an argument array with shell disabled and validate "
                        "all user-controlled values."
                    ),
                    remediation_diff=(
                        "- subprocess.run(command, shell=True)\n"
                        "+ subprocess.run([binary, safe_arg], shell=False, check=True)"
                    ),
                )

            if ("eval(" in lowered or re.search(r"\bexec\(", lowered)) and (
                "request." in lowered or "req." in lowered or "input(" in lowered
            ):
                emit(
                    source,
                    index,
                    title="Dynamic code evaluation from user input",
                    severity=Severity.critical,
                    confidence="high",
                    reachable=True,
                    cwe="CWE-95",
                    rule_id="SS-TAINT-EVAL-001",
                    evidence=line.strip(),
                    description=(
                        "User-controlled input appears to reach eval or exec. "
                        "This can become arbitrary code execution."
                    ),
                    remediation_summary=(
                        "Replace dynamic evaluation with a constrained parser "
                        "or explicit dispatch table."
                    ),
                    remediation_diff="- eval(user_input)\n+ dispatch[validated_action]()",
                )

            if (
                "jwt.decode(" in lowered
                and ("verify=false" in lowered or "verify_signature" in lowered)
                and "false" in lowered
            ):
                emit(
                    source,
                    index,
                    title="JWT verification disabled",
                    severity=Severity.high,
                    confidence="high",
                    reachable=True,
                    cwe="CWE-347",
                    rule_id="SS-AUTH-JWT-VERIFY-001",
                    evidence=line.strip(),
                    description=(
                        "JWT claims are decoded without signature verification. "
                        "Attackers can forge tokens if this path is used for "
                        "authorization."
                    ),
                    remediation_summary="Require signature verification and pin allowed algorithms.",
                    remediation_diff=(
                        "- jwt.decode(token, options={\"verify_signature\": False})\n"
                        "+ jwt.decode(token, key, algorithms=[\"RS256\"])"
                    ),
                    remediation_validated=True,
                )

    return findings


def _apply_suppressions(
    findings: list[Finding], config: ScopeConfig
) -> list[Finding]:
    if not config.suppressions:
        return findings
    return [
        finding
        for finding in findings
        if config.is_suppressed(rule_id=finding.rule_id, file=finding.file) is None
    ]


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    deduped: dict[tuple[str, str, int], Finding] = {}
    for finding in findings:
        key = (finding.rule_id, finding.file, finding.line)
        current = deduped.get(key)
        if current is None or finding.score > current.score:
            deduped[key] = finding
    return sorted(
        deduped.values(),
        key=lambda finding: (
            SEVERITY_RANK[finding.severity],
            finding.score,
            finding.reachable,
            finding.id,
        ),
        reverse=True,
    )[:300]


def _language_summary(profile: RepositoryProfile) -> str:
    if not profile.languages:
        return "No supported source files found"
    top = sorted(profile.languages.items(), key=lambda item: item[1], reverse=True)[:3]
    languages = " / ".join(f"{name} {count}" for name, count in top)
    return f"{languages} files - {profile.loc:,} nonblank LOC"


def _stage(
    number: int,
    name: str,
    short_name: str,
    contract: str,
    detail: str,
    duration_ms: int,
) -> ScanStage:
    return ScanStage(
        number=number,
        name=name,
        short_name=short_name,
        contract=contract,
        status="complete",
        duration_ms=max(1, duration_ms),
        detail=detail,
    )


def _make_stages(
    profile: RepositoryProfile,
    findings: list[Finding],
    durations: list[int],
    verdict: str,
    rulepack: RulePack,
    osv_count: int,
) -> list[ScanStage]:
    reachable = sum(finding.reachable for finding in findings)
    fix_ready = sum(finding.remediation.validated for finding in findings)
    return [
        _stage(
            1,
            "Repository Ingestion & Project Profiling",
            "Ingestion",
            "ProjectProfile",
            _language_summary(profile),
            durations[0],
        ),
        _stage(
            2,
            "Multi-Vector Extraction",
            "Extraction",
            "ExtractedGraph",
            (
                f"{profile.file_count:,} files scanned - "
                f"{len(profile.dependencies)} dependencies - "
                f"{len(profile.imports)} imports"
            ),
            durations[1],
        ),
        _stage(
            3,
            "Analysis Engine",
            "Analysis",
            "Finding[]",
            (
                f"{len(findings)} findings from rule pack {rulepack.version} "
                f"+ {osv_count} OSV advisories"
            ),
            durations[2],
        ),
        _stage(
            4,
            "Risk Correlation & Prioritization",
            "Correlation",
            "RankedFinding[]",
            f"{reachable} reachable findings prioritized by severity and context",
            durations[3],
        ),
        _stage(
            5,
            "Remediation Guidance",
            "Remediation",
            "PatchHint[]",
            f"{fix_ready} fixes are mechanically safe suggestions",
            durations[4],
        ),
        _stage(
            6,
            "Reporting & Output Layer",
            "Reporting",
            "SARIF · JSON · GraphQL",
            "SARIF 2.1.0, REST, and GraphQL outputs generated with evidence",
            durations[5],
        ),
        _stage(
            7,
            "CI/CD & Continuous Feedback",
            "CI + Feedback",
            "Verdict",
            f"Merge gate evaluated: {verdict}",
            durations[6],
        ),
    ]


def _scan_verdict(findings: list[Finding], fail_on: Severity) -> str:
    threshold = SEVERITY_RANK[fail_on]
    blocking = any(
        finding.reachable and SEVERITY_RANK[finding.severity] >= threshold
        for finding in findings
    )
    warning = any(SEVERITY_RANK[finding.severity] >= threshold for finding in findings)
    if blocking:
        return "fail"
    if warning:
        return "warn"
    return "pass"


def _scan_score(summary: ScanSummary) -> int:
    return max(
        5,
        min(
            100,
            100
            - summary.critical * 18
            - summary.high * 9
            - summary.medium * 4
            - summary.low * 2
            - round(summary.reachable * 1.2),
        ),
    )


def build_scan(request: ScanRequest, now: datetime | None = None) -> Scan:
    created_at = now or datetime.now(timezone.utc)
    timings: list[int] = []
    osv_count = 0

    with tempfile.TemporaryDirectory(prefix="securescope-") as temp_dir:
        workspace = Path(temp_dir)

        start = time.perf_counter()
        root = _materialize_repository(request.repository, request.branch, workspace)
        config = load_config(root)
        offline = config.osv_offline or os.environ.get("SECURESCOPE_OFFLINE") == "1"
        rulepack = load_rulepack(root)
        profile = _profile_repository(root, config.ignore)
        commit = _resolve_commit(root, profile)
        timings.append(round((time.perf_counter() - start) * 1000))

        start = time.perf_counter()
        dependencies = profile.dependencies
        imports = profile.imports
        _ = (dependencies, imports)
        timings.append(round((time.perf_counter() - start) * 1000))

        start = time.perf_counter()
        osv_results, osv_covered = _osv_findings(
            profile.dependencies, profile.imports, offline=offline
        )
        osv_count = len(osv_results)
        findings = list(osv_results)
        findings.extend(
            _dependency_findings(
                profile.dependencies,
                profile.imports,
                rulepack.dependency_rules,
                skip=osv_covered,
            )
        )
        findings.extend(
            _source_findings(
                profile, commit, rulepack.pattern_rules, config.entropy_threshold
            )
        )
        timings.append(round((time.perf_counter() - start) * 1000))

        start = time.perf_counter()
        findings = _apply_suppressions(findings, config)
        findings = _dedupe_findings(findings)
        timings.append(round((time.perf_counter() - start) * 1000))

        start = time.perf_counter()
        fix_ready = sum(finding.remediation.validated for finding in findings)
        _ = fix_ready
        timings.append(round((time.perf_counter() - start) * 1000))

        start = time.perf_counter()
        counts = {severity: 0 for severity in Severity}
        for finding in findings:
            counts[finding.severity] += 1
        summary = ScanSummary(
            critical=counts[Severity.critical],
            high=counts[Severity.high],
            medium=counts[Severity.medium],
            low=counts[Severity.low],
            reachable=sum(finding.reachable for finding in findings),
            fix_ready=sum(finding.remediation.validated for finding in findings),
        )
        verdict = _scan_verdict(findings, request.fail_on)
        timings.append(round((time.perf_counter() - start) * 1000))

        start = time.perf_counter()
        score = _scan_score(summary)
        timings.append(round((time.perf_counter() - start) * 1000))

        stages = _make_stages(profile, findings, timings, verdict, rulepack, osv_count)

    elapsed_ms = sum(stage.duration_ms or 0 for stage in stages)
    scan_id = hashlib.sha256(
        f"{request.repository}:{request.branch}:{commit}:{created_at.isoformat()}".encode()
    ).hexdigest()[:12].upper()

    return Scan(
        id=f"scan_{scan_id}",
        repository=request.repository,
        branch=request.branch,
        commit=commit,
        created_at=created_at,
        completed_at=created_at + timedelta(milliseconds=elapsed_ms),
        status="complete",
        verdict=verdict,  # type: ignore[arg-type]
        fail_on=request.fail_on,
        score=score,
        summary=summary,
        stages=stages,
        findings=findings,
    )
