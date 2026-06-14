"""Rule-pack loader for the Stage 03 analysis engine.

Loads ``rulepacks/securescope-core.yml`` (and an optional per-repo
``.securescope/rules.yml``) into typed rule objects. Falls back to a built-in
dependency baseline if PyYAML or the pack file is unavailable, so software
composition analysis always works offline.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .models import Severity

try:  # pragma: no cover
    import yaml  # type: ignore

    _HAVE_YAML = True
except Exception:  # pragma: no cover
    yaml = None  # type: ignore
    _HAVE_YAML = False

CORE_RULEPACK = Path(__file__).resolve().parent / "rulepacks" / "securescope-core.yml"
REPO_RULEPACK = ".securescope/rules.yml"


@dataclass(frozen=True)
class DependencyRule:
    ecosystem: str
    package: str
    fixed_version: str
    severity: Severity
    cwe: str
    rule_id: str
    title: str
    description: str


@dataclass(frozen=True)
class PatternRule:
    rule_id: str
    title: str
    description: str
    severity: Severity
    cwe: str
    confidence: str = "medium"
    languages: tuple[str, ...] = ()
    all_substring: tuple[str, ...] = ()
    any_substring: tuple[str, ...] = ()
    none_substring: tuple[str, ...] = ()
    regex: re.Pattern[str] | None = None
    mask: bool = False
    skip_comments: bool = False
    validated: bool = False
    remediation_summary: str = ""
    remediation_diff: str = ""

    def matches_language(self, suffix: str) -> bool:
        if not self.languages:
            return True
        return suffix.lstrip(".").lower() in self.languages

    def match(self, line: str) -> re.Match[str] | bool | None:
        lowered = line.lower()
        if self.all_substring and not all(tok in lowered for tok in self.all_substring):
            return None
        if self.none_substring and any(tok in lowered for tok in self.none_substring):
            return None
        any_ok = (not self.any_substring) or any(
            tok in lowered for tok in self.any_substring
        )
        regex_match = self.regex.search(line) if self.regex else None
        if self.regex is not None:
            if not regex_match:
                return None
            if not any_ok:
                return None
            return regex_match
        if not any_ok:
            return None
        # Require at least one positive condition to have been declared.
        if not (self.any_substring or self.all_substring):
            return None
        return True


@dataclass
class RulePack:
    version: str = "v0"
    dependency_rules: list[DependencyRule] = field(default_factory=list)
    pattern_rules: list[PatternRule] = field(default_factory=list)


def _severity(value: str) -> Severity:
    try:
        return Severity(value.strip().lower())
    except ValueError:
        return Severity.medium


def _parse_dependency_rules(items: list) -> list[DependencyRule]:
    rules: list[DependencyRule] = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        try:
            rules.append(
                DependencyRule(
                    ecosystem=str(item["ecosystem"]).lower(),
                    package=str(item["package"]).lower(),
                    fixed_version=str(item["fixed_version"]),
                    severity=_severity(str(item["severity"])),
                    cwe=str(item.get("cwe", "CWE-1395")),
                    rule_id=str(item["rule_id"]),
                    title=str(item["title"]),
                    description=str(item["description"]).strip(),
                )
            )
        except KeyError:
            continue
    return rules


def _parse_pattern_rules(items: list) -> list[PatternRule]:
    rules: list[PatternRule] = []
    for item in items or []:
        if not isinstance(item, dict):
            continue
        try:
            raw_regex = item.get("regex")
            compiled = re.compile(raw_regex) if raw_regex else None
            rules.append(
                PatternRule(
                    rule_id=str(item["rule_id"]),
                    title=str(item["title"]),
                    description=str(item["description"]).strip(),
                    severity=_severity(str(item["severity"])),
                    cwe=str(item.get("cwe", "CWE-693")),
                    confidence=str(item.get("confidence", "medium")),
                    languages=tuple(
                        str(lang).lstrip(".").lower()
                        for lang in item.get("languages", [])
                    ),
                    all_substring=tuple(
                        str(s).lower() for s in item.get("all_substring", [])
                    ),
                    any_substring=tuple(
                        str(s).lower() for s in item.get("any_substring", [])
                    ),
                    none_substring=tuple(
                        str(s).lower() for s in item.get("none_substring", [])
                    ),
                    regex=compiled,
                    mask=bool(item.get("mask", False)),
                    skip_comments=bool(item.get("skip_comments", False)),
                    validated=bool(item.get("validated", False)),
                    remediation_summary=str(item.get("remediation_summary", "")),
                    remediation_diff=str(item.get("remediation_diff", "")),
                )
            )
        except (KeyError, re.error):
            continue
    return rules


def _load_yaml_file(path: Path) -> dict | None:
    if not _HAVE_YAML:
        return None
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))  # type: ignore[union-attr]
    except Exception:  # noqa: BLE001 - any parse/IO error degrades gracefully
        return None
    return data if isinstance(data, dict) else None


# Minimal offline fallback so SCA works even without PyYAML or the pack file.
_FALLBACK_DEPENDENCY_RULES = [
    DependencyRule("python", "django", "4.2.16", Severity.high, "CWE-89",
                   "SS-SCA-PY-DJANGO-001", "Vulnerable Django release range",
                   "The declared Django version is below a maintained security floor."),
    DependencyRule("python", "flask", "2.2.5", Severity.medium, "CWE-20",
                   "SS-SCA-PY-FLASK-001", "Outdated Flask dependency",
                   "The Flask version is below the security baseline used by this scanner."),
    DependencyRule("python", "jinja2", "3.1.4", Severity.critical, "CWE-1336",
                   "SS-SCA-PY-JINJA2-001", "Vulnerable Jinja2 template engine",
                   "The declared Jinja2 version is below the hardened 3.1.4 release."),
    DependencyRule("python", "pyyaml", "6.0.1", Severity.high, "CWE-502",
                   "SS-SCA-PY-PYYAML-001", "Unsafe PyYAML release range",
                   "The declared PyYAML version is below the scanner baseline."),
    DependencyRule("python", "python-multipart", "0.0.9", Severity.high, "CWE-400",
                   "SS-SCA-PY-MULTIPART-001", "Multipart parser below security baseline",
                   "The multipart parser is below the hardened release used by this scanner."),
    DependencyRule("python", "requests", "2.32.0", Severity.medium, "CWE-295",
                   "SS-SCA-PY-REQUESTS-001", "Outdated Requests dependency",
                   "The Requests version is below the scanner security baseline."),
    DependencyRule("python", "urllib3", "1.26.19", Severity.high, "CWE-295",
                   "SS-SCA-PY-URLLIB3-001", "Vulnerable urllib3 release range",
                   "The declared urllib3 version is below a security-fixed baseline."),
    DependencyRule("npm", "axios", "1.6.8", Severity.high, "CWE-918",
                   "SS-SCA-NPM-AXIOS-001", "Vulnerable Axios release range",
                   "The declared Axios version is below the scanner security baseline."),
    DependencyRule("npm", "express", "4.18.3", Severity.medium, "CWE-20",
                   "SS-SCA-NPM-EXPRESS-001", "Outdated Express dependency",
                   "The Express version is below the scanner security baseline."),
    DependencyRule("npm", "jsonwebtoken", "9.0.0", Severity.high, "CWE-347",
                   "SS-SCA-NPM-JWT-001", "Vulnerable JSON Web Token library",
                   "The jsonwebtoken version is below the hardened 9.x release line."),
    DependencyRule("npm", "lodash", "4.17.21", Severity.high, "CWE-1321",
                   "SS-SCA-NPM-LODASH-001", "Prototype pollution in lodash release range",
                   "The declared lodash version is below 4.17.21."),
    DependencyRule("npm", "minimist", "1.2.6", Severity.high, "CWE-1321",
                   "SS-SCA-NPM-MINIMIST-001", "Prototype pollution in minimist release range",
                   "The declared minimist version is below 1.2.6."),
]


@lru_cache(maxsize=1)
def load_core_rulepack() -> RulePack:
    data = _load_yaml_file(CORE_RULEPACK)
    if not data:
        return RulePack(version="fallback", dependency_rules=list(_FALLBACK_DEPENDENCY_RULES))
    pack = RulePack(
        version=str(data.get("version", "v0")),
        dependency_rules=_parse_dependency_rules(data.get("dependency_rules", [])),
        pattern_rules=_parse_pattern_rules(data.get("pattern_rules", [])),
    )
    if not pack.dependency_rules:
        pack.dependency_rules = list(_FALLBACK_DEPENDENCY_RULES)
    return pack


def load_rulepack(repo_root: Path | None = None) -> RulePack:
    """Load the core pack and merge any repo-local rule additions."""
    core = load_core_rulepack()
    merged = RulePack(
        version=core.version,
        dependency_rules=list(core.dependency_rules),
        pattern_rules=list(core.pattern_rules),
    )
    if repo_root is not None:
        repo_data = _load_yaml_file(repo_root / REPO_RULEPACK)
        if repo_data:
            merged.dependency_rules.extend(
                _parse_dependency_rules(repo_data.get("dependency_rules", []))
            )
            merged.pattern_rules.extend(
                _parse_pattern_rules(repo_data.get("pattern_rules", []))
            )
            if repo_data.get("version"):
                merged.version = str(repo_data["version"])
    return merged
