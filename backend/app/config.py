"""Project-level configuration: securescope.yml, ignore files, suppressions.

Covers the Stage 01 ``.securescopeignore`` inventory filter, the Stage 04
``.securescope/suppress.yml`` suppression list, and the Stage 07
``securescope.yml`` gate configuration. PyYAML is used when available; a small
fallback keeps the scanner functional if it is not installed.
"""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

try:  # pragma: no cover - exercised indirectly
    import yaml  # type: ignore

    _HAVE_YAML = True
except Exception:  # pragma: no cover
    yaml = None  # type: ignore
    _HAVE_YAML = False


CONFIG_NAMES = ("securescope.yml", "securescope.yaml", ".securescope.yml")
IGNORE_NAMES = (".gitignore", ".securescopeignore")
SUPPRESS_PATHS = (".securescope/suppress.yml", ".securescope/suppress.yaml", "suppress.yml")

VALID_FAIL_ON = {"critical", "high", "medium", "low", "none"}


def _load_yaml(text: str) -> dict:
    if _HAVE_YAML:
        try:
            data = yaml.safe_load(text)  # type: ignore[union-attr]
        except Exception:
            return {}
        return data if isinstance(data, dict) else {}
    return _mini_yaml(text)


def _mini_yaml(text: str) -> dict:
    """Tiny one-level YAML reader used only when PyYAML is unavailable.

    Supports ``key: value`` and ``key:`` followed by ``- item`` lists, which is
    all the SecureScope config files require.
    """
    result: dict[str, object] = {}
    current_list: list[str] | None = None
    current_key: str | None = None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if line.lstrip().startswith("- ") and current_key is not None:
            value = line.lstrip()[2:].strip().strip("'\"")
            if current_list is None:
                current_list = []
                result[current_key] = current_list
            current_list.append(value)
            continue
        if ":" in line and not line.startswith(" "):
            key, _, value = line.partition(":")
            key = key.strip()
            value = value.strip().strip("'\"")
            current_key = key
            current_list = None
            if value:
                result[key] = value
            else:
                result[key] = []
    return result


@dataclass
class Suppression:
    rule_id: str | None = None
    path: str | None = None
    reason: str = ""

    def matches(self, *, rule_id: str, file: str) -> bool:
        if self.rule_id and self.rule_id != rule_id and self.rule_id != "*":
            return False
        if self.path and not (
            fnmatch.fnmatch(file, self.path) or file.startswith(self.path.rstrip("*"))
        ):
            return False
        return bool(self.rule_id or self.path)


@dataclass
class DastConfig:
    """Configuration for the optional DAST (Dynamic Application Security Testing) stage.

    DAST is only activated when ``enabled`` is ``True`` **and** the user has
    explicitly opted in via ``securescope.yml``.  The target application is built
    from the user-provided Dockerfile, executed inside an isolated Docker
    network with no egress, and probed by the configured scanner engine.
    """

    enabled: bool = False
    dockerfile: str = "Dockerfile"
    target_port: int = 8080
    startup_timeout: int = 30
    scan_timeout: int = 300
    scanner: str = "nuclei"  # nuclei | zap | custom
    templates: list[str] = field(default_factory=list)
    healthcheck_path: str = "/health"
    healthcheck_status: int = 200
    memory_limit: str = "512m"
    cpu_limit: float = 1.0
    env: dict[str, str] = field(default_factory=dict)

    # --- Sandbox engine selection --------------------------------------- #
    # ``docker`` (default, hardened container) or ``firecracker`` (microVM).
    sandbox: str = "docker"
    allow_docker_fallback: bool = True

    # --- Attack-injection harness --------------------------------------- #
    attack_injection: bool = False
    attacks: list[str] = field(default_factory=list)
    attack_seeds: list[str] = field(default_factory=list)
    dos_requests: int = 200

    # --- Firecracker microVM assets ------------------------------------- #
    fc_kernel_image: str = ""
    fc_rootfs_image: str = ""
    fc_start_command: str = ""
    fc_vcpus: int = 2
    fc_mem_mib: int = 1024
    fc_remote_host: str = ""
    fc_remote_port: int = 22
    fc_remote_identity_file: str = ""
    fc_remote_workspace: str = "/tmp/securescope-firecracker"
    fc_remote_python: str = "python3"


@dataclass
class ScopeConfig:
    fail_on: str = "high"
    ignore: list[str] = field(default_factory=list)
    suppressions: list[Suppression] = field(default_factory=list)
    osv_offline: bool = False
    entropy_threshold: float = 4.5
    paths_excluded: list[str] = field(default_factory=list)
    validation_command: str | None = None
    dast: DastConfig = field(default_factory=DastConfig)

    def is_suppressed(self, *, rule_id: str, file: str) -> Suppression | None:
        for suppression in self.suppressions:
            if suppression.matches(rule_id=rule_id, file=file):
                return suppression
        return None


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def load_ignore_patterns(root: Path) -> list[str]:
    patterns: list[str] = []
    for name in IGNORE_NAMES:
        text = _read(root / name)
        if not text:
            continue
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if line and not line.startswith("!"):
                patterns.append(line)
    return patterns


def load_suppressions(root: Path) -> list[Suppression]:
    for candidate in SUPPRESS_PATHS:
        text = _read(root / candidate)
        if not text:
            continue
        data = _load_yaml(text)
        items = data.get("suppress") or data.get("suppressions") or []
        result: list[Suppression] = []
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    result.append(
                        Suppression(
                            rule_id=str(item["rule_id"]) if item.get("rule_id") else None,
                            path=str(item["path"]) if item.get("path") else None,
                            reason=str(item.get("reason", "")),
                        )
                    )
                elif isinstance(item, str):
                    result.append(Suppression(rule_id=item))
        if result:
            return result
    return []


def _parse_dast_config(data: dict) -> DastConfig:
    """Parse the ``dast:`` block from securescope.yml into a :class:`DastConfig`."""
    raw = data.get("dast")
    if not isinstance(raw, dict):
        cfg = DastConfig()
        _apply_firecracker_env(cfg)
        return cfg
    cfg = DastConfig()
    if isinstance(raw.get("enabled"), bool):
        cfg.enabled = raw["enabled"]
    if isinstance(raw.get("dockerfile"), str) and raw["dockerfile"].strip():
        cfg.dockerfile = raw["dockerfile"].strip()
    if isinstance(raw.get("target_port"), int):
        cfg.target_port = raw["target_port"]
    if isinstance(raw.get("startup_timeout"), int):
        cfg.startup_timeout = max(5, min(120, raw["startup_timeout"]))
    if isinstance(raw.get("scan_timeout"), int):
        cfg.scan_timeout = max(30, min(900, raw["scan_timeout"]))
    if isinstance(raw.get("scanner"), str) and raw["scanner"] in {"nuclei", "zap", "custom"}:
        cfg.scanner = raw["scanner"]
    templates = raw.get("templates")
    if isinstance(templates, list):
        cfg.templates = [str(t) for t in templates if isinstance(t, str)]
    healthcheck = raw.get("healthcheck")
    if isinstance(healthcheck, dict):
        if isinstance(healthcheck.get("path"), str):
            cfg.healthcheck_path = healthcheck["path"]
        if isinstance(healthcheck.get("expected_status"), int):
            cfg.healthcheck_status = healthcheck["expected_status"]
    if isinstance(raw.get("memory_limit"), str):
        cfg.memory_limit = raw["memory_limit"]
    if isinstance(raw.get("cpu_limit"), (int, float)):
        cfg.cpu_limit = float(raw["cpu_limit"])
    env = raw.get("env")
    if isinstance(env, dict):
        cfg.env = {str(k): str(v) for k, v in env.items()}

    # --- Sandbox engine ------------------------------------------------- #
    if raw.get("sandbox") in {"docker", "firecracker"}:
        cfg.sandbox = raw["sandbox"]  # unknown engines silently keep the default

    # --- Attack-injection harness --------------------------------------- #
    if isinstance(raw.get("attack_injection"), bool):
        cfg.attack_injection = raw["attack_injection"]
    attacks = raw.get("attacks")
    if isinstance(attacks, list):
        valid = valid_attack_ids()
        cfg.attacks = [str(a) for a in attacks if isinstance(a, str) and a in valid]
    seeds = raw.get("attack_seeds")
    if isinstance(seeds, list):
        cfg.attack_seeds = [str(s) for s in seeds if isinstance(s, str)]
    if isinstance(raw.get("dos_requests"), int):
        cfg.dos_requests = max(1, min(500, raw["dos_requests"]))

    # --- Firecracker microVM block -------------------------------------- #
    fc = raw.get("firecracker")
    if isinstance(fc, dict):
        if isinstance(fc.get("kernel_image"), str):
            cfg.fc_kernel_image = fc["kernel_image"].strip()
        if isinstance(fc.get("rootfs_image"), str):
            cfg.fc_rootfs_image = fc["rootfs_image"].strip()
        if isinstance(fc.get("start_command"), str):
            cfg.fc_start_command = fc["start_command"].strip()
        if isinstance(fc.get("vcpus"), int):
            cfg.fc_vcpus = max(1, min(8, fc["vcpus"]))
        if isinstance(fc.get("mem_mib"), int):
            cfg.fc_mem_mib = max(128, min(8192, fc["mem_mib"]))
        if isinstance(fc.get("allow_docker_fallback"), bool):
            cfg.allow_docker_fallback = fc["allow_docker_fallback"]
        if isinstance(fc.get("remote_host"), str):
            cfg.fc_remote_host = fc["remote_host"].strip()
        if isinstance(fc.get("remote_port"), int):
            cfg.fc_remote_port = max(1, min(65535, fc["remote_port"]))
        if isinstance(fc.get("remote_identity_file"), str):
            cfg.fc_remote_identity_file = fc["remote_identity_file"].strip()
        if isinstance(fc.get("remote_workspace"), str) and fc["remote_workspace"].strip():
            cfg.fc_remote_workspace = fc["remote_workspace"].strip()
        if isinstance(fc.get("remote_python"), str) and fc["remote_python"].strip():
            cfg.fc_remote_python = fc["remote_python"].strip()
    _apply_firecracker_env(cfg)
    return cfg


def _apply_firecracker_env(cfg: DastConfig) -> None:
    env = os.environ
    if env.get("SECURESCOPE_FIRECRACKER_REMOTE_HOST"):
        cfg.fc_remote_host = env["SECURESCOPE_FIRECRACKER_REMOTE_HOST"].strip()
    if env.get("SECURESCOPE_FIRECRACKER_REMOTE_IDENTITY_FILE"):
        cfg.fc_remote_identity_file = env["SECURESCOPE_FIRECRACKER_REMOTE_IDENTITY_FILE"].strip()
    if env.get("SECURESCOPE_FIRECRACKER_REMOTE_WORKSPACE"):
        cfg.fc_remote_workspace = env["SECURESCOPE_FIRECRACKER_REMOTE_WORKSPACE"].strip()
    if env.get("SECURESCOPE_FIRECRACKER_REMOTE_PYTHON"):
        cfg.fc_remote_python = env["SECURESCOPE_FIRECRACKER_REMOTE_PYTHON"].strip()
    try:
        if env.get("SECURESCOPE_FIRECRACKER_REMOTE_PORT"):
            cfg.fc_remote_port = max(1, min(65535, int(env["SECURESCOPE_FIRECRACKER_REMOTE_PORT"])))
    except ValueError:
        pass


def valid_attack_ids() -> frozenset[str]:
    """Canonical set of attack-injection probe ids (lazy to avoid import cycle)."""
    try:
        from .dast.attacks import DEFAULT_ATTACKS

        return frozenset(DEFAULT_ATTACKS)
    except Exception:  # pragma: no cover - dast optional at parse time
        return frozenset()


def load_config(root: Path) -> ScopeConfig:
    """Load securescope.yml + ignore + suppress for a repository root."""
    config = ScopeConfig()
    for name in CONFIG_NAMES:
        text = _read(root / name)
        if not text:
            continue
        data = _load_yaml(text)
        fail_on = str(data.get("fail_on") or data.get("failOn") or "high").lower()
        if fail_on in VALID_FAIL_ON:
            config.fail_on = fail_on
        ignore = data.get("ignore") or data.get("exclude") or []
        if isinstance(ignore, list):
            config.ignore.extend(str(item) for item in ignore)
        scan = data.get("scan") if isinstance(data.get("scan"), dict) else {}
        if isinstance(scan, dict):
            offline = scan.get("offline")
            if isinstance(offline, bool):
                config.osv_offline = offline
            threshold = scan.get("entropy_threshold")
            if isinstance(threshold, (int, float)):
                config.entropy_threshold = float(threshold)
            validation_command = scan.get("validation_command")
            if isinstance(validation_command, str) and validation_command.strip():
                config.validation_command = validation_command.strip()
        config.dast = _parse_dast_config(data)
        break

    config.ignore.extend(load_ignore_patterns(root))
    config.suppressions = load_suppressions(root)
    return config


def path_is_ignored(relative: str, patterns: list[str]) -> bool:
    if not patterns:
        return False
    normalized = relative.lstrip("./")
    for pattern in patterns:
        clean = pattern.rstrip("/")
        if fnmatch.fnmatch(normalized, pattern) or fnmatch.fnmatch(normalized, clean):
            return True
        # Directory-style patterns match any descendant path.
        if re.match(rf"^{re.escape(clean)}(/|$)", normalized):
            return True
        if pattern.endswith("/") and normalized.startswith(clean + "/"):
            return True
    return False
