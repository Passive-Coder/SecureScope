"""Wiring tests for the two dashboard-facing DAST features:

1. Developer-uploaded YAML (custom rule pack + gate config) is written into the
   materialised repo so the existing loaders actually apply it.
2. A scan request can switch on the dynamic sandbox, pick the engine, and the
   resulting :class:`DastReport` (engine + lifecycle + log) is attached to the
   scan that powers the interactive live view.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from app.config import DastConfig
from app.dast.controller import DastResult
from app.models import ScanRequest
from app.pipeline import (
    _apply_request_dast_overrides,
    _apply_uploaded_yaml,
    _dast_attacks_run,
    _dast_lifecycle,
    build_scan,
)


# --------------------------------------------------------------------------- #
# Uploaded YAML is persisted where the loaders expect it
# --------------------------------------------------------------------------- #
class TestUploadedYaml:
    def test_writes_both_files(self, tmp_path: Path):
        req = ScanRequest(
            repository="https://example.com/a.git",
            rules_yaml="version: custom\npattern_rules: []\n",
            config_yaml="fail_on: critical\n",
        )
        _apply_uploaded_yaml(tmp_path, req)
        assert (tmp_path / "securescope.yml").read_text() == "fail_on: critical\n"
        assert (tmp_path / ".securescope" / "rules.yml").exists()

    def test_absent_uploads_write_nothing(self, tmp_path: Path):
        req = ScanRequest(repository="https://example.com/a.git")
        _apply_uploaded_yaml(tmp_path, req)
        assert not (tmp_path / "securescope.yml").exists()
        assert not (tmp_path / ".securescope").exists()


# --------------------------------------------------------------------------- #
# Request-driven DAST overrides
# --------------------------------------------------------------------------- #
class TestRequestDastOverrides:
    def test_sandbox_off_is_noop(self):
        cfg = DastConfig()
        _apply_request_dast_overrides(
            cfg, ScanRequest(repository="https://example.com/a.git", sandbox=False)
        )
        assert cfg.enabled is False

    def test_firecracker_request_enables_and_selects_engine(self):
        cfg = DastConfig()
        req = ScanRequest(
            repository="https://example.com/a.git",
            sandbox=True,
            sandbox_engine="firecracker",
            attack_injection=True,
            attacks=["sql_injection", "dos_flood"],
        )
        _apply_request_dast_overrides(cfg, req)
        assert cfg.enabled is True
        assert cfg.sandbox == "firecracker"
        assert cfg.attack_injection is True
        assert cfg.attacks == ["sql_injection", "dos_flood"]


# --------------------------------------------------------------------------- #
# Lifecycle + attack derivation from the audit log
# --------------------------------------------------------------------------- #
class TestLifecycle:
    def _result(self, scanner_ran: bool) -> DastResult:
        return DastResult(
            findings=[], target_healthy=False, scanner_ran=scanner_ran,
            duration_ms=1, warnings=[], logs=[],
        )

    def test_docker_single_step(self):
        steps = _dast_lifecycle(DastConfig(sandbox="docker"), self._result(True), [])
        assert len(steps) == 1 and steps[0].status == "done"

    def test_firecracker_unavailable_marks_boot_skipped(self):
        logs = ["Firecracker microVM unavailable: KVM not present on Linux."]
        steps = _dast_lifecycle(
            DastConfig(sandbox="firecracker"), self._result(False), logs
        )
        by_key = {s.key: s.status for s in steps}
        assert by_key["boot"] == "skipped"
        assert by_key["attack"] == "skipped"

    def test_firecracker_success_marks_attack_done(self):
        logs = [
            "Provisioning base rootfs with the repository.",
            "Booting Firecracker microVM (2 vCPU, 1024 MiB).",
            "Guest application is up. Beginning attack injection.",
            "Attack harness complete.",
        ]
        steps = _dast_lifecycle(
            DastConfig(sandbox="firecracker"), self._result(True), logs
        )
        by_key = {s.key: s.status for s in steps}
        assert by_key["boot"] == "done"
        assert by_key["attack"] == "done"

    def test_attacks_run_prefers_configured_list(self):
        cfg = DastConfig(sandbox="firecracker", attack_injection=True,
                         attacks=["ssrf", "sql_injection"])
        assert _dast_attacks_run(cfg, []) == ["ssrf", "sql_injection"]


# --------------------------------------------------------------------------- #
# End-to-end: uploaded rule fires, and the sandbox report is attached
# --------------------------------------------------------------------------- #
def _local_repo(root: Path) -> Path:
    (root / "requirements.txt").write_text("flask==2.0.0\n", encoding="utf-8")
    (root / "handler.py").write_text(
        "def run():\n    danger_marker_xyz = compute()\n    return danger_marker_xyz\n",
        encoding="utf-8",
    )
    return root


def test_uploaded_rule_pack_produces_finding(tmp_path: Path):
    repo = _local_repo(tmp_path)
    custom_rules = (
        "version: custom-1\n"
        "pattern_rules:\n"
        "  - rule_id: CUSTOM-MARKER-001\n"
        "    title: Forbidden marker present\n"
        "    description: The repo contains a forbidden marker token.\n"
        "    severity: high\n"
        "    cwe: CWE-1004\n"
        "    languages: [py]\n"
        "    any_substring: [danger_marker_xyz]\n"
    )
    request = ScanRequest(repository=str(repo), offline=True, rules_yaml=custom_rules)
    scan = build_scan(request, now=datetime(2026, 7, 6, tzinfo=timezone.utc))
    assert any(f.rule_id == "CUSTOM-MARKER-001" for f in scan.findings)


def test_sandbox_request_attaches_dast_report(tmp_path: Path, monkeypatch):
    repo = _local_repo(tmp_path)

    captured: dict[str, object] = {}

    def fake_run_dast_scan(*, repo_root, config, offline=False, log_sink=None):
        captured["sandbox"] = config.sandbox
        if log_sink:
            log_sink("Firecracker microVM unavailable: KVM not present.")
        return DastResult(
            findings=[], target_healthy=False, scanner_ran=False,
            duration_ms=7, warnings=["microVM unavailable"],
            logs=["Firecracker microVM unavailable: KVM not present."],
        )

    # ``build_scan`` does ``from .dast import run_dast_scan`` at call time, so
    # patch the attribute the package exposes.
    import app.dast as dast_pkg

    monkeypatch.setattr(dast_pkg, "run_dast_scan", fake_run_dast_scan)

    request = ScanRequest(
        repository=str(repo), offline=True,
        sandbox=True, sandbox_engine="firecracker", attack_injection=True,
    )
    scan = build_scan(request, now=datetime(2026, 7, 6, tzinfo=timezone.utc))
    assert captured["sandbox"] == "firecracker"
    assert scan.dast is not None
    assert scan.dast.engine == "firecracker"
    assert scan.dast.scanner_ran is False
    assert scan.dast.logs and "unavailable" in scan.dast.logs[0].lower()
    # Lifecycle reflects a skipped boot on a non-KVM host.
    boot = next(s for s in scan.dast.lifecycle if s.key == "boot")
    assert boot.status == "skipped"
