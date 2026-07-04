"""Unit tests for the DAST engine.

All Docker interactions are mocked — these tests verify the orchestration
logic, Nuclei output parsing, and finding conversion without requiring
a Docker daemon.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from app.config import DastConfig
from app.dast.controller import DastResult, run_dast_scan
from app.dast.findings import nuclei_results_to_findings, _finding_id
from app.dast.nuclei import NucleiResult, parse_nuclei_output, _infer_cwe


# ---------------------------------------------------------------------------
# Nuclei output parser tests
# ---------------------------------------------------------------------------


SAMPLE_NUCLEI_JSONL = """{"template-id":"xss-reflected","info":{"name":"Reflected XSS","severity":"high","description":"Reflected cross-site scripting found.","tags":["xss","owasp"],"reference":["https://owasp.org/xss"]},"matched-at":"http://target:8080/search?q=<script>","matcher-name":"body","host":"http://target:8080","ip":"172.18.0.2","timestamp":"2026-06-29T12:00:00Z","curl-command":"curl 'http://target:8080/search?q=<script>'"}
{"template-id":"missing-hsts","info":{"name":"Missing HSTS Header","severity":"info","description":"The Strict-Transport-Security header is missing.","tags":["misconfig","hsts"],"reference":[]},"matched-at":"http://target:8080/","matcher-name":"header","host":"http://target:8080","ip":"172.18.0.2","timestamp":"2026-06-29T12:00:01Z","curl-command":"curl -I 'http://target:8080/'"}
not-json-line
{"template-id":"sqli-error-based","info":{"name":"SQL Injection (Error Based)","severity":"critical","description":"Error-based SQL injection detected.","tags":["sqli","cve"],"reference":["https://cwe.mitre.org/data/definitions/89.html"]},"matched-at":"http://target:8080/api/users?id=1'","matcher-name":"body","host":"http://target:8080","ip":"172.18.0.2","timestamp":"2026-06-29T12:00:02Z","curl-command":"curl 'http://target:8080/api/users?id=1\\u0027'"}
"""


class TestNucleiParser:
    def test_parse_valid_output(self):
        results = parse_nuclei_output(SAMPLE_NUCLEI_JSONL)
        # 3 valid JSON lines, 1 invalid line skipped
        assert len(results) == 3

    def test_parse_empty_output(self):
        assert parse_nuclei_output("") == []
        assert parse_nuclei_output("   ") == []

    def test_result_fields(self):
        results = parse_nuclei_output(SAMPLE_NUCLEI_JSONL)
        xss = results[0]
        assert xss.template_id == "xss-reflected"
        assert xss.name == "Reflected XSS"
        assert xss.severity == "high"
        assert xss.matched_at == "http://target:8080/search?q=<script>"
        assert "xss" in xss.tags
        assert xss.host == "http://target:8080"

    def test_severity_mapping(self):
        results = parse_nuclei_output(SAMPLE_NUCLEI_JSONL)
        assert results[0].severity == "high"      # high -> high
        assert results[1].severity == "low"        # info -> low
        assert results[2].severity == "critical"   # critical -> critical

    def test_cwe_inference(self):
        results = parse_nuclei_output(SAMPLE_NUCLEI_JSONL)
        assert results[0].cwe == "CWE-79"   # xss
        assert results[1].cwe == "CWE-319"  # hsts
        assert results[2].cwe == "CWE-89"   # sqli

    def test_skips_malformed_lines(self):
        output = "not-json\n{}\n"
        results = parse_nuclei_output(output)
        # {} has no template-id so becomes "unknown", still parsed
        assert len(results) == 1


class TestCweInference:
    def test_template_id_based(self):
        assert _infer_cwe("xss-reflected", ()) == "CWE-79"
        assert _infer_cwe("sqli-error-based", ()) == "CWE-89"
        assert _infer_cwe("ssrf-blind", ()) == "CWE-918"
        assert _infer_cwe("cors-misconfig", ()) == "CWE-942"
        assert _infer_cwe("lfi-linux", ()) == "CWE-22"

    def test_tag_based_fallback(self):
        assert _infer_cwe("custom-check", ("xss", "owasp")) == "CWE-79"

    def test_default_fallback(self):
        assert _infer_cwe("unknown-template", ("unknown",)) == "CWE-693"


# ---------------------------------------------------------------------------
# Finding conversion tests
# ---------------------------------------------------------------------------


class TestFindingConversion:
    def _make_result(self, **overrides) -> NucleiResult:
        defaults = dict(
            template_id="xss-reflected",
            name="Reflected XSS",
            severity="high",
            description="XSS found.",
            matched_at="http://target:8080/search",
            matcher_name="body",
            curl_command="curl http://target:8080/search",
            host="http://target:8080",
            ip="172.18.0.2",
            timestamp="2026-06-29T12:00:00Z",
            tags=("xss",),
            reference=("https://owasp.org/xss",),
            cwe="CWE-79",
        )
        defaults.update(overrides)
        return NucleiResult(**defaults)

    def test_basic_conversion(self):
        results = [self._make_result()]
        findings = nuclei_results_to_findings(results)
        assert len(findings) == 1
        f = findings[0]
        assert f.title.startswith("[DAST]")
        assert f.severity.value == "high"
        assert f.confidence == "high"
        assert f.reachable is True
        assert f.cwe == "CWE-79"
        assert f.rule_id == "SS-DAST-xss-reflected"
        assert f.factors.reachability == 1.0

    def test_deduplication(self):
        r = self._make_result()
        findings = nuclei_results_to_findings([r, r, r])
        assert len(findings) == 1

    def test_different_findings_kept(self):
        r1 = self._make_result(template_id="xss-reflected")
        r2 = self._make_result(
            template_id="sqli-error",
            name="SQL Injection",
            severity="critical",
            cwe="CWE-89",
            matched_at="http://target:8080/api",
        )
        findings = nuclei_results_to_findings([r1, r2])
        assert len(findings) == 2

    def test_remediation_populated(self):
        findings = nuclei_results_to_findings([self._make_result()])
        f = findings[0]
        assert f.remediation.available is True
        assert "sanitise" in f.remediation.summary.lower() or "sanitize" in f.remediation.summary.lower()

    def test_finding_id_deterministic(self):
        id1 = _finding_id("xss-reflected", "http://target:8080/search")
        id2 = _finding_id("xss-reflected", "http://target:8080/search")
        assert id1 == id2
        assert id1.startswith("SS-DAST-")

    def test_finding_id_unique(self):
        id1 = _finding_id("xss-reflected", "http://target:8080/a")
        id2 = _finding_id("xss-reflected", "http://target:8080/b")
        assert id1 != id2


# ---------------------------------------------------------------------------
# DAST controller tests (Docker mocked)
# ---------------------------------------------------------------------------


class TestDastController:
    @patch("app.dast.controller.docker_available", return_value=False)
    def test_skips_when_docker_unavailable(self, mock_docker):
        config = DastConfig(enabled=True)
        result = run_dast_scan(repo_root=Path("/tmp/fake"), config=config)
        assert result.findings == []
        assert result.scanner_ran is False
        assert any("Docker is not available" in w for w in result.warnings)

    @patch("app.dast.controller.ensure_templates_downloaded")
    @patch("app.dast.controller.docker_available", return_value=True)
    @patch("app.dast.controller.build_image", side_effect=FileNotFoundError("Dockerfile not found"))
    def test_handles_missing_dockerfile(self, mock_build, mock_docker, mock_ensure_templates):
        config = DastConfig(enabled=True)
        result = run_dast_scan(repo_root=Path("/tmp/fake"), config=config)
        assert result.findings == []
        assert result.scanner_ran is False
        assert any("Dockerfile not found" in w for w in result.warnings)

    @patch("app.dast.controller.teardown")
    @patch("app.dast.controller.run_scanner_container", return_value=SAMPLE_NUCLEI_JSONL)
    @patch("app.dast.controller.wait_for_healthy", return_value=True)
    @patch("app.dast.controller.run_target_container")
    @patch("app.dast.controller.create_network", return_value="test-net")
    @patch("app.dast.controller.build_image", return_value="test-image:latest")
    @patch("app.dast.controller.docker_available", return_value=True)
    @patch("app.dast.controller.ensure_templates_downloaded")
    def test_full_scan_flow(
        self,
        mock_ensure_templates,
        mock_docker,
        mock_build,
        mock_network,
        mock_target,
        mock_healthy,
        mock_scanner,
        mock_teardown,
    ):
        from app.dast.docker_ops import ContainerInfo

        mock_target.return_value = ContainerInfo(
            container_id="abc123",
            name="target",
            image="test-image:latest",
            network="test-net",
            internal_url="http://target:8080",
        )
        config = DastConfig(enabled=True, target_port=8080)
        result = run_dast_scan(repo_root=Path("/tmp/fake"), config=config)

        assert result.scanner_ran is True
        assert result.target_healthy is True
        assert len(result.findings) == 3  # 3 valid results from SAMPLE_NUCLEI_JSONL
        mock_teardown.assert_called_once()

    @patch("app.dast.controller.teardown")
    @patch("app.dast.controller.run_scanner_container", return_value="")
    @patch("app.dast.controller.wait_for_healthy", return_value=False)
    @patch("app.dast.controller.run_target_container")
    @patch("app.dast.controller.create_network", return_value="test-net")
    @patch("app.dast.controller.build_image", return_value="test-image:latest")
    @patch("app.dast.controller.docker_available", return_value=True)
    @patch("app.dast.controller.ensure_templates_downloaded")
    def test_unhealthy_target_still_scans(
        self,
        mock_ensure_templates,
        mock_docker,
        mock_build,
        mock_network,
        mock_target,
        mock_healthy,
        mock_scanner,
        mock_teardown,
    ):
        from app.dast.docker_ops import ContainerInfo

        mock_target.return_value = ContainerInfo(
            container_id="abc123",
            name="target",
            image="test-image:latest",
            network="test-net",
            internal_url="http://target:8080",
        )
        config = DastConfig(enabled=True)
        result = run_dast_scan(repo_root=Path("/tmp/fake"), config=config)

        assert result.scanner_ran is True
        assert result.target_healthy is False
        assert any("did not become healthy" in w for w in result.warnings)
        mock_teardown.assert_called_once()

    @patch("app.dast.controller.teardown")
    @patch("app.dast.controller.create_network", side_effect=Exception("Docker daemon crashed"))
    @patch("app.dast.controller.build_image", return_value="test-image:latest")
    @patch("app.dast.controller.docker_available", return_value=True)
    @patch("app.dast.controller.ensure_templates_downloaded")
    def test_unexpected_error_degrades_gracefully(
        self, mock_ensure_templates, mock_docker, mock_build, mock_network, mock_teardown
    ):
        config = DastConfig(enabled=True)
        result = run_dast_scan(repo_root=Path("/tmp/fake"), config=config)

        assert result.findings == []
        assert result.scanner_ran is False
        assert any("DAST scan failed" in w for w in result.warnings)
        # Teardown must ALWAYS be called
        mock_teardown.assert_called_once()

    @patch("app.dast.controller.teardown")
    @patch("app.dast.controller.run_scanner_container", return_value="")
    @patch("app.dast.controller.wait_for_healthy", return_value=True)
    @patch("app.dast.controller.run_target_container")
    @patch("app.dast.controller.create_network", return_value="test-net")
    @patch("app.dast.controller.build_image", return_value="test-image:latest")
    @patch("app.dast.controller.docker_available", return_value=True)
    @patch("app.dast.controller.ensure_templates_downloaded")
    def test_custom_env_merges_and_builds(
        self,
        mock_ensure_templates,
        mock_docker,
        mock_build,
        mock_network,
        mock_target,
        mock_healthy,
        mock_scanner,
        mock_teardown,
    ):
        from app.dast.docker_ops import ContainerInfo
        mock_target.return_value = ContainerInfo(
            container_id="abc123",
            name="target",
            image="test-image:latest",
            network="test-net",
            internal_url="http://target:8080",
        )
        config = DastConfig(
            enabled=True,
            env={
                "DATABASE_URL": "postgresql://real_db:5432",
                "CUSTOM_SECRET": "my_val",
            }
        )
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            run_dast_scan(repo_root=Path(tmpdir), config=config)

        mock_build.assert_called_once()
        args, kwargs = mock_build.call_args
        build_args = kwargs.get("build_args", {})
        assert build_args["DATABASE_URL"] == "postgresql://real_db:5432"
        assert build_args["CUSTOM_SECRET"] == "my_val"
        assert build_args["BETTER_AUTH_SECRET"] == "a_very_secure_secret_for_better_auth_minimum_32_characters"



# ---------------------------------------------------------------------------
# Config parsing tests
# ---------------------------------------------------------------------------


class TestDastConfig:
    def test_defaults(self):
        cfg = DastConfig()
        assert cfg.enabled is False
        assert cfg.dockerfile == "Dockerfile"
        assert cfg.target_port == 8080
        assert cfg.scanner == "nuclei"
        assert cfg.scan_timeout == 300
        assert cfg.memory_limit == "512m"

    def test_from_yaml(self):
        from app.config import _parse_dast_config

        data = {
            "dast": {
                "enabled": True,
                "dockerfile": "./docker/Dockerfile.app",
                "target_port": 3000,
                "startup_timeout": 60,
                "scan_timeout": 600,
                "scanner": "nuclei",
                "templates": [".securescope/dast-templates/"],
                "healthcheck": {
                    "path": "/api/health",
                    "expected_status": 200,
                },
                "memory_limit": "1g",
                "cpu_limit": 2.0,
            }
        }
        cfg = _parse_dast_config(data)
        assert cfg.enabled is True
        assert cfg.dockerfile == "./docker/Dockerfile.app"
        assert cfg.target_port == 3000
        assert cfg.startup_timeout == 60
        assert cfg.scan_timeout == 600
        assert cfg.templates == [".securescope/dast-templates/"]
        assert cfg.healthcheck_path == "/api/health"
        assert cfg.memory_limit == "1g"
        assert cfg.cpu_limit == 2.0

    def test_missing_dast_block(self):
        from app.config import _parse_dast_config

        cfg = _parse_dast_config({})
        assert cfg.enabled is False

    def test_timeout_clamping(self):
        from app.config import _parse_dast_config

        data = {"dast": {"enabled": True, "startup_timeout": 1, "scan_timeout": 9999}}
        cfg = _parse_dast_config(data)
        assert cfg.startup_timeout == 5     # clamped to min=5
        assert cfg.scan_timeout == 900      # clamped to max=900
