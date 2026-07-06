"""Offline tests for the microVM sandbox + attack-injection harness.

The attack harness is exercised end-to-end against a **local, deliberately
vulnerable mock HTTP server** (stdlib ``http.server`` on a loopback port) —
no Docker, no KVM, no network egress — so the whole offensive path is
deterministic in CI.

Firecracker orchestration is tested at the pure/boundary level (availability
detection, boot-arg + API-payload construction, and the honest skip/fallback
behaviour) since a real microVM cannot boot on a non-KVM test host.
"""

from __future__ import annotations

import json
import platform
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from app.config import DastConfig, _parse_dast_config
from app.dast import run_dast_scan
from app.dast.attack_findings import attack_results_to_findings
from app.dast.attacks import (
    AttackResult,
    HttpClient,
    MARKER,
    _luhn_ok,
    discover_endpoints,
    run_attacks,
)
from app.dast.controller import DastResult
from app.dast.firecracker_ops import (
    MicroVMConfig,
    build_api_payloads,
    build_boot_args,
    firecracker_available,
)
from app.dast.firecracker_assets import (
    BAKED_INIT,
    assets_present,
    build_command,
    builder_script,
    ensure_firecracker_assets,
)
from app.dast.firecracker_ops import FirecrackerUnavailable
from app.dast.microvm_controller import run_microvm_dast_scan
from app.models import ScanRequest


# --------------------------------------------------------------------------- #
# Deliberately-vulnerable mock target
# --------------------------------------------------------------------------- #
_LANDING = (
    "<html><body>"
    "<a href='/search?q=1'>search</a>"
    "<a href='/users?id=1'>users</a>"
    "<a href='/file?path=readme'>file</a>"
    "<a href='/run?cmd=ls'>run</a>"
    "<a href='/fetch?url=http://ok'>fetch</a>"
    "<p>Saved card 4242424242424242 on file.</p>"  # Luhn-valid test PAN
    "</body></html>"
)


class _VulnHandler(BaseHTTPRequestHandler):
    _pay_counter = 0

    def log_message(self, *args):  # silence test noise
        pass

    def _send(self, body: str, *, status: int = 200, ctype: str = "text/plain"):
        payload = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):  # noqa: N802
        from urllib.parse import parse_qs, unquote, urlparse

        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        qs = parse_qs(parsed.query)

        if "error" in self.path:  # stack-trace disclosure probe
            return self._send("Traceback (most recent call last):\n  File app.py")
        if path == "/" or path == "":
            return self._send(_LANDING, ctype="text/html")  # no security headers
        if path == "/search":  # reflected XSS: echo q into HTML unescaped
            q = qs.get("q", [""])[0]
            return self._send(f"<html>results for {q}</html>", ctype="text/html")
        if path == "/users":  # error-based SQLi
            uid = qs.get("id", [""])[0]
            if "'" in uid or '"' in uid:
                return self._send("You have an error in your SQL syntax near ''")
            return self._send("ok")
        if path == "/file":  # path traversal / LFI
            p = qs.get("path", [""])[0]
            if "passwd" in p or ".." in p:
                return self._send("root:x:0:0:root:/root:/bin/bash\n")
            return self._send("not found", status=404)
        if path == "/run":  # OS command injection
            cmd = qs.get("cmd", [""])[0]
            if MARKER in cmd:  # our injected `echo` "executed"
                return self._send(f"output: {MARKER}")
            return self._send("usage: run <cmd>")
        if path == "/fetch":  # SSRF
            url = qs.get("url", [""])[0]
            if "169.254.169.254" in url:
                return self._send("ami-id\ninstance-id\niam/security-credentials/role")
            return self._send("fetched")
        if path == "/admin":  # missing authentication
            return self._send("Admin dashboard: users, transactions, balances export")
        return self._send("not found", status=404)

    def do_POST(self):  # noqa: N802
        if self.path.rstrip("/") == "/pay":
            length = int(self.headers.get("Content-Length", 0))
            self.rfile.read(length)
            type(self)._pay_counter += 1
            # Non-idempotent: every call books a *new* distinct transaction.
            body = json.dumps({"status": "ok", "txn_id": f"txn-{self._pay_counter}"})
            return self._send(body, status=201, ctype="application/json")
        return self._send("not found", status=404)


@pytest.fixture()
def vuln_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _VulnHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    try:
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()


# --------------------------------------------------------------------------- #
# HTTP client + discovery
# --------------------------------------------------------------------------- #
class TestHttpClientAndDiscovery:
    def test_client_captures_response(self, vuln_server):
        r = HttpClient(timeout=4).request("GET", vuln_server + "/")
        assert r.ok and r.status == 200
        assert "search" in r.body

    def test_client_never_raises_on_dead_host(self):
        r = HttpClient(timeout=1).request("GET", "http://127.0.0.1:1/")
        assert r.status == 0 and r.error is not None

    def test_discovery_finds_linked_endpoints(self, vuln_server):
        eps = discover_endpoints(HttpClient(timeout=4), vuln_server)
        urls = {e.url for e in eps}
        assert any("/search" in u for u in urls)
        assert any("/users" in u for u in urls)
        params = {p for e in eps for p in e.params}
        assert {"q", "id"} <= params


# --------------------------------------------------------------------------- #
# Individual attack detection (end-to-end vs the mock)
# --------------------------------------------------------------------------- #
class TestAttackHarness:
    def _run(self, base, attacks):
        return run_attacks(base, attacks=attacks, dos_requests=15)

    def test_sql_injection_detected(self, vuln_server):
        run = self._run(vuln_server, ["sql_injection"])
        assert any(r.attack_id == "sql_injection" and r.cwe == "CWE-89" for r in run.results)

    def test_command_injection_detected(self, vuln_server):
        run = self._run(vuln_server, ["command_injection"])
        assert any(r.attack_id == "command_injection" and r.cwe == "CWE-78" for r in run.results)

    def test_path_traversal_detected(self, vuln_server):
        run = self._run(vuln_server, ["path_traversal"])
        assert any(r.attack_id == "path_traversal" and r.cwe == "CWE-22" for r in run.results)

    def test_reflected_xss_detected(self, vuln_server):
        run = self._run(vuln_server, ["reflected_xss"])
        assert any(r.attack_id == "reflected_xss" and r.cwe == "CWE-79" for r in run.results)

    def test_ssrf_detected(self, vuln_server):
        run = self._run(vuln_server, ["ssrf"])
        assert any(r.attack_id == "ssrf" and r.cwe == "CWE-918" for r in run.results)

    def test_auth_bypass_detected(self, vuln_server):
        run = self._run(vuln_server, ["auth_bypass"])
        assert any(r.attack_id == "auth_bypass" and "/admin" in r.endpoint for r in run.results)

    def test_missing_security_headers_detected(self, vuln_server):
        run = self._run(vuln_server, ["security_headers"])
        headers = {r.cwe for r in run.results if r.attack_id == "security_headers"}
        assert "CWE-319" in headers  # HSTS missing

    def test_sensitive_data_pan_and_trace(self, vuln_server):
        run = self._run(vuln_server, ["sensitive_data"])
        cwes = {r.cwe for r in run.results if r.attack_id == "sensitive_data"}
        assert "CWE-311" in cwes  # PAN exposure
        assert "CWE-209" in cwes  # stack trace

    def test_payment_idempotency_detected(self, vuln_server):
        run = self._run(vuln_server, ["payment_idempotency"])
        assert any(r.attack_id == "payment_idempotency" and r.cwe == "CWE-837" for r in run.results)

    def test_dos_flood_reports_no_rate_limit(self, vuln_server):
        run = self._run(vuln_server, ["dos_flood"])
        assert any(r.attack_id == "dos_flood" for r in run.results)

    def test_full_suite_and_log_stream(self, vuln_server):
        streamed: list[str] = []
        run = run_attacks(vuln_server, dos_requests=15, log_sink=streamed.append)
        ids = {r.attack_id for r in run.results}
        # A representative spread of vuln classes is confirmed.
        assert {"sql_injection", "path_traversal", "auth_bypass"} <= ids
        assert streamed and any("Attack harness complete" in m for m in streamed)

    def test_unknown_attack_is_skipped(self, vuln_server):
        run = run_attacks(vuln_server, attacks=["does_not_exist"], dos_requests=5)
        assert run.results == []
        assert any("Unknown attack" in m for m in run.log)


class TestLuhn:
    def test_valid_card(self):
        assert _luhn_ok("4242424242424242") is True

    def test_invalid_card(self):
        assert _luhn_ok("1234567812345678") is False


# --------------------------------------------------------------------------- #
# Attack -> Finding conversion
# --------------------------------------------------------------------------- #
class TestAttackFindingConversion:
    def _result(self, **kw) -> AttackResult:
        base = dict(
            attack_id="sql_injection",
            name="SQL injection",
            category="injection",
            severity="critical",
            cwe="CWE-89",
            endpoint="http://target/users?id=1",
            method="GET",
            payload="id='",
            evidence="DB error surfaced",
            description="SQLi confirmed",
        )
        base.update(kw)
        return AttackResult(**base)

    def test_basic_conversion(self):
        findings = attack_results_to_findings([self._result()])
        assert len(findings) == 1
        f = findings[0]
        assert f.source == "dast"
        assert f.reachable is True
        assert f.cwe == "CWE-89"
        assert f.file == "http://target/users?id=1"  # responsible endpoint highlighted
        assert f.rule_id == "SS-ATTACK-sql_injection"
        assert "parameterised" in f.remediation.summary.lower()

    def test_confidence_carried_through(self):
        f = attack_results_to_findings([self._result(confidence="medium")])[0]
        assert f.confidence == "medium"

    def test_dedup_same_endpoint_cwe(self):
        r = self._result()
        assert len(attack_results_to_findings([r, r])) == 1

    def test_unknown_cwe_uses_default_remediation(self):
        f = attack_results_to_findings([self._result(cwe="CWE-99999")])[0]
        assert f.remediation.available is True
        assert f.remediation.summary  # falls back, never empty


# --------------------------------------------------------------------------- #
# Firecracker orchestration (boundary-level)
# --------------------------------------------------------------------------- #
class TestFirecracker:
    def test_availability_returns_reason(self):
        ok, reason = firecracker_available()
        assert isinstance(ok, bool) and reason
        if platform.system() != "Linux":
            assert ok is False and "Linux" in reason

    def test_boot_args(self):
        cfg = MicroVMConfig(kernel_image="/k", rootfs_image="/r")
        args = build_boot_args(cfg)
        assert "console=ttyS0" in args
        assert "ip=172.30.0.2::172.30.0.1:255.255.255.252::eth0:off" in args

    def test_api_payloads(self):
        cfg = MicroVMConfig(kernel_image="/k/vmlinux", rootfs_image="/r/root.ext4",
                            vcpus=4, mem_mib=2048, tap_device="fc-tapX")
        payloads = dict(build_api_payloads(cfg))
        assert payloads["/boot-source"]["kernel_image_path"] == "/k/vmlinux"
        assert payloads["/machine-config"] == {"vcpu_count": 4, "mem_size_mib": 2048}
        assert payloads["/network-interfaces/eth0"]["host_dev_name"] == "fc-tapX"
        assert payloads["/drives/rootfs"]["is_root_device"] is True


class TestMicroVMController:
    def test_skips_honestly_when_unavailable(self):
        if firecracker_available()[0]:
            pytest.skip("Host can run Firecracker; skip-path test not applicable.")
        cfg = DastConfig(enabled=True, sandbox="firecracker", allow_docker_fallback=False)
        result = run_microvm_dast_scan(repo_root=Path("/tmp/nope"), config=cfg)
        assert result.findings == []
        assert result.scanner_ran is False
        assert any("unavailable" in w.lower() for w in result.warnings)

    def test_dispatcher_routes_to_firecracker(self):
        if firecracker_available()[0]:
            pytest.skip("Host can run Firecracker; skip-path test not applicable.")
        cfg = DastConfig(enabled=True, sandbox="firecracker", allow_docker_fallback=False)
        result = run_dast_scan(repo_root=Path("/tmp/nope"), config=cfg)
        # Routed to the microVM path (not the Docker 'Docker is not available' path).
        assert any("firecracker" in w.lower() or "microvm" in w.lower() for w in result.warnings)

    def test_remote_host_dispatches_before_local_availability(self, tmp_path, monkeypatch):
        import app.dast.firecracker_remote as remote

        captured: dict[str, object] = {}

        def fake_remote(*, repo_root, config, offline=False, log_sink=None):
            captured["repo_root"] = repo_root
            captured["host"] = config.fc_remote_host
            return DastResult(
                findings=[],
                target_healthy=False,
                scanner_ran=False,
                duration_ms=1,
                warnings=["remote unavailable"],
                logs=[],
            )

        monkeypatch.setattr(remote, "run_remote_microvm_dast_scan", fake_remote)
        cfg = DastConfig(
            enabled=True,
            sandbox="firecracker",
            fc_remote_host="ec2-user@13.60.31.7",
        )
        result = run_microvm_dast_scan(repo_root=tmp_path, config=cfg)
        assert captured["repo_root"] == tmp_path
        assert captured["host"] == "ec2-user@13.60.31.7"
        assert result.warnings == ["remote unavailable"]


# --------------------------------------------------------------------------- #
# Config parsing for the new fields
# --------------------------------------------------------------------------- #
class TestSandboxConfig:
    def test_defaults(self):
        cfg = DastConfig()
        assert cfg.sandbox == "docker"
        assert cfg.attack_injection is False
        assert cfg.attacks == []
        assert cfg.allow_docker_fallback is True

    def test_parse_firecracker_block(self):
        data = {
            "dast": {
                "enabled": True,
                "sandbox": "firecracker",
                "attack_injection": True,
                "attacks": ["sql_injection", "dos_flood", "bogus"],
                "dos_requests": 9999,
                "attack_seeds": ["/api/v1"],
                "firecracker": {
                    "kernel_image": "/opt/fc/vmlinux",
                    "rootfs_image": "/opt/fc/rootfs.ext4",
                    "start_command": "python -m app",
                    "vcpus": 4,
                    "mem_mib": 2048,
                    "allow_docker_fallback": False,
                    "remote_host": "ec2-user@13.60.31.7",
                    "remote_port": 2222,
                    "remote_workspace": "/home/ec2-user/securescope-firecracker",
                    "remote_python": "python3.12",
                },
            }
        }
        cfg = _parse_dast_config(data)
        assert cfg.sandbox == "firecracker"
        assert cfg.attack_injection is True
        assert cfg.attacks == ["sql_injection", "dos_flood"]  # unknown 'bogus' dropped
        assert cfg.dos_requests == 500  # clamped
        assert cfg.attack_seeds == ["/api/v1"]
        assert cfg.fc_kernel_image == "/opt/fc/vmlinux"
        assert cfg.fc_start_command == "python -m app"
        assert cfg.fc_vcpus == 4 and cfg.fc_mem_mib == 2048
        assert cfg.fc_remote_host == "ec2-user@13.60.31.7"
        assert cfg.fc_remote_port == 2222
        assert cfg.fc_remote_workspace == "/home/ec2-user/securescope-firecracker"
        assert cfg.fc_remote_python == "python3.12"
        assert cfg.allow_docker_fallback is False

    def test_remote_host_can_come_from_env(self, monkeypatch):
        monkeypatch.setenv("SECURESCOPE_FIRECRACKER_REMOTE_HOST", "ec2-user@13.60.31.7")
        cfg = _parse_dast_config({})
        assert cfg.fc_remote_host == "ec2-user@13.60.31.7"

    def test_invalid_sandbox_ignored(self):
        cfg = _parse_dast_config({"dast": {"sandbox": "qemu"}})
        assert cfg.sandbox == "docker"


# --------------------------------------------------------------------------- #
# ScanRequest API surface (dashboard -> pipeline)
# --------------------------------------------------------------------------- #
class TestScanRequestSandboxFields:
    def test_defaults(self):
        req = ScanRequest(repository="https://example.com/a.git")
        assert req.sandbox_engine == "docker"
        assert req.attack_injection is False
        assert req.attacks == []

    def test_firecracker_engine_accepted(self):
        req = ScanRequest(repository="https://example.com/a.git",
                          sandbox=True, sandbox_engine="firecracker")
        assert req.sandbox_engine == "firecracker"

    def test_invalid_engine_rejected(self):
        with pytest.raises(ValueError):
            ScanRequest(repository="https://example.com/a.git", sandbox_engine="qemu")

    def test_unknown_attacks_dropped(self):
        req = ScanRequest(
            repository="https://example.com/a.git",
            attack_injection=True,
            attacks=["sql_injection", "totally_made_up", "dos_flood"],
        )
        assert req.attacks == ["sql_injection", "dos_flood"]


# --------------------------------------------------------------------------- #
# Firecracker asset builder (kernel + rootfs)
# --------------------------------------------------------------------------- #
class TestFirecrackerAssets:
    def test_builder_script_exists(self):
        assert builder_script().is_file()

    def test_assets_present_false_when_missing(self):
        cfg = DastConfig(fc_kernel_image="/no/kernel", fc_rootfs_image="/no/rootfs")
        assert assets_present(cfg) is False

    def test_build_command_shape(self, tmp_path):
        cfg = DastConfig(fc_start_command="python -m app", target_port=3000, fc_mem_mib=1024)
        cmd = build_command(tmp_path / "repo", cfg, tmp_path / "out")
        assert cmd[0].endswith("build-rootfs.sh")
        assert "--start" in cmd and "python -m app" in cmd
        assert "--port" in cmd and "3000" in cmd
        # rootfs sized to max(512, mem*2) => 2048 for 1024 MiB.
        assert cmd[cmd.index("--size-mb") + 1] == "2048"

    def test_build_command_passes_kernel_when_configured(self, tmp_path):
        cfg = DastConfig(fc_start_command="run", fc_kernel_image="/opt/vmlinux")
        cmd = build_command(tmp_path / "repo", cfg, tmp_path / "out")
        assert "--kernel" in cmd and "/opt/vmlinux" in cmd

    def test_ensure_requires_start_command(self, tmp_path):
        cfg = DastConfig(sandbox="firecracker")  # no start_command
        with pytest.raises(FirecrackerUnavailable):
            ensure_firecracker_assets(cfg, tmp_path, tmp_path / "out")

    def test_ensure_uses_configured_base_rootfs(self, tmp_path):
        kernel = tmp_path / "vmlinux.bin"
        rootfs = tmp_path / "rootfs.ext4"
        kernel.write_bytes(b"kernel")
        rootfs.write_bytes(b"rootfs")
        cfg = DastConfig(
            sandbox="firecracker",
            fc_start_command="python -m app",
            fc_kernel_image=str(kernel),
            fc_rootfs_image=str(rootfs),
        )
        assets = ensure_firecracker_assets(cfg, tmp_path, tmp_path / "out")
        assert assets.prebuilt is False  # base rootfs => per-run provisioning
        assert assets.kernel_image == str(kernel)
        assert assets.init_path is None

    def test_ensure_autobuild_fails_without_dockerfile(self, tmp_path):
        # No configured images and no Dockerfile => honest, actionable failure.
        cfg = DastConfig(sandbox="firecracker", fc_start_command="python -m app")
        with pytest.raises(FirecrackerUnavailable) as exc:
            ensure_firecracker_assets(cfg, tmp_path, tmp_path / "out")
        assert "rootfs" in str(exc.value).lower() or "docker" in str(exc.value).lower()

    def test_baked_init_constant(self):
        assert BAKED_INIT.startswith("/")
