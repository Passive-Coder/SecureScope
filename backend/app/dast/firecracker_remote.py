"""Run the Firecracker DAST controller on a remote SSH host."""

from __future__ import annotations

import json
import posixpath
import shlex
import subprocess
import tarfile
import tempfile
import time
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Callable

from ..config import DastConfig
from ..models import Finding
from .controller import DastResult
from .firecracker_ops import FirecrackerUnavailable

_REMOTE_RUNNER = r'''
from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "backend"))

from app.config import DastConfig
from app.dast.microvm_controller import run_microvm_dast_scan

payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
repo_root = Path(sys.argv[2])
config = DastConfig(**payload["config"])
config.fc_remote_host = ""

captured = io.StringIO()
with contextlib.redirect_stdout(captured), contextlib.redirect_stderr(captured):
    result = run_microvm_dast_scan(
        repo_root=repo_root,
        config=config,
        offline=bool(payload.get("offline", False)),
    )

extra = captured.getvalue().strip()
if extra:
    result.logs.append("Remote runner output:\n" + extra[-4000:])

print("__SECURESCOPE_REMOTE_RESULT__" + json.dumps({
    "findings": [f.model_dump(mode="json") for f in result.findings],
    "target_healthy": result.target_healthy,
    "scanner_ran": result.scanner_ran,
    "duration_ms": result.duration_ms,
    "warnings": result.warnings,
    "logs": result.logs,
}))
'''

_SKIP_NAMES = {
    ".git",
    ".hg",
    ".mypy_cache",
    ".next",
    ".pytest_cache",
    ".tox",
    ".venv",
    "__pycache__",
    "build",
    "coverage",
    "dist",
    "env",
    "node_modules",
    "target",
    "venv",
}


def run_remote_microvm_dast_scan(
    *,
    repo_root: Path,
    config: DastConfig,
    offline: bool = False,
    log_sink: Callable[[str], None] | None = None,
) -> DastResult:
    """Copy the scan workspace to SSH and run the existing microVM controller there."""
    start = time.perf_counter()
    logs: list[str] = []

    def audit(message: str) -> None:
        logs.append(message)
        if log_sink is not None:
            log_sink(message)

    try:
        remote_run_dir = _remote_run_dir(config)
        audit(f"Preparing remote Firecracker runner on {config.fc_remote_host}.")
        _remote_preflight(config)

        with tempfile.TemporaryDirectory(prefix="securescope-fc-remote-") as temp:
            temp_dir = Path(temp)
            repo_tar = temp_dir / "repo.tar.gz"
            runner_tar = temp_dir / "runner.tar.gz"
            payload = temp_dir / "payload.json"
            runner = temp_dir / "remote_runner.py"

            _tar_tree(repo_root, repo_tar)
            _tar_runner(_project_root(), runner_tar)
            runner.write_text(_REMOTE_RUNNER, encoding="utf-8")
            payload.write_text(
                json.dumps(
                    {
                        "offline": offline,
                        "config": _remote_config_payload(config),
                    }
                ),
                encoding="utf-8",
            )

            _ssh(
                config,
                "mkdir -p "
                + shlex.quote(remote_run_dir)
                + " "
                + shlex.quote(posixpath.join(remote_run_dir, "repo"))
                + " "
                + shlex.quote(posixpath.join(remote_run_dir, "runner")),
            )
            _scp(config, [repo_tar, runner_tar, payload, runner], remote_run_dir)
            output = _ssh(
                config,
                "cd "
                + shlex.quote(remote_run_dir)
                + " && tar -xzf repo.tar.gz -C repo"
                + " && tar -xzf runner.tar.gz -C runner"
                + " && "
                + shlex.quote(config.fc_remote_python)
                + " remote_runner.py payload.json repo",
                timeout=1800,
            )
            return _parse_remote_result(output, logs)
    except FirecrackerUnavailable as exc:
        audit(f"Remote Firecracker unavailable: {exc}")
        return DastResult(
            findings=[],
            target_healthy=False,
            scanner_ran=False,
            duration_ms=round((time.perf_counter() - start) * 1000),
            warnings=[f"Remote Firecracker unavailable: {exc}"],
            logs=logs,
        )


def _remote_preflight(config: DastConfig) -> None:
    checks = (
        "test -e /dev/kvm || { echo '/dev/kvm not present on remote host'; exit 42; }; "
        "test -r /dev/kvm -a -w /dev/kvm || { echo '/dev/kvm is not read/writable'; exit 42; }; "
        "command -v firecracker >/dev/null || "
        "{ echo 'firecracker binary not found on remote PATH'; exit 42; }; "
        + "command -v "
        + shlex.quote(config.fc_remote_python)
        + " >/dev/null || { echo 'remote python not found'; exit 42; }"
    )
    _ssh(config, checks)


def _remote_config_payload(config: DastConfig) -> dict[str, object]:
    payload = asdict(config)
    payload["fc_remote_host"] = ""
    return payload


def _parse_remote_result(output: str, logs: list[str]) -> DastResult:
    marker = "__SECURESCOPE_REMOTE_RESULT__"
    for line in reversed(output.splitlines()):
        if line.startswith(marker):
            data = json.loads(line[len(marker):])
            return DastResult(
                findings=[Finding.model_validate(item) for item in data["findings"]],
                target_healthy=bool(data["target_healthy"]),
                scanner_ran=bool(data["scanner_ran"]),
                duration_ms=int(data["duration_ms"]),
                warnings=[str(item) for item in data["warnings"]],
                logs=logs + [str(item) for item in data["logs"]],
            )
    raise FirecrackerUnavailable("remote runner did not return a SecureScope result.")


def _remote_run_dir(config: DastConfig) -> str:
    workspace = config.fc_remote_workspace.strip().rstrip("/")
    if not workspace.startswith("/") or "\x00" in workspace:
        raise FirecrackerUnavailable("firecracker.remote_workspace must be an absolute path.")
    return posixpath.join(workspace, f"run-{uuid.uuid4().hex[:8]}")


def _ssh_base(config: DastConfig) -> list[str]:
    host = config.fc_remote_host.strip()
    if not host:
        raise FirecrackerUnavailable("firecracker.remote_host is empty.")
    cmd = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-p",
        str(config.fc_remote_port),
    ]
    if config.fc_remote_identity_file:
        cmd += ["-i", config.fc_remote_identity_file]
    return cmd + [host]


def _scp_base(config: DastConfig) -> list[str]:
    cmd = [
        "scp",
        "-q",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-P",
        str(config.fc_remote_port),
    ]
    if config.fc_remote_identity_file:
        cmd += ["-i", config.fc_remote_identity_file]
    return cmd


def _ssh(config: DastConfig, remote_command: str, *, timeout: int = 60) -> str:
    return _run(_ssh_base(config) + [remote_command], timeout=timeout)


def _scp(config: DastConfig, files: list[Path], remote_dir: str) -> None:
    target = f"{config.fc_remote_host.strip()}:{remote_dir}/"
    _run(_scp_base(config) + [str(path) for path in files] + [target], timeout=300)


def _run(cmd: list[str], *, timeout: int) -> str:
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=True)
    except FileNotFoundError as exc:
        raise FirecrackerUnavailable(f"required command not found: {cmd[0]}") from exc
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or str(exc)).strip()
        raise FirecrackerUnavailable(detail[-1000:] or f"{cmd[0]} exited {exc.returncode}") from exc
    except subprocess.TimeoutExpired as exc:
        raise FirecrackerUnavailable(f"{cmd[0]} timed out after {timeout}s") from exc
    return (result.stdout or "") + (result.stderr or "")


def _project_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _tar_runner(project_root: Path, out: Path) -> None:
    with tarfile.open(out, "w:gz") as tar:
        tar.add(project_root / "backend" / "app", arcname="backend/app", filter=_tar_filter)
        tar.add(project_root / "backend" / "requirements.txt", arcname="backend/requirements.txt")
        tar.add(
            project_root / "deploy" / "firecracker",
            arcname="deploy/firecracker",
            filter=_tar_filter,
        )


def _tar_tree(root: Path, out: Path) -> None:
    with tarfile.open(out, "w:gz") as tar:
        tar.add(root, arcname=".", filter=_tar_filter)


def _tar_filter(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
    parts = Path(info.name).parts
    if any(part in _SKIP_NAMES for part in parts):
        return None
    return info
