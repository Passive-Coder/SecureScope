"""Docker operations for the DAST sandbox.

Wraps the Docker CLI to build images, create isolated networks, run
containers with strict resource and security constraints, and tear
everything down.  Uses ``subprocess`` rather than the ``docker`` Python
SDK to avoid adding a heavy dependency to SecureScope's backend.

All containers run on a private Docker network with **no internet egress**.
Resource limits, read-only root filesystems, and privilege restrictions
are enforced by default.
"""

from __future__ import annotations

import logging
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger("securescope.dast.docker")

_SUBPROCESS_TIMEOUT = 600  # hard cap for any single Docker CLI call (builds can be slow)



@dataclass
class ContainerInfo:
    """Metadata about a running container created by the DAST engine."""

    container_id: str
    name: str
    image: str
    network: str
    internal_url: str


def _run(
    command: list[str],
    *,
    timeout: int = _SUBPROCESS_TIMEOUT,
    check: bool = True,
    capture: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Run a Docker CLI command with timeout enforcement.

    If check is True and the command fails, raises a RuntimeError containing
    the tail of stdout/stderr for easier debugging.
    """
    logger.debug("docker cmd: %s", " ".join(command))
    try:
        return subprocess.run(
            command,
            capture_output=capture,
            text=True,
            timeout=timeout,
            check=check,
        )
    except subprocess.CalledProcessError as exc:
        err_msg = f"Command '{' '.join(command)}' failed with exit code {exc.returncode}"
        details = []
        if exc.stderr:
            stderr_lines = exc.stderr.strip().splitlines()
            tail = stderr_lines[-15:]
            details.append("Stderr (last 15 lines):\n" + "\n".join(tail))
        if exc.stdout:
            stdout_lines = exc.stdout.strip().splitlines()
            tail = stdout_lines[-15:]
            details.append("Stdout (last 15 lines):\n" + "\n".join(tail))
        
        if details:
            err_msg += "\n" + "\n\n".join(details)
        else:
            err_msg += " (No stdout/stderr captured)"
        raise RuntimeError(err_msg) from exc



def docker_available() -> bool:
    """Return ``True`` when the Docker CLI is reachable and the daemon is running."""
    try:
        result = _run(["docker", "info"], timeout=10, check=False)
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def build_image(
    context_dir: Path,
    dockerfile: str = "Dockerfile",
    tag: str = "securescope-dast-target:latest",
    build_args: dict[str, str] | None = None,
) -> str:
    """Build a Docker image from the user-provided Dockerfile.

    The build is allowed normal network access so that package managers
    (``npm install``, ``pip install``, etc.) can download dependencies.
    Network isolation is enforced at **runtime** via the internal-only
    Docker network created by :func:`create_network`.

    Returns the image tag on success.
    """
    dockerfile_path = context_dir / dockerfile
    if not dockerfile_path.is_file():
        raise FileNotFoundError(
            f"Dockerfile not found at {dockerfile_path}.  DAST requires a "
            f"user-provided Dockerfile."
        )

    build_cmd = [
        "docker",
        "build",
        "--tag",
        tag,
        "--file",
        str(dockerfile_path),
    ]

    if build_args:
        for k, v in build_args.items():
            build_cmd.extend(["--build-arg", f"{k}={v}"])

    build_cmd.append(str(context_dir))

    _run(build_cmd, timeout=_SUBPROCESS_TIMEOUT)
    logger.info("Built DAST target image: %s", tag)
    return tag


def create_network(name: str = "securescope-dast-net") -> str:
    """Create an internal Docker network with **no internet egress**.

    Returns the network name.
    """
    # Remove stale network from previous runs (idempotent).
    _run(["docker", "network", "rm", name], check=False)
    _run(
        [
            "docker",
            "network",
            "create",
            "--internal",  # no outbound internet
            "--driver",
            "bridge",
            name,
        ]
    )
    logger.info("Created isolated network: %s", name)
    return name


def run_target_container(
    *,
    image: str,
    network: str,
    name: str = "securescope-dast-target",
    port: int = 8080,
    memory_limit: str = "512m",
    cpu_limit: float = 1.0,
) -> ContainerInfo:
    """Start the target application container with strict sandboxing.

    Security measures applied:
    - ``--network-alias`` on an internal-only network (no egress)
    - ``--memory`` and ``--cpus`` resource caps
    - ``--read-only`` root filesystem with a tmpfs ``/tmp``
    - ``--security-opt=no-new-privileges``
    - All Linux capabilities dropped
    - PID limit to prevent fork bombs
    - Non-root user (when the image supports it)
    """
    # Remove stale container from previous runs (idempotent).
    _run(["docker", "rm", "-f", name], check=False)

    result = _run(
        [
            "docker",
            "run",
            "--detach",
            "--name",
            name,
            "--network",
            network,
            "--network-alias",
            "target",
            # Resource limits
            f"--memory={memory_limit}",
            f"--cpus={cpu_limit}",
            "--pids-limit=256",
            # Security hardening
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
            "--security-opt=no-new-privileges",
            "--cap-drop=ALL",
            image,
        ]
    )
    container_id = result.stdout.strip()[:12]
    internal_url = f"http://target:{port}"
    logger.info(
        "Started target container %s (%s) at %s",
        name,
        container_id,
        internal_url,
    )
    return ContainerInfo(
        container_id=container_id,
        name=name,
        image=image,
        network=network,
        internal_url=internal_url,
    )


def ensure_templates_downloaded(*, offline: bool = False) -> None:
    """Ensure Nuclei templates are downloaded in the persistent docker volume.

    If offline is False, runs 'nuclei -update-templates' in a container
    with the volume mounted. If it fails (e.g. no internet), we ignore
    the error and use the cached templates.
    """
    if offline:
        logger.info("DAST offline mode: skipping template update check.")
        return

    logger.info("Checking/updating Nuclei templates...")
    try:
        # Run template update check with volume mounted
        _run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                "securescope-nuclei-templates:/root/nuclei-templates",
                "projectdiscovery/nuclei:latest",
                "-update-templates",
            ],
            timeout=120,
        )
        logger.info("Nuclei templates are up to date.")
    except Exception as exc:
        logger.warning(
            "Failed to update Nuclei templates (using cached templates if available): %s",
            exc,
        )


def run_scanner_container(
    *,
    network: str,
    target_url: str,
    scan_timeout: int = 300,
    scanner_name: str = "securescope-dast-scanner",
    templates: list[str] | None = None,
    extra_args: list[str] | None = None,
) -> str:
    """Run the Nuclei scanner container against the target.

    The scanner joins the same isolated network as the target, so it can
    reach ``http://target:<port>`` but has no internet access.

    Returns the raw JSON-lines output from Nuclei.
    """
    # Remove stale scanner container from previous runs.
    _run(["docker", "rm", "-f", scanner_name], check=False)

    nuclei_cmd = [
        "docker",
        "run",
        "--rm",
        "--name",
        scanner_name,
        "--network",
        network,
        "-v",
        "securescope-nuclei-templates:/root/nuclei-templates",
        # Scanner also sandboxed
        f"--memory=512m",
        "--cpus=1.0",
        "--security-opt=no-new-privileges",
        "--cap-drop=ALL",
        "projectdiscovery/nuclei:latest",
        # Nuclei arguments
        "-target",
        target_url,
        "-jsonl",  # JSON-lines output
        "-silent",
        "-timeout",
        str(min(scan_timeout, 300)),
        "-disable-update-check",
    ]

    # Add template filters for web-focused scanning
    if templates:
        for tmpl in templates:
            nuclei_cmd.extend(["-t", tmpl])
    else:
        # Default: use built-in HTTP templates (headers, vulns, misconfigs)
        nuclei_cmd.extend([
            "-tags",
            "cve,misconfig,exposure,xss,sqli,lfi,rfi,ssrf,redirect,cors",
        ])

    if extra_args:
        nuclei_cmd.extend(extra_args)

    result = _run(nuclei_cmd, timeout=scan_timeout + 30, check=False)

    if result.returncode not in (0, 1):
        # returncode 1 = findings found, which is expected
        logger.warning(
            "Nuclei exited with code %d: %s",
            result.returncode,
            (result.stderr or "")[:500],
        )


    return result.stdout or ""


def wait_for_healthy(
    *,
    container_name: str,
    network: str,
    healthcheck_path: str = "/health",
    expected_status: int = 200,
    target_port: int = 8080,
    timeout: int = 30,
) -> bool:
    """Poll the target container's health endpoint until it responds.

    Uses a lightweight ``docker run --rm`` with ``curl`` to check the
    health endpoint from within the isolated network.
    """
    target_url = f"http://target:{target_port}{healthcheck_path}"
    deadline = time.monotonic() + timeout
    interval = 2.0

    while time.monotonic() < deadline:
        try:
            result = _run(
                [
                    "docker",
                    "run",
                    "--rm",
                    "--network",
                    network,
                    "curlimages/curl:latest",
                    "-sf",
                    "-o",
                    "/dev/null",
                    "-w",
                    "%{http_code}",
                    "--max-time",
                    "5",
                    target_url,
                ],
                timeout=15,
                check=False,
            )
            status_code = result.stdout.strip()
            if status_code == str(expected_status):
                logger.info("Target healthy at %s (HTTP %s)", target_url, status_code)
                return True
            logger.debug("Health check returned HTTP %s, retrying...", status_code)
        except (subprocess.TimeoutExpired, subprocess.SubprocessError):
            logger.debug("Health check failed, retrying...")

        time.sleep(interval)

    logger.warning("Target did not become healthy within %ds", timeout)
    return False


def teardown(
    *,
    container_names: list[str] | None = None,
    network_name: str | None = None,
    image_tag: str | None = None,
) -> None:
    """Force-remove containers, network, and optionally the built image.

    Best-effort: errors are logged but never raised so cleanup always
    runs to completion.
    """
    for name in container_names or []:
        try:
            _run(["docker", "rm", "-f", name], check=False)
            logger.debug("Removed container: %s", name)
        except (subprocess.SubprocessError, subprocess.TimeoutExpired):
            logger.warning("Failed to remove container: %s", name)

    if network_name:
        try:
            _run(["docker", "network", "rm", network_name], check=False)
            logger.debug("Removed network: %s", network_name)
        except (subprocess.SubprocessError, subprocess.TimeoutExpired):
            logger.warning("Failed to remove network: %s", network_name)

    if image_tag:
        try:
            _run(["docker", "rmi", "-f", image_tag], check=False)
            logger.debug("Removed image: %s", image_tag)
        except (subprocess.SubprocessError, subprocess.TimeoutExpired):
            logger.warning("Failed to remove image: %s", image_tag)
