"""DAST controller — orchestrates the full build → run → scan → teardown cycle.

This is the single entry point called by :func:`app.pipeline.build_scan`
when DAST is enabled in ``securescope.yml``.  It:

1. Verifies Docker is available.
2. Builds the target image from the user-provided Dockerfile.
3. Creates an isolated Docker network (no internet egress).
4. Starts the target container with strict resource / security limits.
5. Waits for the target to become healthy.
6. Runs the Nuclei scanner sidecar on the same network.
7. Parses the scanner output into SecureScope ``Finding`` objects.
8. Tears down all containers and the network.

Every step is wrapped in try/finally to guarantee cleanup.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field as dataclass_field
from pathlib import Path
from typing import Callable

from ..config import DastConfig
from ..models import Finding

from .docker_ops import (
    build_image,
    create_network,
    docker_available,
    ensure_templates_downloaded,
    run_scanner_container,
    run_target_container,
    teardown,
    wait_for_healthy,
)
from .nuclei import parse_nuclei_output
from .findings import nuclei_results_to_findings

logger = logging.getLogger("securescope.dast")


@dataclass
class DastResult:
    """Return value of a DAST scan run."""

    findings: list[Finding]
    target_healthy: bool
    scanner_ran: bool
    duration_ms: int
    warnings: list[str]
    logs: list[str] = dataclass_field(default_factory=list)


def run_dast_scan(
    *,
    repo_root: Path,
    config: DastConfig,
    offline: bool = False,
    log_sink: "Callable[[str], None] | None" = None,
) -> DastResult:
    """Run the full DAST pipeline: build → start → probe → teardown.

    Returns a :class:`DastResult` containing the DAST findings and
    metadata.  Failures are captured as warnings rather than exceptions
    so the overall scan can still complete with SAST/SCA results.

    When ``config.sandbox == "firecracker"`` the scan is dispatched to the
    microVM controller, which boots the repository inside a Firecracker guest
    and runs the attack-injection harness against it (falling back to this
    Docker path only when the host cannot run a microVM).

    Parameters
    ----------
    repo_root:
        Path to the cloned / materialised repository root.
    config:
        The parsed :class:`DastConfig` from ``securescope.yml``.
    offline:
        Whether the scan is running in offline mode.
    log_sink:
        Optional callback receiving human-readable progress lines as the
        scan runs (used to stream the live sandbox view to the dashboard).
    """
    import time

    # Dispatch microVM scans to the Firecracker controller.  Imported lazily to
    # avoid a circular import (microvm_controller imports this module).
    if config.sandbox == "firecracker":
        from .microvm_controller import run_microvm_dast_scan

        return run_microvm_dast_scan(
            repo_root=repo_root, config=config, offline=offline, log_sink=log_sink
        )

    start = time.perf_counter()
    warnings: list[str] = []

    # Generate unique resource names to avoid collisions with parallel scans.
    run_id = uuid.uuid4().hex[:8]
    image_tag = f"securescope-dast-target:{run_id}"
    network_name = f"securescope-dast-net-{run_id}"
    target_name = f"securescope-dast-target-{run_id}"
    scanner_name = f"securescope-dast-scanner-{run_id}"

    # Pre-flight check: is Docker available?
    if not docker_available():
        logger.warning("Docker is not available — skipping DAST stage")
        return DastResult(
            findings=[],
            target_healthy=False,
            scanner_ran=False,
            duration_ms=round((time.perf_counter() - start) * 1000),
            warnings=["Docker is not available. DAST stage skipped."],
        )

    try:
        # Step 0: Ensure Nuclei templates are downloaded/cached in a volume
        ensure_templates_downloaded(offline=offline)

        # Step 0.5: Resolve merged build-time/runtime environment variables.
        # Start with default fallback values for common libraries (e.g. Next.js, Better-Auth, Drizzle).
        merged_env = {
            "DATABASE_URL": "postgresql://postgres:postgres@localhost:5432/postgres",
            "MONGODB_URI": "mongodb://localhost:27017/mock",
            "REDIS_URL": "redis://localhost:6379/0",
            "BETTER_AUTH_SECRET": "a_very_secure_secret_for_better_auth_minimum_32_characters",
            "BETTER_AUTH_URL": "http://localhost:3000",
            "NEXTAUTH_SECRET": "a_very_secure_secret_for_next_auth_minimum_32_characters",
            "NEXTAUTH_URL": "http://localhost:3000",
            "GOOGLE_CLIENT_ID": "mock",
            "GOOGLE_CLIENT_SECRET": "mock",
            "GITHUB_CLIENT_ID": "mock",
            "GITHUB_CLIENT_SECRET": "mock",
        }
        # Override and extend with user-configured custom environment variables.
        if config.env:
            merged_env.update(config.env)

        # Write them to the workspace .env file if it doesn't exist.
        env_file = repo_root / ".env"
        if not env_file.exists():
            env_content = "\n".join(f"{k}={v}" for k, v in merged_env.items()) + "\n"
            try:
                env_file.write_text(env_content, encoding="utf-8")
                logger.debug("Wrote .env file to satisfy build requirements")
            except Exception as e:
                logger.warning("Failed to write .env file: %s", e)

        # Step 1: Build the target image
        logger.info("DAST Stage 1/4: Building target image from %s", config.dockerfile)
        try:
            build_image(
                context_dir=repo_root,
                dockerfile=config.dockerfile,
                tag=image_tag,
                build_args=merged_env,
            )
        except FileNotFoundError as exc:
            warnings.append(str(exc))
            return DastResult(
                findings=[],
                target_healthy=False,
                scanner_ran=False,
                duration_ms=round((time.perf_counter() - start) * 1000),
                warnings=warnings,
            )
        except Exception as exc:
            warnings.append(f"Docker build failed: {exc}")
            return DastResult(
                findings=[],
                target_healthy=False,
                scanner_ran=False,
                duration_ms=round((time.perf_counter() - start) * 1000),
                warnings=warnings,
            )

        # Step 2: Create isolated network
        logger.info("DAST Stage 2/4: Creating isolated network")
        create_network(name=network_name)

        # Step 3: Start the target container
        logger.info("DAST Stage 3/4: Starting target container")
        container = run_target_container(
            image=image_tag,
            network=network_name,
            name=target_name,
            port=config.target_port,
            memory_limit=config.memory_limit,
            cpu_limit=config.cpu_limit,
        )

        # Wait for the target to become healthy
        healthy = wait_for_healthy(
            container_name=target_name,
            network=network_name,
            healthcheck_path=config.healthcheck_path,
            expected_status=config.healthcheck_status,
            target_port=config.target_port,
            timeout=config.startup_timeout,
        )

        if not healthy:
            warnings.append(
                f"Target application did not become healthy within "
                f"{config.startup_timeout}s.  DAST probes may produce "
                f"incomplete results."
            )
            logger.warning("Proceeding with DAST scan despite unhealthy target")

        # Step 4: Run the scanner
        logger.info("DAST Stage 4/4: Running Nuclei scanner")
        raw_output = run_scanner_container(
            network=network_name,
            target_url=container.internal_url,
            scan_timeout=config.scan_timeout,
            scanner_name=scanner_name,
            templates=config.templates or None,
        )

        # Parse and convert findings
        nuclei_results = parse_nuclei_output(raw_output)
        findings = nuclei_results_to_findings(nuclei_results)

        logger.info(
            "DAST scan complete: %d findings from %d Nuclei results",
            len(findings),
            len(nuclei_results),
        )

        return DastResult(
            findings=findings,
            target_healthy=healthy,
            scanner_ran=True,
            duration_ms=round((time.perf_counter() - start) * 1000),
            warnings=warnings,
        )

    except Exception as exc:
        # Catch-all: DAST should never crash the overall pipeline
        logger.exception("DAST scan failed with unexpected error")
        warnings.append(f"DAST scan failed: {exc}")
        return DastResult(
            findings=[],
            target_healthy=False,
            scanner_ran=False,
            duration_ms=round((time.perf_counter() - start) * 1000),
            warnings=warnings,
        )

    finally:
        # Guaranteed cleanup: always tear down containers and network
        teardown(
            container_names=[target_name, scanner_name],
            network_name=network_name,
            image_tag=image_tag,
        )
