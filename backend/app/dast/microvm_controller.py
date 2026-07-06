"""microVM DAST controller — boot the repo in Firecracker, then attack it.

Entry point for ``sandbox: firecracker`` scans.  It:

1. Checks the host can run KVM (:func:`firecracker_available`).
2. Provisions a per-run rootfs with the repository + start command injected.
3. Boots the microVM and waits for the guest app to come up.
4. Runs the in-process attack-injection harness against the guest.
5. Converts confirmed attacks into ``Finding`` objects (offline remediation).
6. Tears the microVM down — always, via ``finally``.

When the host cannot boot a microVM (e.g. macOS dev box, no ``/dev/kvm``),
it does **not** fake a run: it either falls back to the Docker sandbox (when
``allow_docker_fallback`` is set and Docker is present) or records the stage
as skipped with a clear reason.
"""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Callable

from ..config import DastConfig
from .attack_findings import attack_results_to_findings
from .attacks import run_attacks
from .controller import DastResult, run_dast_scan as run_docker_dast_scan
from .firecracker_assets import ensure_firecracker_assets
from .firecracker_ops import (
    FirecrackerUnavailable,
    MicroVMConfig,
    MicroVMHandle,
    boot_microvm,
    firecracker_available,
    provision_rootfs,
    teardown_microvm,
    wait_for_boot,
)

logger = logging.getLogger("securescope.dast.microvm")


def _skipped(reason: str, warnings: list[str], logs: list[str], start: float) -> DastResult:
    return DastResult(
        findings=[],
        target_healthy=False,
        scanner_ran=False,
        duration_ms=round((time.perf_counter() - start) * 1000),
        warnings=warnings + [reason],
        logs=logs,
    )


def run_microvm_dast_scan(
    *,
    repo_root: Path,
    config: DastConfig,
    offline: bool = False,
    log_sink: Callable[[str], None] | None = None,
) -> DastResult:
    """Boot the repo in a Firecracker microVM and run the attack harness."""
    start = time.perf_counter()
    warnings: list[str] = []
    logs: list[str] = []

    def audit(message: str) -> None:
        logs.append(message)
        if log_sink is not None:
            log_sink(message)

    if config.fc_remote_host:
        from .firecracker_remote import run_remote_microvm_dast_scan

        return run_remote_microvm_dast_scan(
            repo_root=repo_root, config=config, offline=offline, log_sink=log_sink
        )

    ok, reason = firecracker_available()
    if not ok:
        audit(f"Firecracker microVM unavailable: {reason}")
        if config.allow_docker_fallback:
            from .docker_ops import docker_available

            if docker_available():
                audit("Falling back to the hardened Docker sandbox for this scan.")
                docker_result = run_docker_dast_scan(
                    repo_root=repo_root, config=config, offline=offline, log_sink=log_sink
                )
                # If attack injection is on, the Docker path (Nuclei) still
                # covers it; note the fallback in warnings for transparency.
                docker_result.warnings.append(
                    f"microVM requested but unavailable ({reason}); ran Docker sandbox instead."
                )
                return docker_result
            audit("Docker also unavailable; sandbox stage skipped.")
        return _skipped(
            f"Firecracker microVM unavailable and no fallback: {reason}",
            warnings, logs, start,
        )

    handle: MicroVMHandle | None = None
    workdir = repo_root.parent / f"fc-run-{repo_root.name}"
    try:
        # Resolve (or auto-build from the repo Dockerfile) the kernel + rootfs.
        assets = ensure_firecracker_assets(
            config, repo_root, workdir / "assets", log_sink=log_sink
        )
        vm_cfg = MicroVMConfig(
            kernel_image=assets.kernel_image,
            rootfs_image=assets.rootfs_image,
            app_port=config.target_port,
            vcpus=config.fc_vcpus,
            mem_mib=config.fc_mem_mib,
            healthcheck_path=config.healthcheck_path,
            start_timeout=config.startup_timeout,
        )

        if assets.prebuilt:
            # The repo is already baked into the image; boot its init directly.
            vm_cfg.extra_boot_args = f"init={assets.init_path}"
            audit("Booting auto-built microVM (repository baked into the rootfs).")
        else:
            audit("Provisioning base rootfs with the repository and start command.")
            vm_cfg.rootfs_image = provision_rootfs(
                base_rootfs=assets.rootfs_image,
                repo_root=repo_root,
                start_command=config.fc_start_command,
                workdir=workdir,
                app_port=config.target_port,
            )

        audit(f"Booting Firecracker microVM ({vm_cfg.vcpus} vCPU, {vm_cfg.mem_mib} MiB).")
        handle = boot_microvm(vm_cfg, workdir=workdir)

        audit(f"Waiting up to {vm_cfg.start_timeout}s for the guest application.")
        healthy = wait_for_boot(
            handle.base_url,
            healthcheck_path=vm_cfg.healthcheck_path,
            timeout=vm_cfg.start_timeout,
        )
        if not healthy:
            warnings.append(
                f"Guest application did not respond within {vm_cfg.start_timeout}s; "
                "attack results may be incomplete."
            )
            audit("Guest health check failed; probing anyway with reduced confidence.")
        else:
            audit("Guest application is up. Beginning attack injection.")

        run = run_attacks(
            handle.base_url,
            attacks=config.attacks or None,
            seeds=config.attack_seeds,
            dos_requests=config.dos_requests,
            log_sink=log_sink,
        )
        findings = attack_results_to_findings(run.results)
        logs.extend(run.log)

        audit(
            f"Attack injection complete: {len(findings)} confirmed "
            f"vulnerability(ies) from {len(run.attacks_run)} attack vector(s)."
        )
        return DastResult(
            findings=findings,
            target_healthy=healthy,
            scanner_ran=True,
            duration_ms=round((time.perf_counter() - start) * 1000),
            warnings=warnings,
            logs=logs,
        )

    except FirecrackerUnavailable as exc:
        audit(f"microVM boot failed: {exc}")
        return _skipped(f"microVM boot failed: {exc}", warnings, logs, start)
    except Exception as exc:  # never crash the overall pipeline
        logger.exception("microVM DAST scan failed")
        audit(f"microVM DAST scan failed: {exc}")
        return _skipped(f"microVM DAST scan failed: {exc}", warnings, logs, start)
    finally:
        if handle is not None:
            audit("Tearing down microVM (guest, tap device, control socket).")
            teardown_microvm(handle)
