"""Build (or locate) the kernel + rootfs a Firecracker microVM boots.

Two ways the DAST stage gets its microVM assets:

1. **Bring your own** — the ``firecracker:`` block in ``securescope.yml`` points
   at an existing ``kernel_image`` + ``rootfs_image``.  The rootfs is treated as
   a *base* image and the repo is injected per-run by
   :func:`app.dast.firecracker_ops.provision_rootfs`.

2. **Auto-build** — the paths are absent, so we shell out to
   ``deploy/firecracker/build-rootfs.sh`` to build a *complete* rootfs from the
   target repo's Dockerfile (repo already baked in) plus a Firecracker kernel.

:func:`ensure_firecracker_assets` picks between them and returns a
:class:`FirecrackerAssets` describing the result.  The auto-build path needs
Docker + root on the (Linux/KVM) host; when that is not possible it raises
:class:`FirecrackerUnavailable` with an actionable message so the controller
can skip or fall back instead of guessing.
"""

from __future__ import annotations

import logging
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from ..config import DastConfig
from .firecracker_ops import FirecrackerUnavailable

logger = logging.getLogger("securescope.dast.firecracker.assets")

# Init baked into an auto-built rootfs by build-rootfs.sh.
BAKED_INIT = "/sbin/securescope-init"


def builder_script() -> Path:
    """Absolute path to the rootfs builder shipped in the repo."""
    # backend/app/dast/firecracker_assets.py -> repo root is 4 parents up.
    return Path(__file__).resolve().parents[3] / "deploy" / "firecracker" / "build-rootfs.sh"


@dataclass
class FirecrackerAssets:
    """Resolved microVM inputs plus how the repo gets into the guest."""

    kernel_image: str
    rootfs_image: str
    # ``prebuilt`` rootfs already contains the repo (baked from its Docker
    # image) and boots straight into ``init_path``; otherwise the rootfs is a
    # base image that still needs per-run repo provisioning.
    prebuilt: bool
    init_path: str | None = None


def assets_present(config: DastConfig) -> bool:
    """True when both configured images exist on disk."""
    return bool(
        config.fc_kernel_image
        and config.fc_rootfs_image
        and Path(config.fc_kernel_image).is_file()
        and Path(config.fc_rootfs_image).is_file()
    )


def build_command(
    repo_root: Path,
    config: DastConfig,
    output_dir: Path,
) -> list[str]:
    """Construct the ``build-rootfs.sh`` invocation (pure — unit-testable)."""
    cmd = [
        str(builder_script()),
        "--repo", str(repo_root),
        "--start", config.fc_start_command,
        "--out", str(output_dir),
        "--port", str(config.target_port),
        "--size-mb", str(_rootfs_size_mb(config)),
    ]
    if config.fc_kernel_image:  # reuse a provided kernel instead of downloading
        cmd += ["--kernel", config.fc_kernel_image]
    return cmd


def _rootfs_size_mb(config: DastConfig) -> int:
    # Give the guest headroom over its RAM for the app + dependencies.
    return max(512, config.fc_mem_mib * 2)


def ensure_firecracker_assets(
    config: DastConfig,
    repo_root: Path,
    output_dir: Path,
    *,
    log_sink: Callable[[str], None] | None = None,
) -> FirecrackerAssets:
    """Resolve microVM assets, auto-building from the repo's Dockerfile if needed."""

    def audit(message: str) -> None:
        logger.info(message)
        if log_sink is not None:
            log_sink(message)

    if not config.fc_start_command:
        raise FirecrackerUnavailable(
            "microVM sandbox requires firecracker.start_command in securescope.yml."
        )

    # Case 1: caller supplied ready images -> use as a base rootfs.
    if assets_present(config):
        audit("Using configured Firecracker kernel + base rootfs.")
        return FirecrackerAssets(
            kernel_image=config.fc_kernel_image,
            rootfs_image=config.fc_rootfs_image,
            prebuilt=False,
        )

    # Case 2: auto-build a complete rootfs from the repo's Dockerfile.
    script = builder_script()
    if not script.is_file():
        raise FirecrackerUnavailable(f"rootfs builder not found at {script}.")
    if shutil.which("docker") is None:
        raise FirecrackerUnavailable(
            "microVM assets are not built and Docker is unavailable to build them; "
            "provide firecracker.kernel_image + firecracker.rootfs_image, or install Docker."
        )
    dockerfile = repo_root / config.dockerfile
    if not dockerfile.is_file():
        raise FirecrackerUnavailable(
            f"cannot auto-build rootfs: {config.dockerfile} not found in the repo. "
            "Provide firecracker.rootfs_image instead."
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    cmd = build_command(repo_root, config, output_dir)
    audit("Auto-building Firecracker rootfs from the repository Dockerfile.")
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=1200)
    except subprocess.CalledProcessError as exc:
        raise FirecrackerUnavailable(
            f"rootfs build failed (exit {exc.returncode}): {(exc.stderr or '')[-400:]}"
        ) from exc
    except (subprocess.TimeoutExpired, FileNotFoundError, PermissionError) as exc:
        raise FirecrackerUnavailable(f"rootfs build could not run: {exc}") from exc

    kernel = output_dir / "vmlinux.bin"
    rootfs = output_dir / "rootfs.ext4"
    if not kernel.is_file() or not rootfs.is_file():
        raise FirecrackerUnavailable("rootfs build did not produce the expected assets.")

    audit("Firecracker assets built; guest boots the repo directly.")
    return FirecrackerAssets(
        kernel_image=str(kernel),
        rootfs_image=str(rootfs),
        prebuilt=True,
        init_path=BAKED_INIT,
    )
