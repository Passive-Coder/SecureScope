"""Firecracker microVM orchestration for the DAST sandbox.

This module boots the *entire target repository* inside a Firecracker
microVM — a hardware-virtualised guest with its own kernel — giving the
attack-injection harness a strong isolation boundary (a KVM guest, not a
shared-kernel container) to hammer.

Honesty about the platform
--------------------------
Firecracker is a KVM Virtual Machine Monitor. It **requires Linux with
``/dev/kvm``** (a bare-metal or nested-virt host).  It cannot run on macOS or
Windows, and standard GitHub-hosted runners do not expose ``/dev/kvm``.

Every entry point therefore begins with :func:`firecracker_available`.  When
the host cannot run a microVM, the functions raise
:class:`FirecrackerUnavailable` with a clear reason instead of pretending a
guest booted.  The controller catches this and either falls back to the
Docker sandbox (if allowed) or records the stage as skipped — it never
fabricates results.

What runs where
---------------
* Host (this code): creates a tap device, launches the ``firecracker``
  process, drives its REST API over a unix socket, and reaches the guest at
  ``http://<guest_ip>:<port>``.
* Guest (the rootfs): boots the provided kernel, brings up ``eth0`` from the
  kernel ``ip=`` cmdline, and its init runs the target app's start command.

The rootfs and kernel are supplied by configuration; :func:`provision_rootfs`
copies a base rootfs image and injects the repository + a start script into
it (requires root + loop mount on the host).
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import socket
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger("securescope.dast.firecracker")

_API_TIMEOUT = 10.0


class FirecrackerUnavailable(RuntimeError):
    """Raised when the host cannot boot a Firecracker microVM."""


@dataclass
class MicroVMConfig:
    """Everything needed to boot one target microVM."""

    kernel_image: str                 # path to an uncompressed vmlinux
    rootfs_image: str                 # path to an ext4 rootfs the guest boots
    app_port: int = 8080              # port the target app listens on inside the guest
    vcpus: int = 2
    mem_mib: int = 1024
    # Networking: a /30 point-to-point link between host tap and the guest.
    tap_device: str = "fc-tap0"
    host_ip: str = "172.30.0.1"       # host side of the tap
    guest_ip: str = "172.30.0.2"      # guest eth0 address
    netmask: str = "255.255.255.252"
    healthcheck_path: str = "/health"
    start_timeout: int = 60
    extra_boot_args: str = ""

    @property
    def base_url(self) -> str:
        return f"http://{self.guest_ip}:{self.app_port}"


@dataclass
class MicroVMHandle:
    """A booted (or attempted) microVM's live resources, for teardown."""

    config: MicroVMConfig
    process: subprocess.Popen | None
    api_socket: str
    tap_created: bool = False
    workdir: Path | None = None
    logs: list[str] = field(default_factory=list)

    @property
    def base_url(self) -> str:
        return self.config.base_url


# --------------------------------------------------------------------------- #
# Availability
# --------------------------------------------------------------------------- #
def firecracker_available() -> tuple[bool, str]:
    """Return ``(ok, reason)`` describing whether a microVM can boot here.

    Checks, in order: the OS is Linux, ``/dev/kvm`` exists and is writable,
    and the ``firecracker`` binary is on ``PATH``.
    """
    import platform

    if platform.system() != "Linux":
        return False, f"Firecracker requires Linux with KVM; host is {platform.system()}."
    kvm = Path("/dev/kvm")
    if not kvm.exists():
        return False, "/dev/kvm not present — the host has no KVM support (nested virt disabled?)."
    if not os.access(kvm, os.R_OK | os.W_OK):
        return False, "/dev/kvm is not read/writable by this user (add it to the 'kvm' group)."
    if shutil.which("firecracker") is None:
        return False, "'firecracker' binary not found on PATH."
    return True, "Firecracker + KVM available."


def require_firecracker() -> None:
    ok, reason = firecracker_available()
    if not ok:
        raise FirecrackerUnavailable(reason)


# --------------------------------------------------------------------------- #
# Boot-arg / API payload construction (pure, unit-testable)
# --------------------------------------------------------------------------- #
def build_boot_args(config: MicroVMConfig) -> str:
    """Build the guest kernel command line.

    Configures the console and the guest network from the kernel ``ip=``
    directive so no in-guest DHCP is required:
    ``ip=<guest>::<gateway>:<netmask>::eth0:off``.
    """
    ip_arg = f"ip={config.guest_ip}::{config.host_ip}:{config.netmask}::eth0:off"
    base = f"console=ttyS0 reboot=k panic=1 pci=off {ip_arg}"
    if config.extra_boot_args:
        base += " " + config.extra_boot_args.strip()
    return base


def build_api_payloads(config: MicroVMConfig) -> list[tuple[str, dict]]:
    """Build the ordered (api_path, json_body) pairs to configure the guest.

    Returned as data so tests can assert on the exact configuration without a
    running Firecracker process.
    """
    mac = "06:00:AC:1E:00:02"  # locally-administered MAC for the guest NIC
    return [
        (
            "/boot-source",
            {
                "kernel_image_path": config.kernel_image,
                "boot_args": build_boot_args(config),
            },
        ),
        (
            "/drives/rootfs",
            {
                "drive_id": "rootfs",
                "path_on_host": config.rootfs_image,
                "is_root_device": True,
                "is_read_only": False,
            },
        ),
        (
            "/machine-config",
            {"vcpu_count": config.vcpus, "mem_size_mib": config.mem_mib},
        ),
        (
            "/network-interfaces/eth0",
            {
                "iface_id": "eth0",
                "guest_mac": mac,
                "host_dev_name": config.tap_device,
            },
        ),
    ]


# --------------------------------------------------------------------------- #
# Firecracker REST API over the unix control socket
# --------------------------------------------------------------------------- #
def _api_request(api_socket: str, method: str, path: str, body: dict | None) -> int:
    """Send one HTTP/1.1 request to the Firecracker API over its unix socket.

    Firecracker's control plane is HTTP over ``AF_UNIX``; the stdlib http
    client can't target a unix socket directly, so we speak minimal HTTP by
    hand.  Returns the numeric HTTP status code.
    """
    payload = json.dumps(body or {}).encode()
    request = (
        f"{method} {path} HTTP/1.1\r\n"
        f"Host: localhost\r\n"
        f"Accept: application/json\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(payload)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode() + payload

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(_API_TIMEOUT)
        sock.connect(api_socket)
        sock.sendall(request)
        raw = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            raw += chunk

    status_line = raw.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    parts = status_line.split(" ")
    try:
        status = int(parts[1])
    except (IndexError, ValueError):
        status = 0
    if status >= 400:
        logger.warning("Firecracker API %s %s -> %s: %s", method, path, status, raw[-300:])
    return status


def configure_microvm(api_socket: str, config: MicroVMConfig) -> None:
    """Push boot-source, rootfs drive, machine-config and NIC to the guest."""
    for api_path, body in build_api_payloads(config):
        status = _api_request(api_socket, "PUT", api_path, body)
        if status >= 400:
            raise FirecrackerUnavailable(
                f"Firecracker rejected configuration for {api_path} (HTTP {status})."
            )


def start_instance(api_socket: str) -> None:
    status = _api_request(api_socket, "PUT", "/actions", {"action_type": "InstanceStart"})
    if status >= 400:
        raise FirecrackerUnavailable(f"InstanceStart failed (HTTP {status}).")


# --------------------------------------------------------------------------- #
# Host networking (tap device)
# --------------------------------------------------------------------------- #
def _run(cmd: list[str], *, check: bool = True) -> subprocess.CompletedProcess:
    logger.debug("host cmd: %s", " ".join(cmd))
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=check)


def setup_tap(config: MicroVMConfig) -> None:
    """Create and configure the host tap device for the guest link.

    Requires ``CAP_NET_ADMIN`` (typically root).  Idempotently removes a
    stale device of the same name first.
    """
    teardown_tap(config)  # best-effort clean slate
    _run(["ip", "tuntap", "add", "dev", config.tap_device, "mode", "tap"])
    _run(["ip", "addr", "add", f"{config.host_ip}/30", "dev", config.tap_device])
    _run(["ip", "link", "set", "dev", config.tap_device, "up"])
    logger.info("Created tap %s (%s)", config.tap_device, config.host_ip)


def teardown_tap(config: MicroVMConfig) -> None:
    _run(["ip", "link", "del", config.tap_device], check=False)


# --------------------------------------------------------------------------- #
# Rootfs provisioning (inject the repo + start command)
# --------------------------------------------------------------------------- #
def provision_rootfs(
    *,
    base_rootfs: str,
    repo_root: Path,
    start_command: str,
    workdir: Path,
    app_port: int = 8080,
) -> str:
    """Copy the base rootfs and inject the repository + a start script.

    Copies ``base_rootfs`` to a writable per-run image, loop-mounts it, rsyncs
    the repo into ``/opt/app`` and installs an init hook that runs
    ``start_command`` on boot.  Returns the path to the provisioned image.

    Requires root + loop-mount support on the host; raises
    :class:`FirecrackerUnavailable` if that is not possible.
    """
    src = Path(base_rootfs)
    if not src.is_file():
        raise FirecrackerUnavailable(f"Base rootfs image not found: {base_rootfs}")

    workdir.mkdir(parents=True, exist_ok=True)
    image = workdir / f"rootfs-{uuid.uuid4().hex[:8]}.ext4"
    shutil.copy2(src, image)

    mount_point = workdir / "mnt"
    mount_point.mkdir(exist_ok=True)
    try:
        _run(["mount", "-o", "loop", str(image), str(mount_point)])
    except (subprocess.CalledProcessError, FileNotFoundError) as exc:
        raise FirecrackerUnavailable(
            f"Could not loop-mount rootfs (need root + loop support): {exc}"
        ) from exc

    try:
        app_dir = mount_point / "opt" / "app"
        app_dir.mkdir(parents=True, exist_ok=True)
        # Copy the repository into the guest (excluding VCS metadata).
        _run(
            [
                "rsync", "-a", "--delete",
                "--exclude", ".git",
                f"{repo_root}/", f"{app_dir}/",
            ]
        )
        # Install a start hook the guest init executes after network is up.
        init_hook = mount_point / "etc" / "securescope-start.sh"
        init_hook.parent.mkdir(parents=True, exist_ok=True)
        init_hook.write_text(
            "#!/bin/sh\n"
            "cd /opt/app || exit 1\n"
            f"export PORT={app_port}\n"
            f"exec {start_command}\n",
            encoding="utf-8",
        )
        init_hook.chmod(0o755)
        logger.info("Provisioned rootfs %s with repo + start hook", image)
    finally:
        _run(["umount", str(mount_point)], check=False)

    return str(image)


# --------------------------------------------------------------------------- #
# Lifecycle
# --------------------------------------------------------------------------- #
def boot_microvm(config: MicroVMConfig, *, workdir: Path) -> MicroVMHandle:
    """Boot a Firecracker microVM from ``config``.

    Raises :class:`FirecrackerUnavailable` on any host that cannot run KVM,
    so callers can fall back cleanly.  On success the guest is reachable at
    ``handle.base_url`` once :func:`wait_for_boot` returns ``True``.
    """
    require_firecracker()

    for path in (config.kernel_image, config.rootfs_image):
        if not Path(path).is_file():
            raise FirecrackerUnavailable(f"Required image not found: {path}")

    workdir.mkdir(parents=True, exist_ok=True)
    api_socket = str(workdir / f"fc-{uuid.uuid4().hex[:8]}.sock")
    if os.path.exists(api_socket):
        os.unlink(api_socket)

    handle = MicroVMHandle(config=config, process=None, api_socket=api_socket, workdir=workdir)

    setup_tap(config)
    handle.tap_created = True

    logger.info("Launching firecracker (socket %s)", api_socket)
    handle.process = subprocess.Popen(
        ["firecracker", "--api-sock", api_socket],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )

    # Wait for the API socket to appear before configuring.
    deadline = time.monotonic() + 5.0
    while not os.path.exists(api_socket):
        if time.monotonic() > deadline:
            teardown_microvm(handle)
            raise FirecrackerUnavailable("Firecracker API socket never appeared.")
        if handle.process.poll() is not None:
            teardown_microvm(handle)
            raise FirecrackerUnavailable("Firecracker process exited before boot.")
        time.sleep(0.1)

    configure_microvm(api_socket, config)
    start_instance(api_socket)
    logger.info("microVM instance started; guest at %s", config.base_url)
    return handle


def wait_for_boot(
    base_url: str,
    *,
    healthcheck_path: str = "/health",
    timeout: int = 60,
) -> bool:
    """Poll the guest's health endpoint until it responds or ``timeout``."""
    import urllib.error
    import urllib.request

    url = base_url.rstrip("/") + healthcheck_path
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=4) as resp:
                if 200 <= resp.status < 500:
                    return True
        except urllib.error.HTTPError as exc:
            if 200 <= exc.code < 500:  # app is up, just no /health route
                return True
        except Exception:
            pass
        time.sleep(2.0)
    return False


def teardown_microvm(handle: MicroVMHandle) -> None:
    """Kill the guest, remove the tap, and clean up the API socket. Best-effort."""
    proc = handle.process
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    if handle.tap_created:
        teardown_tap(handle.config)
    try:
        if os.path.exists(handle.api_socket):
            os.unlink(handle.api_socket)
    except OSError:
        pass
    logger.info("microVM torn down")
