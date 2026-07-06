#!/usr/bin/env bash
#
# build-rootfs.sh — turn a target repository into Firecracker microVM assets.
#
# Produces two files the SecureScope DAST `firecracker:` config block points at:
#   * <out>/vmlinux.bin   — an uncompressed, Firecracker-compatible kernel
#   * <out>/rootfs.ext4   — an ext4 root filesystem with the repo + app baked in
#
# The rootfs is built the standard Firecracker way: build the repo's Docker
# image, export its filesystem into a fresh ext4 image, and install a tiny init
# that brings up eth0 (from the kernel `ip=` cmdline) and execs the app.
#
# REQUIREMENTS (this is honest — it will not run anywhere else):
#   * Linux host (ext4 loop-mount + /dev needed)
#   * root / sudo (mount, mknod)
#   * docker (to build & export the target image)
#
# Usage:
#   deploy/firecracker/build-rootfs.sh \
#       --repo   /path/to/target/repo \
#       --start  "python -m app" \
#       --out    /opt/fc \
#       [--port 8080] [--size-mb 1024] [--kernel /path/to/vmlinux.bin]
#
set -euo pipefail

REPO=""
START_CMD=""
OUT="/opt/fc"
PORT="8080"
SIZE_MB="1024"
KERNEL=""
# Firecracker publishes ready-to-boot CI kernels; override for a pinned build.
KERNEL_URL="${FIRECRACKER_KERNEL_URL:-https://s3.amazonaws.com/spec.ccfc.min/img/quickstart_guide/x86_64/kernels/vmlinux.bin}"

die() { echo "error: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)   REPO="$2"; shift 2 ;;
    --start)  START_CMD="$2"; shift 2 ;;
    --out)    OUT="$2"; shift 2 ;;
    --port)   PORT="$2"; shift 2 ;;
    --size-mb) SIZE_MB="$2"; shift 2 ;;
    --kernel) KERNEL="$2"; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done

[[ "$(uname -s)" == "Linux" ]] || die "Firecracker assets can only be built on Linux (host is $(uname -s))."
[[ -n "$REPO" ]] || die "--repo is required"
[[ -n "$START_CMD" ]] || die "--start (app start command) is required"
[[ -d "$REPO" ]] || die "repo not found: $REPO"
command -v docker >/dev/null 2>&1 || die "docker is required to build the rootfs"
[[ "$(id -u)" -eq 0 ]] || die "must run as root (mount + mknod). Re-run with sudo."

mkdir -p "$OUT"
ROOTFS="$OUT/rootfs.ext4"
KERNEL_OUT="$OUT/vmlinux.bin"

# --- 1. Kernel ------------------------------------------------------------- #
if [[ -n "$KERNEL" ]]; then
  cp -f "$KERNEL" "$KERNEL_OUT"
  echo "[kernel] copied $KERNEL -> $KERNEL_OUT"
elif [[ ! -f "$KERNEL_OUT" ]]; then
  echo "[kernel] downloading $KERNEL_URL"
  curl -fsSL "$KERNEL_URL" -o "$KERNEL_OUT" || die "kernel download failed; pass --kernel <path> instead"
else
  echo "[kernel] reusing existing $KERNEL_OUT"
fi

# --- 2. Build & export the target image ------------------------------------ #
IMAGE="securescope-fc-target:latest"
echo "[image] docker build $REPO -> $IMAGE"
docker build -t "$IMAGE" "$REPO"

CID="$(docker create "$IMAGE")"
trap 'docker rm -f "$CID" >/dev/null 2>&1 || true' EXIT

# --- 3. Pack the filesystem into an ext4 image ----------------------------- #
echo "[rootfs] creating ${SIZE_MB}MiB ext4 image"
rm -f "$ROOTFS"
dd if=/dev/zero of="$ROOTFS" bs=1M count="$SIZE_MB" status=none
mkfs.ext4 -q "$ROOTFS"

MNT="$(mktemp -d)"
mount -o loop "$ROOTFS" "$MNT"
trap 'umount "$MNT" 2>/dev/null || true; rmdir "$MNT" 2>/dev/null || true; docker rm -f "$CID" >/dev/null 2>&1 || true' EXIT

echo "[rootfs] exporting container filesystem"
docker export "$CID" | tar -x -C "$MNT"

# --- 4. Install the SecureScope init hook ---------------------------------- #
# Firecracker passes `ip=<guest>::<gw>:<mask>::eth0:off`; the kernel configures
# eth0 before init runs, so we just cd into the app and exec the start command.
mkdir -p "$MNT/opt/securescope" "$MNT/sbin"
cat > "$MNT/opt/securescope/init.sh" <<EOF
#!/bin/sh
mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sys /sys 2>/dev/null || true
ip link set eth0 up 2>/dev/null || true
export PORT=$PORT
cd / || exit 1
exec $START_CMD
EOF
chmod +x "$MNT/opt/securescope/init.sh"

# Boot straight into our hook as PID 1.
ln -sf /opt/securescope/init.sh "$MNT/sbin/securescope-init"

sync
umount "$MNT"; rmdir "$MNT"
trap 'docker rm -f "$CID" >/dev/null 2>&1 || true' EXIT

echo ""
echo "Done. Point securescope.yml at:"
echo "  firecracker:"
echo "    kernel_image: $KERNEL_OUT"
echo "    rootfs_image: $ROOTFS"
echo "    start_command: \"$START_CMD\""
echo "  (boot the hook with extra_boot_args: init=/sbin/securescope-init)"
