#!/usr/bin/env bash
set -euo pipefail

# Build a bootable ARM64 or x86_64 Linux kido image from any Docker/OCI image.
# Compiles static musl kido-agent, extracts Alpine linux-virt kernel + minimal
# virtio/ext4 initramfs, injects /sbin/kido-init into a sparse ext4 disk.img
# using userspace mke2fs -d (zero host root/sudo needed), and imports into kido
# via `kido import-linux`.

usage() {
  cat <<'EOF'
Usage: scripts/build-linux-image.sh [OPTIONS] DOCKER_IMAGE KIDO_IMAGE[:TAG]

Build an ARM64 or x86_64 Linux guest image for kido.

Options:
  --arch ARCH        Guest architecture: arm64 (default) or amd64
  --size SIZE        Sparse ext4 disk size (default: 2G)
  --apk "PKGS..."    Extra Alpine apk packages to install in the rootfs
  --kido PATH        Path to kido CLI binary (default: bin/kido or PATH)
  --agent PATH       Prebuilt static musl kido-agent binary for target arch
  --out-dir DIR      Keep built artifacts (kernel, initrd.cpio, disk.img, root.uuid) in DIR
  --no-import        Build artifacts only without running kido import-linux
  -h, --help         Show this help message

Examples:
  scripts/build-linux-image.sh alpine:3.21 linux-alpine:latest
  scripts/build-linux-image.sh --arch amd64 --apk "python3" alpine:3.21 linux-alpine:amd64
  scripts/build-linux-image.sh python:3.12-alpine linux-python:3.12
  scripts/build-linux-image.sh elixir:1.18-alpine linux-elixir:1.18
EOF
}

ARCH="arm64"
DISK_SIZE="2G"
EXTRA_APK=""
KIDO_BIN=""
AGENT_BIN=""
OUT_DIR=""
NO_IMPORT=0

while [ $# -gt 0 ]; do
  case "$1" in
    --arch)
      ARCH="${2:?--arch requires an argument}"
      shift 2
      ;;
    --size)
      DISK_SIZE="${2:?--size requires an argument}"
      shift 2
      ;;
    --apk)
      EXTRA_APK="${2:?--apk requires an argument}"
      shift 2
      ;;
    --kido)
      KIDO_BIN="${2:?--kido requires an argument}"
      shift 2
      ;;
    --agent)
      AGENT_BIN="${2:?--agent requires an argument}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:?--out-dir requires an argument}"
      shift 2
      ;;
    --no-import)
      NO_IMPORT=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      break
      ;;
    -*)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      break
      ;;
  esac
done

if [ $# -ne 2 ]; then
  usage >&2
  exit 2
fi

case "$ARCH" in
  arm64|aarch64)
    ARCH="arm64"
    RUST_TARGET="aarch64-unknown-linux-musl"
    DOCKER_PLATFORM="linux/arm64"
    ;;
  amd64|x86_64)
    ARCH="amd64"
    RUST_TARGET="x86_64-unknown-linux-musl"
    DOCKER_PLATFORM="linux/amd64"
    ;;
  *)
    echo "error: unsupported --arch '$ARCH' (want arm64 or amd64)" >&2
    exit 2
    ;;
esac

if ! printf '%s' "$DISK_SIZE" | grep -Eq '^[0-9]+[KMGTP]?$'; then
  echo "error: invalid --size '$DISK_SIZE' (expected digits with optional K/M/G/T/P suffix)" >&2
  exit 2
fi

if [ -n "$EXTRA_APK" ]; then
  set -f
  for pkg in $EXTRA_APK; do
    case "$pkg" in
      -*)
        echo "error: --apk package name must not start with '-': $pkg" >&2
        exit 2
        ;;
    esac
    if ! printf '%s' "$pkg" | grep -Eq '^[A-Za-z0-9._+@~=-]+$'; then
      echo "error: invalid --apk package token: $pkg" >&2
      exit 2
    fi
  done
  set +f
fi

DOCKER_IMAGE="$1"
KIDO_IMAGE="$2"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if ! command -v docker >/dev/null 2>&1; then
  echo "error: docker is required to extract OCI rootfs and build ext4 without root" >&2
  exit 1
fi

if [ "$NO_IMPORT" -eq 0 ] && [ -z "$KIDO_BIN" ]; then
  if [ -x "$REPO_ROOT/bin/kido" ]; then
    KIDO_BIN="$REPO_ROOT/bin/kido"
  elif command -v kido >/dev/null 2>&1; then
    KIDO_BIN="$(command -v kido)"
  else
    echo "error: cannot locate kido binary (run 'make build' or pass --kido PATH)" >&2
    exit 1
  fi
fi

WORK=""
CID=""
cleanup() {
  if [ -n "$CID" ]; then
    docker rm -f "$CID" >/dev/null 2>&1 || true
  fi
  if [ -n "$WORK" ] && [ -z "$OUT_DIR" ]; then
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

if [ -n "$OUT_DIR" ]; then
  mkdir -p "$OUT_DIR"
  WORK="$(cd "$OUT_DIR" && pwd)"
else
  WORK="$(mktemp -d "${TMPDIR:-/tmp}/kido-build-linux.XXXXXX")"
fi

echo "==> [1/4] Preparing static $RUST_TARGET kido-agent..."
if [ -n "$AGENT_BIN" ]; then
  if [ ! -f "$AGENT_BIN" ]; then
    echo "error: --agent file not found: $AGENT_BIN" >&2
    exit 1
  fi
  cp "$AGENT_BIN" "$WORK/kido-agent"
  chmod 0755 "$WORK/kido-agent"
elif command -v cargo >/dev/null 2>&1 && command -v rustup >/dev/null 2>&1 && \
     rustup target list --installed 2>/dev/null | grep -qx "$RUST_TARGET"; then
  (cd "$REPO_ROOT/agent-rs" && cargo build --release --locked --target "$RUST_TARGET")
  cp "$REPO_ROOT/agent-rs/target/$RUST_TARGET/release/kido-agent" "$WORK/kido-agent"
  chmod 0755 "$WORK/kido-agent"
else
  echo "    (local musl target unavailable; compiling inside rust:alpine container)"
  docker run --rm --platform "$DOCKER_PLATFORM" \
    -e "RUST_TARGET=$RUST_TARGET" \
    -v "$REPO_ROOT/agent-rs:/src:ro" \
    -v "$WORK:/out" \
    rust:alpine sh -eu -c '
      apk add --no-cache musl-dev >/dev/null
      cp -a /src /tmp/agent-rs
      cd /tmp/agent-rs
      cargo build --release --locked --target "$RUST_TARGET"
      cp "target/$RUST_TARGET/release/kido-agent" /out/kido-agent
      chmod 0755 /out/kido-agent
    '
fi

echo "==> [2/4] Extracting Alpine linux-virt ($ARCH) kernel and minimal virtio+ext4 initrd..."
docker run --rm --platform "$DOCKER_PLATFORM" \
  -e "TARGET_ARCH=$ARCH" \
  -v "$WORK:/out" \
  alpine:3.21 sh -eu -c '
    apk add --no-cache linux-virt busybox-static >/dev/null

    if [ "$TARGET_ARCH" = "amd64" ]; then
      cp /boot/vmlinuz-virt /out/kernel
      check_hdr="$(dd if=/out/kernel bs=1 skip=514 count=4 2>/dev/null || true)"
      check_sig="$(od -An -tx2 -j510 -N2 /out/kernel | tr -d " \n")"
      if [ "$check_hdr" != "HdrS" ] || [ "$check_sig" != "aa55" ]; then
        echo "error: extracted x86_64 kernel does not carry bzImage HdrS/0xaa55 header (got $check_hdr/$check_sig)" >&2
        exit 1
      fi
    else
      # Extract uncompressed ARM64 Image from EFI zboot vmlinuz-virt (or copy directly if raw Image).
      magic_zimg="$(dd if=/boot/vmlinuz-virt bs=1 skip=4 count=4 2>/dev/null || true)"
      magic_arm64="$(dd if=/boot/vmlinuz-virt bs=1 skip=56 count=4 2>/dev/null || true)"
      if [ "$magic_zimg" = "zimg" ]; then
        off="$(od -An -tu4 -j8 -N4 /boot/vmlinuz-virt | tr -d " \n")"
        sz="$(od -An -tu4 -j12 -N4 /boot/vmlinuz-virt | tr -d " \n")"
        comp="$(dd if=/boot/vmlinuz-virt bs=1 skip=24 count=4 2>/dev/null | tr -d "\0")"
        case "$comp" in
          gzip)
            dd if=/boot/vmlinuz-virt bs=1 skip="$off" count="$sz" 2>/dev/null | gzip -dc > /out/kernel
            ;;
          *)
            echo "error: unsupported EFI zboot compression tag: $comp" >&2
            exit 1
            ;;
        esac
      elif [ "$magic_arm64" = "ARMd" ]; then
        cp /boot/vmlinuz-virt /out/kernel
      else
        gzip -dc /boot/vmlinuz-virt > /out/kernel
      fi
      check_magic="$(dd if=/out/kernel bs=1 skip=56 count=4 2>/dev/null || true)"
      if [ "$check_magic" != "ARMd" ]; then
        echo "error: extracted kernel does not carry ARM64 Image magic (got $check_magic)" >&2
        exit 1
      fi
    fi

    # Build minimal fast-boot initramfs with static busybox + virtio & ext4 modules.
    kver="$(ls /lib/modules | head -n 1)"
    modroot="/lib/modules/$kver"
    rm -rf /tmp/initrd
    mkdir -p /tmp/initrd/bin /tmp/initrd/dev /tmp/initrd/proc /tmp/initrd/sys \
             /tmp/initrd/newroot /tmp/initrd/lib/modules
    cp /bin/busybox.static /tmp/initrd/bin/busybox
    chmod 0755 /tmp/initrd/bin/busybox
    for app in sh mount umount switch_root insmod usleep sleep findfs blkid mkdir mknod cat cp chmod rm; do
      ln -sf busybox "/tmp/initrd/bin/$app"
    done

    add_mod() {
      ord="$1"
      rel="$2"
      base="$(basename "$rel" .gz)"
      if [ -f "$modroot/$rel" ]; then
        case "$rel" in
          *.gz) gzip -dc "$modroot/$rel" > "/tmp/initrd/lib/modules/${ord}-${base}" ;;
          *)    cp "$modroot/$rel" "/tmp/initrd/lib/modules/${ord}-${base}" ;;
        esac
      fi
    }

    add_mod 01 kernel/drivers/block/virtio_blk.ko.gz
    add_mod 02 kernel/net/core/failover.ko.gz
    add_mod 03 kernel/drivers/net/net_failover.ko.gz
    add_mod 04 kernel/drivers/net/virtio_net.ko.gz
    add_mod 05 kernel/drivers/char/hw_random/rng-core.ko.gz
    add_mod 06 kernel/drivers/char/hw_random/virtio-rng.ko.gz
    add_mod 07 kernel/fs/fuse/fuse.ko.gz
    add_mod 08 kernel/fs/fuse/virtiofs.ko.gz
    add_mod 09 kernel/lib/crc16.ko.gz
    add_mod 10 kernel/crypto/crc32c_generic.ko.gz
    add_mod 10a kernel/arch/x86/crypto/crc32c-intel.ko.gz
    add_mod 11 kernel/lib/libcrc32c.ko.gz
    add_mod 12 kernel/fs/mbcache.ko.gz
    add_mod 13 kernel/fs/jbd2/jbd2.ko.gz
    add_mod 14 kernel/fs/ext4/ext4.ko.gz
    add_mod 15 kernel/net/vmw_vsock/vsock.ko.gz
    add_mod 16 kernel/net/vmw_vsock/vmw_vsock_virtio_transport_common.ko.gz
    add_mod 17 kernel/net/vmw_vsock/vmw_vsock_virtio_transport.ko.gz

    cat > /tmp/initrd/init <<"INITEOF"
#!/bin/sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev 2>/dev/null || /bin/busybox mount -t tmpfs tmpfs /dev

for m in /lib/modules/*.ko; do
  [ -f "$m" ] && /bin/busybox insmod "$m" 2>/dev/null || true
done

ROOT_SPEC=""
INIT_BIN="/sbin/kido-init"
set -f
for tok in $(/bin/busybox cat /proc/cmdline); do
  case "$tok" in
    root=*) ROOT_SPEC="${tok#root=}" ;;
    init=*) INIT_BIN="${tok#init=}" ;;
  esac
done
set +f

ROOT_DEV=""
i=0
while [ "$i" -lt 250 ]; do
  case "$ROOT_SPEC" in
    UUID=*)
      ROOT_DEV="$(/bin/busybox findfs "$ROOT_SPEC" 2>/dev/null || true)"
      ;;
    /dev/*)
      [ -b "$ROOT_SPEC" ] && ROOT_DEV="$ROOT_SPEC"
      ;;
    "")
      [ -b /dev/vda ] && ROOT_DEV="/dev/vda"
      ;;
  esac
  if [ -n "$ROOT_DEV" ] && [ -b "$ROOT_DEV" ]; then
    break
  fi
  /bin/busybox usleep 20000
  i=$((i + 1))
done

if [ -z "$ROOT_DEV" ] && [ -b /dev/vda ]; then
  ROOT_DEV="/dev/vda"
fi

if [ -z "$ROOT_DEV" ]; then
  echo "kido-initrd: root device not found ($ROOT_SPEC)" >&2
  exit 1
fi

/bin/busybox mount -t ext4 -o rw "$ROOT_DEV" /newroot
if [ -f /kido/host.pub ] && [ ! -L /kido/host.pub ]; then
  [ -L /newroot/run ] && /bin/busybox rm -f /newroot/run
  /bin/busybox mkdir -p /newroot/run
  if /bin/busybox mount -t tmpfs -o mode=0755,nosuid,nodev,noexec tmpfs /newroot/run; then
    /bin/busybox mkdir -p /newroot/run/kido
    /bin/busybox chmod 0755 /newroot/run/kido
    /bin/busybox cp /kido/host.pub /newroot/run/kido/host.pub
    /bin/busybox chmod 0444 /newroot/run/kido/host.pub
  fi
  /bin/busybox rm -f /kido/host.pub
fi
/bin/busybox umount /dev 2>/dev/null || true
/bin/busybox umount /sys 2>/dev/null || true
/bin/busybox umount /proc 2>/dev/null || true
exec /bin/busybox switch_root /newroot "$INIT_BIN"
INITEOF
    chmod 0755 /tmp/initrd/init
    (cd /tmp/initrd && find . | LC_ALL=C sort | cpio -o -H newc -R 0:0 --quiet | gzip -1 > /out/initrd.cpio)
  '

echo "==> [3/4] Exporting $DOCKER_IMAGE ($DOCKER_PLATFORM) and building sparse ext4 disk.img ($DISK_SIZE)..."
docker pull --platform "$DOCKER_PLATFORM" "$DOCKER_IMAGE" >/dev/null
CID="$(docker create --platform "$DOCKER_PLATFORM" "$DOCKER_IMAGE" /bin/sh)"

docker export "$CID" | docker run -i --rm --platform "$DOCKER_PLATFORM" \
  -e "DISK_SIZE=$DISK_SIZE" \
  -e "EXTRA_APK=$EXTRA_APK" \
  -v "$WORK:/out" \
  alpine:3.21 sh -eu -c '
    apk add --no-cache e2fsprogs >/dev/null
    rm -rf /tmp/rootfs
    mkdir -p /tmp/rootfs
    tar -xf - -C /tmp/rootfs

    if [ -n "$EXTRA_APK" ]; then
      if [ -x /tmp/rootfs/sbin/apk ] && [ ! -L /tmp/rootfs/sbin ]; then
        mkdir -p /tmp/rootfs/etc
        rm -f /tmp/rootfs/etc/resolv.conf
        cp /etc/resolv.conf /tmp/rootfs/etc/resolv.conf 2>/dev/null || true
        set -f
        chroot /tmp/rootfs /sbin/apk add --no-cache -- $EXTRA_APK >/dev/null
        set +f
        rm -f /tmp/rootfs/etc/resolv.conf
      else
        echo "warning: --apk specified but /sbin/apk not found in rootfs" >&2
      fi
    fi

    mkdir -p /tmp/rootfs/proc /tmp/rootfs/sys \
             /tmp/rootfs/dev /tmp/rootfs/dev/pts /tmp/rootfs/dev/shm \
             /tmp/rootfs/run /tmp/rootfs/tmp /tmp/rootfs/root /tmp/rootfs/etc

    # Handle merged-/usr distros where /sbin is a symlink to usr/sbin or /usr/sbin
    # without ever following a host-absolute symlink outside /tmp/rootfs.
    if [ -L /tmp/rootfs/sbin ]; then
      mkdir -p /tmp/rootfs/usr/sbin
      cp /out/kido-agent /tmp/rootfs/usr/sbin/kido-init
      chmod 0755 /tmp/rootfs/usr/sbin/kido-init
      ln -sf kido-init /tmp/rootfs/usr/sbin/kido-agent
    else
      mkdir -p /tmp/rootfs/sbin /tmp/rootfs/usr/sbin
      cp /out/kido-agent /tmp/rootfs/sbin/kido-init
      chmod 0755 /tmp/rootfs/sbin/kido-init
      if [ ! -L /tmp/rootfs/usr/sbin ]; then
        ln -sf /sbin/kido-init /tmp/rootfs/usr/sbin/kido-agent
      fi
    fi
    chmod 1777 /tmp/rootfs/tmp

    UUID="$(cat /proc/sys/kernel/random/uuid)"
    echo "$UUID" > /out/root.uuid
    rm -f /out/disk.img
    truncate -s "$DISK_SIZE" /out/disk.img
    mke2fs -t ext4 -q -F -d /tmp/rootfs -U "$UUID" -L kido-root /out/disk.img
  '

docker rm -f "$CID" >/dev/null 2>&1 || true
CID=""

UUID="$(tr -d ' \n\r' < "$WORK/root.uuid")"
echo "    kernel:      $(ls -lh "$WORK/kernel" | awk '{print $5}')"
echo "    initrd.cpio: $(ls -lh "$WORK/initrd.cpio" | awk '{print $5}')"
echo "    disk.img:    $(du -h "$WORK/disk.img" | awk '{print $1}') allocated / $DISK_SIZE logical (UUID=$UUID)"

if [ "$NO_IMPORT" -eq 0 ]; then
  echo "==> [4/4] Importing into kido as $KIDO_IMAGE..."
  "$KIDO_BIN" import-linux \
    --kernel "$WORK/kernel" \
    --initrd "$WORK/initrd.cpio" \
    --disk "$WORK/disk.img" \
    --root-uuid "$UUID" \
    "$KIDO_IMAGE"
else
  echo "==> [4/4] Skipping kido import-linux (--no-import); artifacts in $WORK"
fi
