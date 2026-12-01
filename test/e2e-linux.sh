#!/usr/bin/env bash
# End-to-end Linux microVM regression test on a completely blank KIDO_HOME.
# Proves out-of-the-box `kido import-oci` (automatic verified kernel/initrd
# provisioning with zero pre-existing kernels) through images, inspect, run,
# snapshot, 4-way concurrent fork, strict isolation, and full cleanup.
#
# Usage:
#   test/e2e-linux.sh [OCI_SOURCE]
#
# Environment overrides:
#   KIDO_BIN=/path/to/kido   Use an existing installed kido binary (skip make)
#   KIDO_E2E_KEEP=1          Preserve the temporary KIDO_HOME after exit

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OCI_SOURCE="${1:-alpine:3.21}"
IMG_TAG="e2e-linux-alpine:3.21"
BASE_CTR="e2e-linux-base"
SNAP_NAME="e2e-linux-snap"
FORK_PREFIX="e2e-linux-fork"
STRICT_CTR="e2e-linux-strict"

HOST_OS="$(uname -s)"
HOST_MACH="$(uname -m)"
case "$HOST_MACH" in
  arm64|aarch64)
    GUEST_ARCH="arm64"
    UNAME_ARCH="aarch64"
    ;;
  x86_64|amd64)
    GUEST_ARCH="amd64"
    UNAME_ARCH="x86_64"
    ;;
  *)
    echo "e2e-linux: unsupported host architecture: $HOST_MACH" >&2
    exit 2
    ;;
esac

# Guarantee a blank KIDO_HOME with no inherited local kernel overrides or offline flag.
unset KIDO_LINUX_KERNEL KIDO_LINUX_KERNEL_ARM64 KIDO_LINUX_KERNEL_AMD64
unset KIDO_LINUX_INITRD KIDO_LINUX_INITRD_ARM64 KIDO_LINUX_INITRD_AMD64
unset KIDO_OFFLINE

export KIDO_HOME
# macOS TMPDIR (/var/folders/...) can exceed the 104-byte Unix socket sun_path limit
# once /containers/<id>/control.sock is appended; fall back to short /tmp when long.
e2e_tmp="${TMPDIR:-/tmp}"
if [[ "${#e2e_tmp}" -gt 32 && -d /tmp && -w /tmp ]]; then
  e2e_tmp="/tmp"
fi
KIDO_HOME="$(mktemp -d "${e2e_tmp%/}/kido-e2e.XXXXXX")" || exit 1

KIDO="${KIDO_BIN:-$REPO_ROOT/bin/kido}"

cleanup() {
  local rc=$?
  if [[ -x "$KIDO" && -n "${KIDO_HOME:-}" && -d "$KIDO_HOME" ]]; then
    "$KIDO" rm -f "$STRICT_CTR" "${FORK_PREFIX}-1" "${FORK_PREFIX}-2" "${FORK_PREFIX}-3" "${FORK_PREFIX}-4" "$BASE_CTR" >/dev/null 2>&1 || true
    "$KIDO" snapshot rm "$SNAP_NAME" >/dev/null 2>&1 || true
    "$KIDO" rmi -f "$IMG_TAG" >/dev/null 2>&1 || true
  fi
  if [[ -n "${KIDO_HOME:-}" && -d "$KIDO_HOME" ]]; then
    if [[ -z "${KIDO_E2E_KEEP:-}" ]]; then
      rm -rf "$KIDO_HOME"
    else
      echo "e2e-linux: preserved KIDO_HOME=$KIDO_HOME" >&2
    fi
  fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ -z "${KIDO_BIN:-}" ]]; then
  echo "==> Building kido toolchain in $REPO_ROOT..."
  if [[ "$HOST_OS" == "Darwin" ]]; then
    (cd "$REPO_ROOT" && make sign) || exit 1
  else
    (cd "$REPO_ROOT" && make build) || exit 1
  fi
fi

if [[ ! -x "$KIDO" ]]; then
  echo "e2e-linux: kido binary not executable: $KIDO" >&2
  exit 1
fi

pass=0
fail=0

check() {
  local name=$1 want=$2
  shift 2
  local out rc
  out="$("$@" 2>&1)"
  rc=$?
  if [[ $rc -eq $want ]]; then
    pass=$((pass + 1))
    printf 'ok   %-34s rc=%d %s\n' "$name" "$rc" "$(printf '%s' "$out" | head -c 120 | tr '\n' ' ')"
  else
    fail=$((fail + 1))
    printf 'FAIL %-34s rc=%d want %d: %s\n' "$name" "$rc" "$want" "$(printf '%s' "$out" | head -c 400 | tr '\n' ' ')"
  fi
}

checko() {
  local name=$1 want=$2 needle=$3
  shift 3
  local out rc
  out="$("$@" 2>&1)"
  rc=$?
  if [[ $rc -eq $want && "$out" == *"$needle"* ]]; then
    pass=$((pass + 1))
    printf 'ok   %-34s rc=%d %s\n' "$name" "$rc" "$(printf '%s' "$out" | head -c 120 | tr '\n' ' ')"
  else
    fail=$((fail + 1))
    printf 'FAIL %-34s rc=%d want %d and "%s": %s\n' "$name" "$rc" "$want" "$needle" "$(printf '%s' "$out" | head -c 400 | tr '\n' ' ')"
  fi
}

echo "==> Running cross-platform Linux E2E (host=$HOST_OS/$HOST_MACH, KIDO_HOME=$KIDO_HOME, source=$OCI_SOURCE)"

# 1. Confirm zero pre-seeded kernels in blank KIDO_HOME before import-oci.
check  "blank KIDO_HOME has no kernels"   1 test -e "$KIDO_HOME/kernels"

# 2. Out-of-the-box OCI import auto-provisions verified kernel + initrd.
checko "import-oci (auto kernel)"         0 "Imported Linux microVM image $IMG_TAG" "$KIDO" import-oci "$OCI_SOURCE" "$IMG_TAG"
check  "auto-provisioned kernel cached"   0 test -s "$KIDO_HOME/kernels/linux-${GUEST_ARCH}/kernel"
check  "auto-provisioned initrd cached"   0 test -s "$KIDO_HOME/kernels/linux-${GUEST_ARCH}/initrd.cpio"

# 3. Verify `kido images` TARGET column and `kido inspect`.
checko "images TARGET header"             0 "TARGET" "$KIDO" images
checko "images shows linux/$GUEST_ARCH"   0 "linux/${GUEST_ARCH}" "$KIDO" images
checko "inspect target schema"            0 "sh.kido.target.v1" "$KIDO" inspect "$IMG_TAG"
checko "inspect linux arch"               0 "\"$GUEST_ARCH\"" "$KIDO" inspect "$IMG_TAG"

# 4. Run a one-shot Linux microVM directly from the imported OCI image.
checko "run --rm uname -a"                0 "Linux" "$KIDO" run --rm "$IMG_TAG" /bin/uname -a
checko "run --rm uname -m"                0 "$UNAME_ARCH" "$KIDO" run --rm "$IMG_TAG" /bin/uname -m

# 5. Start a detached Linux container, seed state, and create a live snapshot.
check  "run -d base container"            0 "$KIDO" run -d --name "$BASE_CTR" -m 256M "$IMG_TAG" /bin/sleep 300
checko "exec seed snapshot marker"        0 "base-ready" "$KIDO" exec "$BASE_CTR" /bin/sh -c 'echo base-ready > /tmp/marker && cat /tmp/marker'
check  "snapshot create"                  0 "$KIDO" snapshot create "$BASE_CTR" "$SNAP_NAME"
checko "snapshot ls lists snap"           0 "$SNAP_NAME" "$KIDO" snapshot ls

# 6. Fork 4 concurrent microVMs from the snapshot and prove CoW + RNG isolation.
check  "fork --count 4"                   0 "$KIDO" fork --count 4 --name-prefix "$FORK_PREFIX" "$SNAP_NAME"

rng_file="$KIDO_HOME/fork-rng.txt"
: > "$rng_file"
for i in 1 2 3 4; do
  cname="${FORK_PREFIX}-${i}"
  checko "fork $i sees snapshot state"    0 "base-ready" "$KIDO" exec "$cname" /bin/cat /tmp/marker
  check  "fork $i writes unique state"    0 "$KIDO" exec "$cname" /bin/sh -c "echo fork-${i} > /tmp/fork-id"
  rng_hex="$("$KIDO" exec "$cname" /bin/sh -c 'head -c 16 /dev/urandom | od -An -tx1 | tr -d " \n"' 2>/dev/null || true)"
  if [[ "${#rng_hex}" -eq 32 ]]; then
    echo "$rng_hex" >> "$rng_file"
  else
    fail=$((fail + 1))
    printf 'FAIL %-34s unexpected /dev/urandom hex len=%d (%s)\n' "fork $i urandom entropy" "${#rng_hex}" "$rng_hex"
  fi
done

for i in 1 2 3 4; do
  cname="${FORK_PREFIX}-${i}"
  checko "fork $i isolated disk write"    0 "fork-${i}" "$KIDO" exec "$cname" /bin/cat /tmp/fork-id
done

unique_rng="$(sort -u "$rng_file" | wc -l | tr -d ' ')"
if [[ "$unique_rng" -eq 4 ]]; then
  pass=$((pass + 1))
  printf 'ok   %-34s unique=%s/4\n' "4-way fork unique /dev/urandom" "$unique_rng"
else
  fail=$((fail + 1))
  printf 'FAIL %-34s unique=%s/4 (expected 4)\n' "4-way fork unique /dev/urandom" "$unique_rng"
fi

# 7. Verify --isolation=strict on both run and snapshot fork.
checko "run --isolation=strict"           0 "Linux" "$KIDO" run --rm --isolation=strict -m 256M "$IMG_TAG" /bin/uname -a
check  "fork --isolation=strict"          0 "$KIDO" fork --isolation=strict --name "$STRICT_CTR" "$SNAP_NAME"
checko "strict fork exec sees state"      0 "base-ready|strict-ok" "$KIDO" exec "$STRICT_CTR" /bin/sh -c 'printf "%s|strict-ok\n" "$(cat /tmp/marker)"'
checko "strict inspect isolation field"   0 "strict" "$KIDO" inspect -f '{{.Isolation}}' "$STRICT_CTR"

if [[ "$HOST_OS" == "Linux" ]]; then
  strict_id="$("$KIDO" inspect -f '{{.ID}}' "$STRICT_CTR" 2>/dev/null || true)"
  strict_pid="$("$KIDO" inspect -f '{{.PID}}' "$STRICT_CTR" 2>/dev/null || true)"
  if [[ ! "$strict_pid" =~ ^[1-9][0-9]*$ ]]; then
    fail=$((fail + 1))
    printf 'FAIL %-34s invalid strict container PID %q (container %s)\n' "strict smaps anonymous RAM" "$strict_pid" "$strict_id"
  else
    smaps="$(cat "/proc/${strict_pid}/smaps" 2>/dev/null || true)"
    if [[ -z "$smaps" ]]; then
      fail=$((fail + 1))
      printf 'FAIL %-34s unable to read /proc/%s/smaps (container %s)\n' "strict smaps anonymous RAM" "$strict_pid" "$strict_id"
    elif grep -q 'ram\.bin' <<<"$smaps"; then
      fail=$((fail + 1))
      printf 'FAIL %-34s ram.bin VMA found in /proc/%s/smaps (container %s)\n' "strict smaps anonymous RAM" "$strict_pid" "$strict_id"
    else
      pass=$((pass + 1))
      printf 'ok   %-34s pid=%s (0 ram.bin VMAs)\n' "strict smaps anonymous RAM" "$strict_pid"
    fi
  fi
fi

# 8. Cleanup all containers, snapshots, and imported image, and assert zero leftovers.
check  "rm -f strict and fork containers" 0 "$KIDO" rm -f "$STRICT_CTR" "${FORK_PREFIX}-1" "${FORK_PREFIX}-2" "${FORK_PREFIX}-3" "${FORK_PREFIX}-4" "$BASE_CTR"
check  "snapshot rm"                      0 "$KIDO" snapshot rm "$SNAP_NAME"
check  "rmi imported image"               0 "$KIDO" rmi "$IMG_TAG"
check  "no containers left after cleanup" 0 sh -c 'test -z "$("$1" ps -aq)"' sh "$KIDO"

echo "==> Summary: passed=$pass failed=$fail"
[[ "$fail" -eq 0 ]]
