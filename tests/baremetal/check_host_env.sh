#!/bin/sh
# Copyright (c) 2026 The kido authors. SPDX-License-Identifier: Apache-2.0
# Validate bare-metal Linux KVM host prerequisites for kido-vmm and kido-launch.
set -eu

KIDO_VMM="${KIDO_VMM:-}"
KIDO_PROBE="${KIDO_PROBE:-}"
CGROUP_ROOT="${CGROUP_ROOT:-/sys/fs/cgroup}"
WORK_DIR="${WORK_DIR:-${TMPDIR:-/tmp}}"
MIN_UDMABUF_MB="${MIN_UDMABUF_MB:-1024}"
REQUIRE_GPU="${REQUIRE_GPU:-0}"
REQUIRE_REFLINK="${REQUIRE_REFLINK:-0}"
REQUIRE_FAVORDYNMODS="${REQUIRE_FAVORDYNMODS:-0}"

while [ $# -gt 0 ]; do
    case "$1" in
        --kido-vmm) KIDO_VMM="$2"; shift 2 ;;
        --kido-probe) KIDO_PROBE="$2"; shift 2 ;;
        --cgroup-root) CGROUP_ROOT="$2"; shift 2 ;;
        --work-dir) WORK_DIR="$2"; shift 2 ;;
        --min-udmabuf-mb) MIN_UDMABUF_MB="$2"; shift 2 ;;
        --require-gpu) REQUIRE_GPU=1; shift ;;
        --require-reflink) REQUIRE_REFLINK=1; shift ;;
        --require-favordynmods) REQUIRE_FAVORDYNMODS=1; shift ;;
        -h|--help)
            cat <<'EOF'
usage: check_host_env.sh [options]
  --kido-vmm PATH          Query kido-vmm --capabilities --json
  --kido-probe PATH        Query kido-probe --json under stripped env
  --cgroup-root DIR        Cgroup v2 mount root (default: /sys/fs/cgroup)
  --work-dir DIR           Directory for filesystem reflink probe
  --min-udmabuf-mb N       Advisory minimum udmabuf size_limit_mb (default: 1024)
  --require-gpu            Fail if Vulkan/Mesa ICD probe under stripped env fails
  --require-reflink        Fail if work-dir filesystem does not support reflinks
  --require-favordynmods   Fail if cgroup2 mount lacks favordynmods
EOF
            exit 0
            ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

FAILS=0
WARNS=0
ok()   { printf '[PASS] %s\n' "$1"; }
warn() { printf '[WARN] %s\n' "$1"; WARNS=$((WARNS + 1)); }
fail() { printf '[FAIL] %s\n' "$1"; FAILS=$((FAILS + 1)); }

if [ "$(uname -s)" != "Linux" ]; then
    fail "host OS is $(uname -s), expected Linux"
    exit 1
fi

ARCH="$(uname -m)"
KREL="$(uname -r)"
PAGESIZE="$(getconf PAGESIZE 2>/dev/null || echo unknown)"
NCPUS="$(nproc 2>/dev/null || echo unknown)"
ok "kernel=$KREL arch=$ARCH page_size=$PAGESIZE cpus=$NCPUS"

# Kernel config check (advisory when config file is present).
KCFG=""
if [ -r /proc/config.gz ] && command -v zcat >/dev/null 2>&1; then
    KCFG="$(zcat /proc/config.gz 2>/dev/null || true)"
elif [ -r "/boot/config-$KREL" ]; then
    KCFG="$(cat "/boot/config-$KREL" 2>/dev/null || true)"
fi

if [ -n "$KCFG" ]; then
    for sym in CONFIG_KVM CONFIG_PROC_PAGE_MONITOR CONFIG_UDMABUF CONFIG_SECURITY_LANDLOCK CONFIG_XFS_FS; do
        if printf '%s\n' "$KCFG" | grep -qE "^${sym}=(y|m)$"; then
            ok "kernel config $sym enabled"
        else
            warn "kernel config $sym not enabled"
        fi
    done
    if [ "$ARCH" = "aarch64" ]; then
        if printf '%s\n' "$KCFG" | grep -qE '^CONFIG_ARM64_PTR_AUTH=y$'; then
            ok "kernel config CONFIG_ARM64_PTR_AUTH enabled"
        else
            warn "kernel config CONFIG_ARM64_PTR_AUTH not enabled"
        fi
    fi
else
    warn "kernel config (/proc/config.gz or /boot/config-$KREL) not readable"
fi

# /dev/kvm, /proc/self/pagemap, /dev/udmabuf checks.
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    ok "/dev/kvm readable and writable"
else
    fail "/dev/kvm missing or inaccessible"
fi

if [ -r /proc/self/pagemap ]; then
    ok "/proc/self/pagemap readable"
else
    warn "/proc/self/pagemap not readable (incremental RAM snapshots need PROC_PAGE_MONITOR)"
fi

if [ -r /dev/udmabuf ] && [ -w /dev/udmabuf ]; then
    UDMA_LIM="$(cat /sys/module/udmabuf/parameters/size_limit_mb 2>/dev/null || echo unknown)"
    ok "/dev/udmabuf accessible (size_limit_mb=$UDMA_LIM)"
    case "$UDMA_LIM" in
        ''|*[!0-9]*) warn "could not parse udmabuf size_limit_mb ($UDMA_LIM)" ;;
        *)
            if [ "$UDMA_LIM" -lt "$MIN_UDMABUF_MB" ]; then
                warn "udmabuf size_limit_mb=$UDMA_LIM < recommended $MIN_UDMABUF_MB"
            fi
            ;;
    esac
else
    warn "/dev/udmabuf missing or inaccessible (needed for zero-copy GPU BAR4)"
fi

# cgroup v2 checks.
if [ -d "$CGROUP_ROOT" ] && [ -r "$CGROUP_ROOT/cgroup.controllers" ]; then
    CTRLS="$(cat "$CGROUP_ROOT/cgroup.controllers" 2>/dev/null || true)"
    ok "cgroup2 mounted at $CGROUP_ROOT (controllers: $CTRLS)"
    CG2_LINE="$(awk '$0 ~ / - cgroup2 / { print; exit }' /proc/self/mountinfo 2>/dev/null || true)"
    if printf '%s\n' "$CG2_LINE" | grep -q 'favordynmods'; then
        ok "cgroup2 mount has favordynmods enabled"
    elif [ "$REQUIRE_FAVORDYNMODS" = "1" ]; then
        fail "cgroup2 mount lacks favordynmods"
    else
        warn "cgroup2 mount lacks favordynmods (use clone3 CLONE_INTO_CGROUP)"
    fi
    if [ -e "$CGROUP_ROOT/cgroup.kill" ] || [ -e "$CGROUP_ROOT/cgroup.events" ]; then
        ok "cgroup2 events/kill interface present"
    else
        warn "cgroup2 cgroup.kill/cgroup.events not visible at root"
    fi
else
    fail "cgroup2 not mounted at $CGROUP_ROOT"
fi

# Reflink probe on WORK_DIR using an unpredictable private scratch directory.
REF_DIR="$(mktemp -d "${WORK_DIR%/}/.kido-reflink-XXXXXX")" || {
    fail "mktemp -d failed in $WORK_DIR"
    REF_DIR=""
}
if [ -n "$REF_DIR" ]; then
    REF_A="$REF_DIR/a"
    REF_B="$REF_DIR/b"
    cleanup_ref() { rm -rf "$REF_DIR"; }
    trap cleanup_ref EXIT
    printf 'kido-reflink-probe\n' > "$REF_A"
    if cp --reflink=always "$REF_A" "$REF_B" 2>/dev/null; then
        ok "filesystem at $WORK_DIR supports reflinks"
    elif [ "$REQUIRE_REFLINK" = "1" ]; then
        fail "filesystem at $WORK_DIR does not support reflinks"
    else
        warn "filesystem at $WORK_DIR does not support reflinks (full sparse copies will be used)"
    fi
    cleanup_ref
    trap - EXIT
fi

# Stripped-environment GPU/Vulkan ICD probe (mirrors sandboxed GPU worker env).
STRIPPED_PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
if [ -n "$KIDO_PROBE" ]; then
    if [ ! -x "$KIDO_PROBE" ]; then
        fail "--kido-probe '$KIDO_PROBE' is not an executable file"
    elif PROBE_OUT="$(env -i PATH="$STRIPPED_PATH" "$KIDO_PROBE" --json 2>&1)"; then
        ok "kido-probe (stripped env): $PROBE_OUT"
    elif [ "$REQUIRE_GPU" = "1" ]; then
        fail "kido-probe failed under stripped env: $PROBE_OUT"
    else
        warn "kido-probe failed under stripped env (optional): $PROBE_OUT"
    fi
elif command -v vulkaninfo >/dev/null 2>&1; then
    if VK_DEV="$(env -i PATH="$STRIPPED_PATH" vulkaninfo --summary 2>/dev/null | grep -E 'deviceName|driverName' | head -n 4 | tr '\n' '; ')"; then
        if [ -n "$VK_DEV" ]; then
            ok "vulkaninfo (stripped env): $VK_DEV"
        elif [ "$REQUIRE_GPU" = "1" ]; then
            fail "vulkaninfo returned no devices under stripped env"
        else
            warn "vulkaninfo returned no devices under stripped env"
        fi
    fi
elif [ "$REQUIRE_GPU" = "1" ]; then
    fail "neither --kido-probe nor vulkaninfo available for GPU check"
else
    warn "neither --kido-probe nor vulkaninfo available (skipping GPU ICD check)"
fi

# kido-vmm capability report.
if [ -n "$KIDO_VMM" ]; then
    if [ ! -x "$KIDO_VMM" ]; then
        fail "--kido-vmm '$KIDO_VMM' is not an executable file"
    elif CAPS="$("$KIDO_VMM" --capabilities --json 2>&1)"; then
        ok "kido-vmm --capabilities --json: $CAPS"
    else
        fail "kido-vmm --capabilities --json failed: $CAPS"
    fi
fi

printf 'summary: fails=%d warns=%d\n' "$FAILS" "$WARNS"
[ "$FAILS" -eq 0 ]
