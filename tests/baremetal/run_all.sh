#!/bin/sh
# Copyright (c) 2026 The kido authors. SPDX-License-Identifier: Apache-2.0
# Run the full bare-metal Linux KVM validation harness.
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
KIDO_VMM="${KIDO_VMM:-}"
KIDO_LAUNCH="${KIDO_LAUNCH:-}"
KIDO_PROBE="${KIDO_PROBE:-}"
CGROUP_ROOT="${CGROUP_ROOT:-}"
WORK_DIR="${WORK_DIR:-${TMPDIR:-/tmp}}"
ITERS="${ITERS:-50}"
KERNEL="${KIDO_TEST_KERNEL:-}"
INITRD="${KIDO_TEST_INITRD:-}"

while [ $# -gt 0 ]; do
    case "$1" in
        --kido-vmm) KIDO_VMM="$2"; shift 2 ;;
        --kido-launch) KIDO_LAUNCH="$2"; shift 2 ;;
        --kido-probe) KIDO_PROBE="$2"; shift 2 ;;
        --cgroup-root) CGROUP_ROOT="$2"; shift 2 ;;
        --work-dir) WORK_DIR="$2"; shift 2 ;;
        --iters) ITERS="$2"; shift 2 ;;
        --kernel) KERNEL="$2"; shift 2 ;;
        --initrd) INITRD="$2"; shift 2 ;;
        -h|--help)
            cat <<'EOF'
usage: run_all.sh [options]
  --kido-vmm PATH      Path to kido-vmm binary
  --kido-launch PATH   Path to kido-launch binary
  --kido-probe PATH    Optional path to kido-probe binary
  --cgroup-root DIR    Writable cgroup v2 parent directory
  --work-dir DIR       Scratch directory for reflink and cow3 checks
  --iters N            clone3 microbench iterations (default: 50)
  --kernel PATH        Optional Linux guest Image for live snapshot/restore test
  --initrd PATH        Optional guest initrd for live snapshot/restore test
EOF
            exit 0
            ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

if [ -n "$KIDO_VMM" ] && [ ! -x "$KIDO_VMM" ]; then
    echo "run_all.sh: --kido-vmm '$KIDO_VMM' is not an executable file" >&2
    exit 2
fi
if [ -n "$KIDO_LAUNCH" ] && [ ! -x "$KIDO_LAUNCH" ]; then
    echo "run_all.sh: --kido-launch '$KIDO_LAUNCH' is not an executable file" >&2
    exit 2
fi
if [ -n "$KIDO_PROBE" ] && [ ! -x "$KIDO_PROBE" ]; then
    echo "run_all.sh: --kido-probe '$KIDO_PROBE' is not an executable file" >&2
    exit 2
fi

echo "==> 1. Host environment check"
sh "$SCRIPT_DIR/check_host_env.sh" \
    ${KIDO_VMM:+--kido-vmm "$KIDO_VMM"} \
    ${KIDO_PROBE:+--kido-probe "$KIDO_PROBE"} \
    ${CGROUP_ROOT:+--cgroup-root "$CGROUP_ROOT"} \
    --work-dir "$WORK_DIR"

echo "==> 2. KVM capability probe and clone3 microbench"
python3 "$SCRIPT_DIR/bench_kvm_and_clone3.py" \
    ${KIDO_LAUNCH:+--kido-launch "$KIDO_LAUNCH"} \
    ${CGROUP_ROOT:+--cgroup-root "$CGROUP_ROOT"} \
    --iters "$ITERS"

if [ -n "$KIDO_VMM" ] && [ -x "$KIDO_VMM" ]; then
    echo "==> 3. cow3 durability, branching, and GC check"
    python3 "$SCRIPT_DIR/check_cow3_durability.py" \
        --kido-vmm "$KIDO_VMM" \
        --work-dir "$WORK_DIR"
else
    echo "[SKIP] cow3 check (--kido-vmm not provided)"
fi

if [ -n "$KIDO_LAUNCH" ] && [ -x "$KIDO_LAUNCH" ]; then
    echo "==> 4. Lifeline kill -9 zero-orphan, OOM isolation, and snapshot/restore check"
    python3 "$SCRIPT_DIR/check_snapshot_oom_lifeline.py" \
        --kido-launch "$KIDO_LAUNCH" \
        ${KIDO_VMM:+--kido-vmm "$KIDO_VMM"} \
        ${CGROUP_ROOT:+--cgroup-root "$CGROUP_ROOT"} \
        ${KERNEL:+--kernel "$KERNEL"} \
        ${INITRD:+--initrd "$INITRD"}
else
    echo "[SKIP] lifeline/OOM check (--kido-launch not provided)"
fi

echo "==> All bare-metal host checks completed successfully"
