#!/usr/bin/env python3
# Copyright (c) 2026 The kido authors. SPDX-License-Identifier: Apache-2.0
"""Bare-metal KVM capability probe (ARM64 ID_AA64* + ioctl) and kido-launch clone3 microbench."""

import argparse
import fcntl
import glob
import json
import os
import platform
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

KVMIO = 0xAE
KVM_GET_API_VERSION = (0 << 30) | (KVMIO << 8) | 0x00
KVM_CHECK_EXTENSION = (0 << 30) | (KVMIO << 8) | 0x03

KVM_CAPS = {
    "KVM_CAP_NR_VCPUS": 9,
    "KVM_CAP_MAX_VCPUS": 66,
    "KVM_CAP_ARM_VM_IPA_SIZE": 165,
    "KVM_CAP_ARM_PTRAUTH_ADDRESS": 171,
    "KVM_CAP_ARM_PTRAUTH_GENERIC": 172,
    "KVM_CAP_COUNTER_OFFSET": 227,
}

ARM64_ID_REGS = (
    "midr_el1",
    "revidr_el1",
    "id_aa64pfr0_el1",
    "id_aa64pfr1_el1",
    "id_aa64isar0_el1",
    "id_aa64isar1_el1",
    "id_aa64isar2_el1",
    "id_aa64mmfr0_el1",
    "id_aa64mmfr1_el1",
    "id_aa64mmfr2_el1",
    "id_aa64dfr0_el1",
)


def probe_kvm():
    info = {"available": False, "api_version": None, "caps": {}}
    if not os.path.exists("/dev/kvm"):
        return info
    try:
        fd = os.open("/dev/kvm", os.O_RDWR | os.O_CLOEXEC)
    except OSError as exc:
        info["error"] = str(exc)
        return info
    try:
        info["available"] = True
        info["api_version"] = fcntl.ioctl(fd, KVM_GET_API_VERSION, 0)
        for name, cap_id in KVM_CAPS.items():
            try:
                info["caps"][name] = fcntl.ioctl(fd, KVM_CHECK_EXTENSION, cap_id)
            except OSError as exc:
                info["caps"][name] = f"err:{exc.errno}"
    finally:
        os.close(fd)
    return info


def probe_arm64_clusters():
    clusters = {}
    for cpu_dir in sorted(glob.glob("/sys/devices/system/cpu/cpu[0-9]*")):
        base = os.path.basename(cpu_dir)
        suffix = base[3:]
        if not suffix.isdigit():
            continue
        cpu_id = int(suffix)
        id_dir = os.path.join(cpu_dir, "regs", "identification")
        if not os.path.isdir(id_dir):
            continue
        regs = {}
        for reg in ARM64_ID_REGS:
            p = os.path.join(id_dir, reg)
            if os.path.isfile(p):
                try:
                    with open(p, "r", encoding="utf-8") as f:
                        regs[reg] = f.read().strip()
                except OSError:
                    pass
        key = regs.get("midr_el1", "unknown")
        entry = clusters.setdefault(key, {"cpus": [], "regs": regs})
        entry["cpus"].append(cpu_id)
    for entry in clusters.values():
        entry["cpus"].sort()
    return clusters


def detect_writable_cgroup_parent(explicit_root):
    candidates = []
    if explicit_root:
        candidates.append(explicit_root)
    else:
        try:
            with open("/proc/self/cgroup", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("0::"):
                        rel = line[3:].strip().lstrip("/")
                        if rel:
                            candidates.append(os.path.join("/sys/fs/cgroup", rel))
        except OSError:
            pass
        candidates.append("/sys/fs/cgroup")
    for cand in candidates:
        if os.path.isdir(cand) and os.access(cand, os.W_OK | os.X_OK):
            return cand
    return None


def percentile(sorted_vals, pct):
    if not sorted_vals:
        return 0.0
    idx = int((pct / 100.0) * (len(sorted_vals) - 1))
    return sorted_vals[max(0, min(idx, len(sorted_vals) - 1))]


def bench_clone3_and_oom(kido_launch, cgroup_parent, iters, oom_adj):
    if not kido_launch or not os.path.isfile(kido_launch):
        return {"skipped": True, "reason": "kido-launch binary not provided"}
    if not cgroup_parent:
        return {"skipped": True, "reason": "no writable cgroup v2 parent directory"}

    cg_dir = os.path.join(cgroup_parent, f"kido-bench-{os.getpid()}")
    os.makedirs(cg_dir, exist_ok=True)
    helper_dir = tempfile.mkdtemp(prefix="kido-bench-oom-")
    oom_out = os.path.join(helper_dir, "oom.txt")
    cg_out = os.path.join(helper_dir, "cg.txt")
    true_bin = "/bin/true" if os.path.exists("/bin/true") else shutil.which("true")
    if not true_bin:
        raise RuntimeError("could not locate 'true' binary")
    sh_bin = "/bin/sh"
    try:
        # 1. Verify child oom_score_adj reset and cgroup placement via clone3 (no fallback).
        probe_cmd = (
            f"cat /proc/self/oom_score_adj > {shlex.quote(oom_out)}; "
            f"cat /proc/self/cgroup > {shlex.quote(cg_out)}; "
            "printf 'READY\\n' >&3"
        )
        res = subprocess.run(
            [
                kido_launch,
                "--no-lifeline",
                "--cgroup", cg_dir,
                "--oom-score-adj", str(oom_adj),
                "--ready-fd", "3",
                "--ready-fd-no-arg",
                "--",
                sh_bin, "-c", probe_cmd,
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"oom/cgroup probe failed rc={res.returncode} out={res.stdout!r} err={res.stderr!r}")
        if "READY\n" not in res.stdout or "EXIT 0\n" not in res.stdout:
            raise RuntimeError(f"unexpected launcher events: {res.stdout!r}")
        with open(oom_out, "r", encoding="utf-8") as f:
            got_oom = int(f.read().strip())
        with open(cg_out, "r", encoding="utf-8") as f:
            got_cg = f.read().strip()
        if got_oom != oom_adj:
            raise RuntimeError(f"child oom_score_adj={got_oom}, expected {oom_adj}")
        if os.path.basename(cg_dir) not in got_cg:
            raise RuntimeError(f"child cgroup '{got_cg}' does not include '{os.path.basename(cg_dir)}'")

        # 2. Microbenchmark clone3(CLONE_INTO_CGROUP) spawn-to-exit latency.
        samples_us = []
        for _ in range(iters):
            t0 = time.monotonic_ns()
            r = subprocess.run(
                [
                    kido_launch,
                    "--no-lifeline",
                    "--cgroup", cg_dir,
                    "--oom-score-adj", str(oom_adj),
                    "--",
                    true_bin,
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            t1 = time.monotonic_ns()
            if r.returncode != 0 or "READY\n" not in r.stdout:
                raise RuntimeError(f"bench iter failed rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")
            samples_us.append((t1 - t0) / 1000.0)

        samples_us.sort()
        return {
            "skipped": False,
            "cgroup_dir": cg_dir,
            "oom_score_adj_verified": got_oom,
            "child_cgroup": got_cg,
            "iters": iters,
            "min_us": round(samples_us[0], 1),
            "p50_us": round(percentile(samples_us, 50), 1),
            "p95_us": round(percentile(samples_us, 95), 1),
            "max_us": round(samples_us[-1], 1),
        }
    finally:
        shutil.rmtree(helper_dir, ignore_errors=True)
        for _ in range(20):
            try:
                os.rmdir(cg_dir)
                break
            except OSError:
                time.sleep(0.02)


def main():
    ap = argparse.ArgumentParser(description="KVM capability dump and clone3(CLONE_INTO_CGROUP) microbench")
    ap.add_argument("--kido-launch", default=os.environ.get("KIDO_LAUNCH", ""))
    ap.add_argument("--cgroup-root", default=os.environ.get("CGROUP_ROOT", ""))
    ap.add_argument("--iters", type=int, default=50)
    ap.add_argument("--oom-score-adj", type=int, default=200)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if args.iters < 1:
        ap.error("--iters must be >= 1")

    if platform.system() != "Linux":
        print("bench_kvm_and_clone3.py requires Linux", file=sys.stderr)
        return 1

    cg_parent = detect_writable_cgroup_parent(args.cgroup_root or None)
    report = {
        "arch": platform.machine(),
        "kernel": platform.release(),
        "page_size": os.sysconf("SC_PAGE_SIZE"),
        "kvm": probe_kvm(),
        "arm64_clusters": probe_arm64_clusters() if platform.machine() == "aarch64" else {},
        "clone3_bench": bench_clone3_and_oom(args.kido_launch, cg_parent, args.iters, args.oom_score_adj),
    }

    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        print(f"arch={report['arch']} kernel={report['kernel']} page_size={report['page_size']}")
        print(f"kvm={json.dumps(report['kvm'], sort_keys=True)}")
        if report["arm64_clusters"]:
            print(f"arm64_clusters={len(report['arm64_clusters'])} {json.dumps(report['arm64_clusters'], sort_keys=True)}")
        print(f"clone3_bench={json.dumps(report['clone3_bench'], sort_keys=True)}")

    if not report["kvm"]["available"]:
        return 1
    if report["clone3_bench"].get("skipped") and args.kido_launch:
        print(f"clone3_bench skipped: {report['clone3_bench']['reason']}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
