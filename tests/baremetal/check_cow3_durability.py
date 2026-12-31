#!/usr/bin/env python3
# Copyright (c) 2026 The kido authors. SPDX-License-Identifier: Apache-2.0
"""Verify kido-vmm cow3 arena durability, concurrent branching, deletion, and GC."""

import argparse
import concurrent.futures
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time


def run_cow3(vmm, subargs, timeout=30):
    proc = subprocess.run(
        [vmm, "cow3", *subargs, "--json"],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"cow3 {' '.join(subargs)} failed rc={proc.returncode}: {proc.stderr.strip()}")
    return json.loads(proc.stdout)


def main():
    ap = argparse.ArgumentParser(description="Validate kido-vmm cow3 durability, branching, and GC")
    ap.add_argument("--kido-vmm", default=os.environ.get("KIDO_VMM", ""), required=False)
    ap.add_argument("--work-dir", default=os.environ.get("WORK_DIR", tempfile.gettempdir()))
    ap.add_argument("--branches", type=int, default=8)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    if args.branches < 1:
        ap.error("--branches must be >= 1")

    if not args.kido_vmm or not os.path.isfile(args.kido_vmm):
        print("check_cow3_durability.py: --kido-vmm PATH is required", file=sys.stderr)
        return 2

    root = tempfile.mkdtemp(prefix="kido-cow3-check-", dir=args.work_dir)
    try:
        base_img = os.path.join(root, "base.img")
        arena_dir = os.path.join(root, "arena")
        with open(base_img, "wb") as f:
            f.truncate(16 * 1024 * 1024)
            f.seek(0)
            f.write(b"KIDO_COW3_BASE_TEST_HEADER" * 16)
            f.seek(4 * 1024 * 1024)
            f.write(os.urandom(65536))

        t0 = time.monotonic()
        init_info = run_cow3(args.kido_vmm, ["init", "--arena", arena_dir, "--base", base_img])
        snap1 = run_cow3(args.kido_vmm, ["snapshot", "--arena", arena_dir, "--base", base_img])
        parent_id = snap1["snap_id"]

        # Concurrent branch creation (tests cross-process manifest locking).
        def make_branch(idx):
            desc = os.path.join(root, f"branch-{idx}.desc")
            return run_cow3(
                args.kido_vmm,
                ["branch", "--arena", arena_dir, "--parent", str(parent_id), "--desc-out", desc],
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, args.branches)) as ex:
            branches = list(ex.map(make_branch, range(args.branches)))
        branch_ids = sorted(b["snap_id"] for b in branches)
        if len(set(branch_ids)) != args.branches:
            raise RuntimeError(f"duplicate branch snap_ids: {branch_ids}")

        # Abrupt SIGKILL interruption during branch storm followed by clean inspect + GC.
        sigkilled = False
        for delay_s in (0.002, 0.001, 0.0005, 0.0):
            victim = subprocess.Popen(
                [args.kido_vmm, "cow3", "branch", "--arena", arena_dir, "--parent", str(parent_id)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if delay_s > 0.0:
                time.sleep(delay_s)
            try:
                victim.send_signal(signal.SIGKILL)
            except ProcessLookupError:
                pass
            rc = victim.wait(timeout=5)
            if rc == -signal.SIGKILL:
                sigkilled = True
                break

        # Delete half of the branches and run GC + compact.
        deleted = 0
        for sid in branch_ids[: len(branch_ids) // 2]:
            run_cow3(args.kido_vmm, ["delete", "--arena", arena_dir, "--snap-id", str(sid)])
            deleted += 1

        gc_info = run_cow3(args.kido_vmm, ["gc", "--arena", arena_dir, "--grace-epochs", "0"])
        compact_info = run_cow3(args.kido_vmm, ["compact", "--arena", arena_dir, "--grace-epochs", "0"])
        inspect_info = run_cow3(args.kido_vmm, ["inspect", "--arena", arena_dir])

        live_ids = {s["snap_id"] for s in inspect_info["snapshots"]}
        for sid in branch_ids[len(branch_ids) // 2 :]:
            if sid not in live_ids:
                raise RuntimeError(f"expected surviving branch snap_id={sid} missing after GC")

        report = {
            "ok": True,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 1),
            "arena_uuid": init_info["arena_uuid"],
            "branches_created": len(branch_ids),
            "branches_deleted": deleted,
            "live_snapshots": inspect_info["snapshot_count"],
            "sigkill_interrupted": sigkilled,
            "gc_reclaimed_bytes": gc_info["bytes_reclaimed"],
            "compact_manifest_bytes": compact_info["manifest_bytes_after"],
        }
        if args.json:
            print(json.dumps(report, sort_keys=True))
        else:
            print(f"[PASS] cow3 durability/gc: {json.dumps(report, sort_keys=True)}")
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
