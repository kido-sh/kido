#!/usr/bin/env python3
# Copyright (c) 2026 The kido authors. SPDX-License-Identifier: Apache-2.0
"""Verify kill -9 lifeline zero-orphan cgroup.kill, cgroup v2 OOM isolation, and optional live VMM snapshot/restore."""

import argparse
import errno
import json
import os
import platform
import select
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time


def detect_cgroup_parent(explicit_root):
    if explicit_root:
        return explicit_root if os.path.isdir(explicit_root) and os.access(explicit_root, os.W_OK | os.X_OK) else None
    try:
        with open("/proc/self/cgroup", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("0::"):
                    rel = line[3:].strip().lstrip("/")
                    if rel:
                        cand = os.path.join("/sys/fs/cgroup", rel)
                        if os.path.isdir(cand) and os.access(cand, os.W_OK | os.X_OK):
                            return cand
    except OSError:
        pass
    return "/sys/fs/cgroup" if os.access("/sys/fs/cgroup", os.W_OK | os.X_OK) else None


def read_kv_file(path):
    out = {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) == 2 and parts[1].isdigit():
                    out[parts[0]] = int(parts[1])
    except OSError:
        pass
    return out


def pid_alive(pid):
    try:
        os.kill(pid, 0)
    except OSError as exc:
        return exc.errno != errno.ESRCH
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("State:"):
                    state = line.split(":", 1)[1].strip()
                    return not state.startswith("Z")
    except OSError:
        return False
    return True


def read_line_timeout(pipe, timeout_sec):
    deadline = time.monotonic() + timeout_sec
    fd = pipe.fileno()
    buf = bytearray()
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError(f"timed out after {timeout_sec}s waiting for line")
        ready, _, _ = select.select([fd], [], [], rem)
        if not ready:
            continue
        ch = os.read(fd, 1)
        if not ch:
            break
        buf.extend(ch)
        if ch == b"\n":
            break
    return buf.decode("utf-8", errors="replace")


def rmdir_retry(path):
    for _ in range(40):
        try:
            os.rmdir(path)
            return
        except FileNotFoundError:
            return
        except OSError:
            time.sleep(0.025)


def test_kill9_lifeline_zero_orphans(kido_launch, cg_parent):
    cg_dir = os.path.join(cg_parent, f"kido-life-{os.getpid()}")
    os.makedirs(cg_dir, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="kido-life-")
    gc_pid_file = os.path.join(tmp, "gc.pid")
    ready_file = os.path.join(tmp, "ready.flag")

    # Intermediate supervisor simulates BEAM Port owner; we send SIGKILL (-9) directly to it.
    child_script = (
        f"sleep 120 & gc=$!; printf '%s\\n' \"$gc\" > {shlex.quote(gc_pid_file + '.tmp')} && "
        f"mv {shlex.quote(gc_pid_file + '.tmp')} {shlex.quote(gc_pid_file)}; "
        "printf 'READY\\n' >&3; "
        "wait"
    )
    parent_code = f"""
import os, subprocess, time
p = subprocess.Popen(
    [{kido_launch!r}, '--cgroup', {cg_dir!r}, '--oom-score-adj', '200',
     '--ready-fd', '3', '--ready-fd-no-arg', '--kill-wait-ms', '3000',
     '--', '/bin/sh', '-c', {child_script!r}],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
)
line = p.stdout.readline()
assert line == 'READY\\n', f'unexpected line: {{line!r}}'
tmp_r = {ready_file!r} + '.tmp'
with open(tmp_r, 'w') as f:
    f.write(str(p.pid))
os.replace(tmp_r, {ready_file!r})
time.sleep(60)
"""
    sup = subprocess.Popen([sys.executable, "-c", parent_code])
    try:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline and not (os.path.exists(ready_file) and os.path.exists(gc_pid_file)):
            if sup.poll() is not None:
                raise RuntimeError(f"intermediate supervisor exited prematurely rc={sup.returncode}")
            time.sleep(0.01)
        if not (os.path.exists(ready_file) and os.path.exists(gc_pid_file)):
            raise RuntimeError("timed out waiting for READY event and grandchild PID")

        with open(ready_file, "r", encoding="utf-8") as f:
            launcher_pid = int(f.read().strip())
        with open(gc_pid_file, "r", encoding="utf-8") as f:
            gc_pid = int(f.read().strip())
        if not pid_alive(gc_pid):
            raise RuntimeError(f"grandchild pid {gc_pid} not alive before SIGKILL")

        # Hard kill (-9) the simulated BEAM supervisor.
        t0 = time.monotonic()
        os.kill(sup.pid, signal.SIGKILL)
        sup.wait(timeout=5)

        # Wait for kido-launch to drain cgroup to populated 0 and exit.
        deadline = time.monotonic() + 5.0
        populated = 1
        while time.monotonic() < deadline:
            ev = read_kv_file(os.path.join(cg_dir, "cgroup.events"))
            populated = ev.get("populated", 1)
            if populated == 0 and not pid_alive(gc_pid) and not pid_alive(launcher_pid):
                break
            time.sleep(0.01)
        drain_ms = round((time.monotonic() - t0) * 1000.0, 2)

        if populated != 0:
            raise RuntimeError(f"cgroup still populated ({populated}) after kill -9 supervisor")
        if pid_alive(gc_pid):
            raise RuntimeError(f"orphan grandchild pid {gc_pid} survived kill -9 supervisor")
        if pid_alive(launcher_pid):
            raise RuntimeError(f"kido-launch pid {launcher_pid} did not exit after kill -9 supervisor")

        return {
            "ok": True,
            "drain_ms": drain_ms,
            "populated": populated,
            "orphan_grandchildren": 0,
        }
    finally:
        try:
            os.kill(sup.pid, signal.SIGKILL)
            sup.wait(timeout=2)
        except OSError:
            pass
        try:
            with open(os.path.join(cg_dir, "cgroup.kill"), "w", encoding="utf-8") as f:
                f.write("1\n")
        except OSError:
            pass
        rmdir_retry(cg_dir)
        shutil.rmtree(tmp, ignore_errors=True)


def test_oom_cgroup_isolation(kido_launch, cg_parent):
    # Enable memory controller on a fresh sub-root if available.
    sub_root = os.path.join(cg_parent, f"kido-oom-root-{os.getpid()}")
    os.makedirs(sub_root, exist_ok=True)
    victim_cg = os.path.join(sub_root, "vm-victim")
    survivor_cg = os.path.join(sub_root, "vm-survivor")
    try:
        try:
            with open(os.path.join(sub_root, "cgroup.subtree_control"), "w", encoding="utf-8") as f:
                f.write("+memory\n")
        except OSError as exc:
            return {"skipped": True, "reason": f"memory controller not delegatable under {cg_parent}: {exc}"}

        os.makedirs(victim_cg, exist_ok=True)
        os.makedirs(survivor_cg, exist_ok=True)
        if not os.path.exists(os.path.join(victim_cg, "memory.max")):
            return {"skipped": True, "reason": "memory.max unavailable in leaf cgroup"}

        # Cap victim at 24 MiB (and disable swap if swap controller present) so OOM triggers fast.
        with open(os.path.join(victim_cg, "memory.max"), "w", encoding="utf-8") as f:
            f.write(str(24 * 1024 * 1024) + "\n")
        swap_max = os.path.join(victim_cg, "memory.swap.max")
        if os.path.exists(swap_max):
            try:
                with open(swap_max, "w", encoding="utf-8") as f:
                    f.write("0\n")
            except OSError:
                pass
        with open(os.path.join(survivor_cg, "memory.max"), "w", encoding="utf-8") as f:
            f.write(str(128 * 1024 * 1024) + "\n")

        surv = subprocess.Popen(
            [
                kido_launch, "--cgroup", survivor_cg, "--oom-score-adj", "200",
                "--ready-fd", "3", "--ready-fd-no-arg", "--",
                "/bin/sh", "-c", "printf 'READY\\n' >&3; sleep 60",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        try:
            rdy_surv = read_line_timeout(surv.stdout, 10.0)
            if rdy_surv != "READY\n":
                raise RuntimeError(f"survivor did not report READY: {rdy_surv!r}")
            # Victim touches 64 MiB anonymous pages -> kernel OOM-kills ONLY vm-victim.
            alloc_py = "b = bytearray(64 * 1024 * 1024)\nfor i in range(0, len(b), 4096): b[i] = 1\n"
            vic = subprocess.run(
                [
                    kido_launch, "--no-lifeline", "--cgroup", victim_cg, "--oom-score-adj", "500",
                    "--", sys.executable, "-c", alloc_py,
                ],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            ev = read_kv_file(os.path.join(victim_cg, "memory.events"))
            oom_kills = ev.get("oom_kill", 0)
            if vic.returncode == 0 or oom_kills < 1:
                raise RuntimeError(f"expected victim OOM kill, got rc={vic.returncode} memory.events={ev}")
            if surv.poll() is not None:
                raise RuntimeError(f"sibling survivor VM died during victim OOM (rc={surv.returncode})")
            surv_ev = read_kv_file(os.path.join(survivor_cg, "memory.events"))
            if surv_ev.get("oom_kill", 0) != 0:
                raise RuntimeError(f"survivor cgroup experienced OOM kill: {surv_ev}")
            return {
                "ok": True,
                "skipped": False,
                "victim_rc": vic.returncode,
                "victim_oom_kills": oom_kills,
                "survivor_alive": True,
            }
        finally:
            if surv.stdin:
                surv.stdin.close()
            try:
                surv.wait(timeout=5)
            except subprocess.TimeoutExpired:
                surv.kill()
                surv.wait(timeout=2)
    finally:
        for d in (victim_cg, survivor_cg):
            try:
                with open(os.path.join(d, "cgroup.kill"), "w", encoding="utf-8") as f:
                    f.write("1\n")
            except OSError:
                pass
            rmdir_retry(d)
        rmdir_retry(sub_root)


def vmm_control_cmd(sock_path, cmd):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(15.0)
        s.connect(sock_path)
        s.sendall((cmd + "\n").encode("utf-8"))
        data = b""
        while b"\n" not in data:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        return data.decode("utf-8", errors="replace").strip()


def test_live_vmm_snapshot_restore(kido_launch, kido_vmm, cg_parent, kernel, initrd, memory_mib):
    if not kernel or not kido_vmm:
        return {"skipped": True, "reason": "no --kernel or --kido-vmm supplied"}
    tmp = tempfile.mkdtemp(prefix="kido-snap-e2e-")
    cg_a = os.path.join(cg_parent, f"kido-vma-{os.getpid()}")
    cg_b = os.path.join(cg_parent, f"kido-vmb-{os.getpid()}")
    os.makedirs(cg_a, exist_ok=True)
    os.makedirs(cg_b, exist_ok=True)
    snap_dir = os.path.join(tmp, "snap")
    os.makedirs(snap_dir, exist_ok=True)
    sock_a = os.path.join(tmp, "a.sock")
    sock_b = os.path.join(tmp, "b.sock")

    vmm_args = [
        kido_vmm, "--kernel", kernel, "--memory", str(memory_mib), "--cpus", "1",
        "--control-sock", sock_a, "--landlock-rw", tmp, "--no-host-net",
    ]
    if initrd:
        vmm_args.extend(["--initrd", initrd])

    err_a_path = os.path.join(tmp, "vma.err")
    err_b_path = os.path.join(tmp, "vmb.err")
    err_a_fp = open(err_a_path, "w+b")
    err_b_fp = open(err_b_path, "w+b")
    p_a = subprocess.Popen(
        [kido_launch, "--cgroup", cg_a, "--oom-score-adj", "200", "--ready-fd", "3", "--", *vmm_args],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err_a_fp, text=True,
    )
    p_b = None
    try:
        rdy = read_line_timeout(p_a.stdout, 30.0)
        if rdy != "READY\n":
            err_a_fp.flush()
            with open(err_a_path, "r", encoding="utf-8", errors="replace") as ef:
                err_txt = ef.read(4096)
            raise RuntimeError(f"VM A did not report READY: {rdy!r} err={err_txt!r}")
        caps_reply = vmm_control_cmd(sock_a, "CAPS")
        if not caps_reply.startswith("OK {"):
            raise RuntimeError(f"unexpected CAPS reply: {caps_reply!r}")
        if vmm_control_cmd(sock_a, "PAUSE") != "OK":
            raise RuntimeError("PAUSE failed on VM A")
        snap_reply = vmm_control_cmd(sock_a, f"SNAPSHOT_FAST_TIMED {snap_dir}")
        if not snap_reply.startswith("OK pause_us="):
            raise RuntimeError(f"unexpected SNAPSHOT_FAST_TIMED reply: {snap_reply!r}")
        if vmm_control_cmd(sock_a, "RESUME") != "OK":
            raise RuntimeError("RESUME failed on VM A")
        stats_reply = vmm_control_cmd(sock_a, "SNAPSHOT_STATS")
        if not stats_reply.startswith("OK {"):
            raise RuntimeError(f"unexpected SNAPSHOT_STATS reply: {stats_reply!r}")

        t0 = time.monotonic()
        p_b = subprocess.Popen(
            [
                kido_launch, "--cgroup", cg_b, "--oom-score-adj", "200", "--ready-fd", "3", "--",
                kido_vmm, "--restore", snap_dir, "--control-sock", sock_b,
                "--landlock-rw", tmp, "--no-host-net",
            ],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err_b_fp, text=True,
        )
        rdy_b = read_line_timeout(p_b.stdout, 30.0)
        restore_ms = round((time.monotonic() - t0) * 1000.0, 2)
        if rdy_b != "READY\n":
            err_b_fp.flush()
            with open(err_b_path, "r", encoding="utf-8", errors="replace") as ef:
                err_txt = ef.read(4096)
            raise RuntimeError(f"restored VM B did not report READY: {rdy_b!r} err={err_txt!r}")
        if vmm_control_cmd(sock_b, "STATUS") != "OK running":
            raise RuntimeError("restored VM B STATUS did not return 'OK running'")

        return {
            "ok": True,
            "skipped": False,
            "snapshot_reply": snap_reply,
            "snapshot_stats": json.loads(stats_reply[3:]),
            "restore_ready_ms": restore_ms,
        }
    finally:
        for p in (p_b, p_a):
            if p is not None:
                if p.stdin:
                    p.stdin.close()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait(timeout=2)
        err_a_fp.close()
        err_b_fp.close()
        for cg in (cg_a, cg_b):
            try:
                with open(os.path.join(cg, "cgroup.kill"), "w", encoding="utf-8") as f:
                    f.write("1\n")
            except OSError:
                pass
            rmdir_retry(cg)
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description="Validate lifeline zero-orphan, OOM isolation, and optional VMM snapshot/restore")
    ap.add_argument("--kido-launch", default=os.environ.get("KIDO_LAUNCH", ""))
    ap.add_argument("--kido-vmm", default=os.environ.get("KIDO_VMM", ""))
    ap.add_argument("--cgroup-root", default=os.environ.get("CGROUP_ROOT", ""))
    ap.add_argument("--kernel", default=os.environ.get("KIDO_TEST_KERNEL", ""))
    ap.add_argument("--initrd", default=os.environ.get("KIDO_TEST_INITRD", ""))
    ap.add_argument("--memory-mib", type=int, default=256)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    if platform.system() != "Linux":
        print("check_snapshot_oom_lifeline.py requires Linux", file=sys.stderr)
        return 1
    if not args.kido_launch or not os.path.isfile(args.kido_launch):
        print("check_snapshot_oom_lifeline.py: --kido-launch PATH is required", file=sys.stderr)
        return 2
    cg_parent = detect_cgroup_parent(args.cgroup_root or None)
    if not cg_parent:
        print("check_snapshot_oom_lifeline.py: no writable cgroup v2 directory found", file=sys.stderr)
        return 1

    report = {
        "lifeline_kill9": test_kill9_lifeline_zero_orphans(args.kido_launch, cg_parent),
        "oom_isolation": test_oom_cgroup_isolation(args.kido_launch, cg_parent),
        "vmm_snapshot_restore": test_live_vmm_snapshot_restore(
            args.kido_launch, args.kido_vmm, cg_parent, args.kernel, args.initrd, args.memory_mib
        ),
    }
    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        for k, v in report.items():
            tag = "SKIP" if v.get("skipped") else "PASS"
            print(f"[{tag}] {k}: {json.dumps(v, sort_keys=True)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
