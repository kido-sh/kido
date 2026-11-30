#!/usr/bin/env python3
# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

"""Reproducible CoW microVM fork benchmark suite for Kido Linux KVM, macOS HVF, and macOS VZ vs Docker."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import datetime
import json
import math
import os
import pathlib
import platform
import resource
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SDK_ROOT = REPO_ROOT / "sdk" / "python" / "kido_fork"
if SDK_ROOT.is_dir() and str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

from kido_fork import DaemonClient, KidoClient, daemon_socket_path  # noqa: E402

DATASET_MIB = 64
GUEST_MEM_MIB = 512
GUEST_CPUS = 2
WARM_BEAM_PORT = 19090
DOCKER_BENCH_IMG = "kido-bench-py:local"
NOFILE_TARGET = 65536

# Guest Python daemon: commits 64 MiB of unique non-zero 4 KiB pages into RAM,
# writes a 1 MiB warm workspace file, and serves instant Unix-socket queries.
WARM_PY_DAEMON_CODE = r"""
import hashlib, json, os, socket, sys

MIB = 64
PAGE = 4096
TOTAL = MIB * 1024 * 1024
SOCK_PATH = "/tmp/warm_py.sock"
PID_PATH = "/tmp/warm_py.pid"
STATE_PATH = "/tmp/warm_state.bin"

def build_dataset():
    base = bytearray((i * 31 + 17) & 0xFF for i in range(PAGE))
    buf = bytearray(base) * (TOTAL // PAGE)
    pages = TOTAL // PAGE
    for pg in range(pages):
        off = pg * PAGE
        buf[off] = pg & 0xFF
        buf[off + 1] = (pg >> 8) & 0xFF
    full_sha = hashlib.sha256(buf).hexdigest()
    return buf, full_sha

def sample_digest(buf):
    h = hashlib.sha256()
    step = (TOTAL // 256)
    for off in range(0, TOTAL, step):
        h.update(buf[off:off + 64])
    return h.hexdigest()

def rss_kib():
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return 0

def main():
    buf, full_sha = build_dataset()
    probe_sha = sample_digest(buf)
    with open(STATE_PATH, "wb") as fh:
        fh.write(buf[:1024 * 1024])
    with open(PID_PATH, "w", encoding="utf-8") as fh:
        fh.write(str(os.getpid()))
    if os.path.exists(SOCK_PATH):
        os.unlink(SOCK_PATH)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(SOCK_PATH)
    srv.listen(64)
    counter = 0
    while True:
        conn, _ = srv.accept()
        with conn:
            try:
                _ = conn.recv(256)
                counter += 1
                live_probe = sample_digest(buf)
                resp = {
                    "pid": os.getpid(),
                    "mem_mib": MIB,
                    "rss_kib": rss_kib(),
                    "full_sha": full_sha,
                    "probe_sha": live_probe,
                    "probe_ok": live_probe == probe_sha,
                    "counter": counter,
                }
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
            except OSError:
                pass

if __name__ == "__main__":
    main()
""".strip()

# Guest query script executed inside each forked VM (checks warm daemon,
# unique 32-byte /dev/urandom, and isolated per-branch filesystem write).
GUEST_QUERY_CODE = r"""
import json, os, socket, sys

branch = sys.argv[1]
pid = int(open("/tmp/warm_py.pid", "r", encoding="utf-8").read().strip())
os.kill(pid, 0)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5.0)
s.connect("/tmp/warm_py.sock")
s.sendall(b"q\n")
raw = b""
while not raw.endswith(b"\n"):
    chunk = s.recv(4096)
    if not chunk:
        break
    raw += chunk
s.close()

info = json.loads(raw.decode("utf-8"))
marker_path = "/tmp/branch_id"
with open(marker_path, "w", encoding="utf-8") as fh:
    fh.write(branch)
read_back = open(marker_path, "r", encoding="utf-8").read()
state_ok = os.path.isfile("/tmp/warm_state.bin") and os.path.getsize("/tmp/warm_state.bin") == 1048576
mutated_present = os.path.exists("/tmp/mutated.txt")

out = {
    "branch": branch,
    "daemon_pid": pid,
    "alive": True,
    "mem_mib": info["mem_mib"],
    "rss_kib": info["rss_kib"],
    "full_sha": info["full_sha"],
    "probe_sha": info["probe_sha"],
    "probe_ok": info["probe_ok"],
    "urandom_hex": os.urandom(32).hex(),
    "isolated_ok": read_back == branch,
    "state_ok": state_ok,
    "mutated_present": mutated_present,
}
print(json.dumps(out))
""".strip()

# Docker equivalent workload (cold container must allocate and hash the identical
# 64 MiB dataset on every invocation because containers cannot memory-fork).
DOCKER_WORKER_CODE = r"""
import hashlib, json, os, sys

MIB = 64
PAGE = 4096
TOTAL = MIB * 1024 * 1024

branch = sys.argv[1]
base = bytearray((i * 31 + 17) & 0xFF for i in range(PAGE))
buf = bytearray(base) * (TOTAL // PAGE)
for pg in range(TOTAL // PAGE):
    off = pg * PAGE
    buf[off] = pg & 0xFF
    buf[off + 1] = (pg >> 8) & 0xFF
full_sha = hashlib.sha256(buf).hexdigest()
h = hashlib.sha256()
step = TOTAL // 256
for off in range(0, TOTAL, step):
    h.update(buf[off:off + 64])
probe_sha = h.hexdigest()

with open("/tmp/branch_id", "w", encoding="utf-8") as fh:
    fh.write(branch)
isolated_ok = open("/tmp/branch_id", "r", encoding="utf-8").read() == branch
print(json.dumps({
    "branch": branch,
    "mem_mib": MIB,
    "full_sha": full_sha,
    "probe_sha": probe_sha,
    "urandom_hex": os.urandom(32).hex(),
    "isolated_ok": isolated_ok,
}))
""".strip()

# Warm persistent BEAM/Elixir OTP worker with 50,000 pre-loaded ETS records.
WARM_BEAM_EXS = r"""
defmodule WarmBeam do
  def start(port) do
    :ets.new(:preloaded, [:named_table, :public, :set, {:read_concurrency, true}])
    Enum.each(1..50_000, fn i -> :ets.insert(:preloaded, {i, i * 2}) end)
    File.write!("/tmp/warm_beam.pid", "#{System.pid()}")
    {:ok, listen} = :gen_tcp.listen(port, [:binary, packet: :line, active: false, reuseaddr: true, ip: {127, 0, 0, 1}])
    File.write!("/tmp/warm_beam.ready", "ok\n")
    loop(listen)
  end

  defp loop(listen) do
    {:ok, sock} = :gen_tcp.accept(listen)
    spawn(fn -> handle(sock) end)
    loop(listen)
  end

  defp handle(sock) do
    case :gen_tcp.recv(sock, 0, 5_000) do
      {:ok, line} ->
        code = String.trim(line)
        reply =
          try do
            {val, _} = Code.eval_string(code)
            "OK:#{inspect(val)}\n"
          rescue
            e -> "ERR:#{Exception.message(e)}\n"
          catch
            k, r -> "ERR:#{inspect({k, r})}\n"
          end
        :gen_tcp.send(sock, reply)
      _ ->
        :ok
    end
    :gen_tcp.close(sock)
  end
end

WarmBeam.start(19090)
""".strip()


def raise_nofile() -> None:
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = min(NOFILE_TARGET, hard if hard > 0 else NOFILE_TARGET)
        if soft < target:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    except (OSError, ValueError):
        pass


def pct(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    xs = sorted(values)
    if len(xs) == 1:
        return xs[0]
    idx = (len(xs) - 1) * (p / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return xs[lo]
    return xs[lo] + (xs[hi] - xs[lo]) * (idx - lo)


def summarize(samples: list[float]) -> dict[str, Any]:
    if not samples:
        return {"n": 0, "min": 0.0, "p50": 0.0, "p95": 0.0, "p99": 0.0, "mean": 0.0, "max": 0.0}
    return {
        "n": len(samples),
        "min": round(min(samples), 2),
        "p50": round(pct(samples, 50), 2),
        "p95": round(pct(samples, 95), 2),
        "p99": round(pct(samples, 99), 2),
        "mean": round(statistics.mean(samples), 2),
        "max": round(max(samples), 2),
    }


def read_meminfo_kib() -> dict[str, int]:
    out: dict[str, int] = {}
    with open("/proc/meminfo", "r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) >= 2 and parts[0].endswith(":"):
                out[parts[0][:-1]] = int(parts[1])
    return out


def read_smaps_rollup_kib(pids: list[int]) -> dict[str, Any]:
    totals = {
        "Rss": 0,
        "Pss": 0,
        "Shared_Clean": 0,
        "Shared_Dirty": 0,
        "Private_Clean": 0,
        "Private_Dirty": 0,
    }
    alive_pids = 0
    per_vm_pss_kib: list[int] = []
    per_vm_priv_dirty_kib: list[int] = []
    for pid in pids:
        path = f"/proc/{pid}/smaps_rollup"
        if not os.path.exists(path):
            continue
        alive_pids += 1
        vm_vals: dict[str, int] = {}
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0].endswith(":"):
                    key = parts[0][:-1]
                    if key in totals:
                        val = int(parts[1])
                        totals[key] += val
                        vm_vals[key] = val
        per_vm_pss_kib.append(vm_vals.get("Pss", 0))
        per_vm_priv_dirty_kib.append(vm_vals.get("Private_Dirty", 0))
    return {
        "alive_pids": alive_pids,
        "total_kib": totals,
        "total_mib": {k: round(v / 1024.0, 2) for k, v in totals.items()},
        "per_vm_pss_mib": summarize([v / 1024.0 for v in per_vm_pss_kib]),
        "per_vm_private_dirty_mib": summarize([v / 1024.0 for v in per_vm_priv_dirty_kib]),
    }


def read_macos_host_mem_mib() -> float:
    _, out, _, _ = run_cmd(["sysctl", "-n", "hw.memsize"], check=False)
    try:
        return round(int(out.strip()) / (1024.0 * 1024.0), 1)
    except ValueError:
        return 0.0


def read_macos_vm_stat_mib() -> dict[str, float]:
    _, out, _, _ = run_cmd(["vm_stat"], check=False)
    page_size = 16384
    counts: dict[str, int] = {}
    for line in out.splitlines():
        if "page size of" in line:
            parts = line.split("page size of", 1)[1].split()
            if parts and parts[0].isdigit():
                page_size = int(parts[0])
        elif ":" in line:
            k, v = line.split(":", 1)
            val_str = v.strip().rstrip(".")
            if val_str.isdigit():
                counts[k.strip()] = int(val_str)
    to_mib = page_size / (1024.0 * 1024.0)
    free = counts.get("Pages free", 0) * to_mib
    inactive = counts.get("Pages inactive", 0) * to_mib
    speculative = counts.get("Pages speculative", 0) * to_mib
    purgeable = counts.get("Pages purgeable", 0) * to_mib
    active = counts.get("Pages active", 0) * to_mib
    wired = counts.get("Pages wired down", 0) * to_mib
    compressed = counts.get("Pages occupied by compressor", 0) * to_mib
    return {
        "page_size": float(page_size),
        "available_mib": round(free + inactive + speculative + purgeable, 2),
        "free_mib": round(free, 2),
        "active_mib": round(active, 2),
        "wired_mib": round(wired, 2),
        "compressed_mib": round(compressed, 2),
    }


def read_macos_memory(pids: list[int], ram_bin_path: str | None = None) -> dict[str, Any]:
    live_pids: list[int] = []
    rss_kib_by_pid: dict[int, int] = {}
    if pids:
        pid_csv = ",".join(str(p) for p in pids)
        _, ps_out, _, _ = run_cmd(["ps", "-o", "pid=,rss=", "-p", pid_csv], check=False)
        for line in ps_out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                pid = int(parts[0])
                rss_kib = int(parts[1])
                live_pids.append(pid)
                rss_kib_by_pid[pid] = rss_kib

    phys_fp_bytes: list[int] = []
    proc_fp_bytes: list[int] = []
    dedup_total_bytes = 0
    if live_pids:
        fd, tmp_json = tempfile.mkstemp(prefix="kido-fp-", suffix=".json")
        os.close(fd)
        try:
            cmd = ["footprint", "-f", "bytes", "--noCategories", "-j", tmp_json]
            for pid in live_pids:
                cmd.extend(["-p", str(pid)])
            run_cmd(cmd, timeout=60.0, check=False)
            if os.path.exists(tmp_json) and os.path.getsize(tmp_json) > 0:
                fp_data = json.loads(pathlib.Path(tmp_json).read_text(encoding="utf-8"))
                dedup_total_bytes = int(fp_data.get("total footprint", 0) or 0)
                for proc in fp_data.get("processes", []):
                    pf = int((proc.get("auxiliary") or {}).get("phys_footprint", 0) or 0)
                    fp = int(proc.get("footprint", 0) or 0)
                    if pf > 0:
                        phys_fp_bytes.append(pf)
                    if fp > 0:
                        proc_fp_bytes.append(fp)
        finally:
            try:
                os.unlink(tmp_json)
            except OSError:
                pass

    ram_file_alloc_mib = 0.0
    if ram_bin_path and os.path.exists(ram_bin_path):
        st = os.stat(ram_bin_path)
        ram_file_alloc_mib = round((st.st_blocks * 512.0) / (1024.0 * 1024.0), 2)

    total_rss_mib = round(sum(rss_kib_by_pid.values()) / 1024.0, 2)
    total_phys_fp_mib = round(sum(phys_fp_bytes) / (1024.0 * 1024.0), 2)
    total_proc_fp_mib = round(sum(proc_fp_bytes) / (1024.0 * 1024.0), 2)
    dedup_fp_mib = round(dedup_total_bytes / (1024.0 * 1024.0), 2)
    total_with_cache_mib = round(total_phys_fp_mib + ram_file_alloc_mib, 2)

    return {
        "alive_pids": len(live_pids),
        "total_mib": {
            "phys_footprint": total_phys_fp_mib,
            "dedup_footprint": dedup_fp_mib,
            "sum_footprint": total_proc_fp_mib,
            "rss": total_rss_mib,
            "shared_ram_file": ram_file_alloc_mib,
            "phys_plus_shared_ram": total_with_cache_mib,
        },
        "per_vm_phys_footprint_mib": summarize([b / (1024.0 * 1024.0) for b in phys_fp_bytes]),
        "per_vm_rss_mib": summarize([k / 1024.0 for k in rss_kib_by_pid.values()]),
    }


def run_cmd(
    argv: list[str],
    *,
    env: dict[str, str] | None = None,
    timeout: float = 120.0,
    check: bool = True,
) -> tuple[int, str, str, float]:
    t0 = time.monotonic()
    proc = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        env=env,
        timeout=timeout,
        check=False,
    )
    ms = (time.monotonic() - t0) * 1000.0
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command {argv!r} failed (rc={proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}"
        )
    return proc.returncode, proc.stdout, proc.stderr, ms


def kido_env(
    home: str,
    vmm: str | None,
    *,
    backend: str | None = None,
    vmm_env_var: str = "KIDO_VMM",
) -> dict[str, str]:
    env = os.environ.copy()
    env["KIDO_HOME"] = home
    if vmm:
        env[vmm_env_var] = vmm
    if backend:
        env["KIDO_BACKEND"] = backend
    return env


def start_kido_d(
    kidod_bin: str,
    home: str,
    vmm: str,
    *,
    pool_size: int,
    shapes: str = "2",
    max_ram_mib: int = 1024,
    backend: str | None = None,
    vmm_env_var: str = "KIDO_VMM",
) -> tuple[subprocess.Popen[str], str]:
    sock_path = daemon_socket_path(home)
    if os.path.exists(sock_path):
        try:
            os.unlink(sock_path)
        except OSError:
            pass
    log_path = os.path.join(home, "kido-d-bench.log")
    with open(log_path, "w", encoding="utf-8") as log_fh:
        proc = subprocess.Popen(
            [
                kidod_bin,
                "--home",
                home,
                "--pool-size",
                str(pool_size),
                "--shapes",
                shapes,
                "--max-ram-mib",
                str(max_ram_mib),
                "--vmm",
                vmm,
            ],
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            text=True,
            env=kido_env(home, vmm, backend=backend, vmm_env_var=vmm_env_var),
        )
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            tail = pathlib.Path(log_path).read_text(encoding="utf-8", errors="replace")[-1000:]
            raise RuntimeError(f"kido-d exited early (rc={proc.returncode}): {tail}")
        if os.path.exists(sock_path):
            try:
                with DaemonClient(sock_path) as dc:
                    st = dc.status(timeout=3.0)
                    if st.pid > 0:
                        return proc, sock_path
            except Exception:
                pass
        time.sleep(0.05)
    proc.terminate()
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5.0)
    raise RuntimeError(f"kido-d failed to become ready at {sock_path}")


def wait_warm_slots(sock_path: str, cpus: int, want: int, timeout: float = 30.0) -> dict[int, int]:
    deadline = time.monotonic() + timeout
    last: dict[int, int] = {}
    with DaemonClient(sock_path) as dc:
        while time.monotonic() < deadline:
            st = dc.status(timeout=5.0)
            last = st.warm_slots
            if st.warm_slots.get(cpus, 0) >= want:
                return last
            time.sleep(0.03)
    return last


def stop_kido_d(proc: subprocess.Popen[str] | None, sock_path: str | None) -> None:
    if sock_path and os.path.exists(sock_path):
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(2.0)
            s.connect(sock_path)
            s.sendall(b'{"op":"stop"}\n')
            s.recv(1024)
            s.close()
        except OSError:
            pass
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=10.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5.0)


def count_live_vmm_pids(proc_name: str = "kido-vmm") -> int:
    if platform.system() not in ("Linux", "Darwin"):
        return 0
    _, out, _, _ = run_cmd(["pgrep", "-x", proc_name], check=False)
    return len([line for line in out.splitlines() if line.strip()])


def cleanup_all_containers(
    kido_bin: str,
    home: str,
    vmm: str | None,
    *,
    backend: str | None = None,
    vmm_env_var: str = "KIDO_VMM",
) -> None:
    env = kido_env(home, vmm, backend=backend, vmm_env_var=vmm_env_var)
    _, out, _, _ = run_cmd([kido_bin, "ps", "-aq"], env=env, check=False)
    ids = [line.strip() for line in out.splitlines() if line.strip()]
    if not ids:
        return
    with ThreadPoolExecutor(max_workers=min(16, len(ids))) as pool:
        futs = [pool.submit(run_cmd, [kido_bin, "rm", "-f", cid], env=env, check=False) for cid in ids]
        for f in futs:
            f.result()


def boot_warm_python_vm(
    client: KidoClient,
    image: str,
    *,
    name: str | None = None,
) -> tuple[Any, dict[str, Any], float]:
    t0 = time.monotonic()
    sb = client.start(
        image,
        name=name,
        cpus=GUEST_CPUS,
        memory_mb=GUEST_MEM_MIB,
        disk_mode="ephemeral",
    )
    sb.write_file("/tmp/warm_py_srv.py", WARM_PY_DAEMON_CODE)
    sb.write_file("/tmp/query_warm.py", GUEST_QUERY_CODE)
    sb.exec(
        [
            "sh",
            "-c",
            "setsid python3 /tmp/warm_py_srv.py >/tmp/warm_py.log 2>&1 </dev/null &",
        ],
        check=True,
    )
    deadline = time.monotonic() + 30.0
    info: dict[str, Any] = {}
    while time.monotonic() < deadline:
        res = sb.exec(["python3", "/tmp/query_warm.py", "base-check"])
        if res.ok and res.stdout.strip():
            info = json.loads(res.stdout.strip().splitlines()[-1])
            if info.get("rss_kib", 0) >= 64000 and info.get("probe_ok"):
                break
        time.sleep(0.05)
    if not info or info.get("rss_kib", 0) < 64000:
        raise RuntimeError(f"warm python daemon failed to reach 64 MiB RSS: {info}")
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    return sb, info, elapsed_ms


def run_suite_kvm(args: argparse.Namespace) -> dict[str, Any]:
    raise_nofile()
    kido_bin = args.kido
    kidod_bin = args.kido_d
    vmm_bin = args.vmm
    home = args.home
    if vmm_bin:
        os.environ["KIDO_VMM"] = vmm_bin
    env = kido_env(home, vmm_bin)

    os.makedirs(home, mode=0o700, exist_ok=True)
    os.chmod(home, 0o700)
    cleanup_all_containers(kido_bin, home, vmm_bin)

    result: dict[str, Any] = {
        "suite": "kvm",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpus": os.cpu_count(),
            "mem_total_mib": round(read_meminfo_kib().get("MemTotal", 0) / 1024.0, 1),
        },
        "a1_cow_64_and_rollback": {},
        "a2_elixir_beam": {},
    }

    kidod_proc: subprocess.Popen[str] | None = None
    sock_path: str | None = None
    snap_py = "bench-warm-py-64m"
    snap_beam = "bench-warm-beam"

    try:
        # Remove leftover snapshots from prior interrupted runs.
        for sn in (snap_py, snap_beam):
            run_cmd([kido_bin, "snapshot", "rm", sn], env=env, check=False)

        # ---- A1: 1-to-64 Concurrent 512 MiB Linux MicroVM CoW Fork + RAM Accounting ----
        print("==> [A1 1/6] Booting 512 MiB linux-alpine:latest with 64 MiB resident Python daemon...")
        client_nod = KidoClient(kido_bin=kido_bin, home=home, use_daemon=False, default_timeout=90.0)
        base_sb, base_info, base_boot_ms = boot_warm_python_vm(client_nod, args.alpine_image)
        expected_sha = base_info["full_sha"]
        expected_probe = base_info["probe_sha"]
        print(
            f"    Warm daemon live: pid={base_info['daemon_pid']} rss={base_info['rss_kib']} KiB "
            f"sha={expected_sha[:16]}... boot+warm={base_boot_ms:.1f} ms"
        )

        t_snap = time.monotonic()
        base_sb.snapshot(snap_py)
        snap_ms = (time.monotonic() - t_snap) * 1000.0
        base_sb.destroy(force=True)
        print(f"    Snapshot {snap_py} created in {snap_ms:.1f} ms")

        print("==> [A1 2/6] Starting kido-d (--pool-size 16 --shapes 2) and measuring N=20 single warm forks...")
        kidod_proc, sock_path = start_kido_d(kidod_bin, home, vmm_bin, pool_size=16, shapes="2", max_ram_mib=1024)
        with DaemonClient(sock_path) as dc:
            dc.prewarm(source=snap_py)
        wait_warm_slots(sock_path, GUEST_CPUS, 16, timeout=30.0)

        single_daemon_ms: list[float] = []
        single_wall_ms: list[float] = []
        # Warmup 2 forks
        with DaemonClient(sock_path) as dc:
            for _ in range(2):
                wait_warm_slots(sock_path, GUEST_CPUS, 1, timeout=15.0)
                fr = dc.fork(snap_py, rm=True, disk_mode="ephemeral")
                run_cmd([kido_bin, "rm", "-f", fr.id], env=env)
            for _ in range(args.single_n):
                wait_warm_slots(sock_path, GUEST_CPUS, 1, timeout=15.0)
                t0 = time.monotonic()
                fr = dc.fork(snap_py, rm=True, disk_mode="ephemeral")
                wall = (time.monotonic() - t0) * 1000.0
                single_wall_ms.append(wall)
                single_daemon_ms.append(fr.fork_duration_ns / 1_000_000.0)
                run_cmd([kido_bin, "rm", "-f", fr.id], env=env)

        single_daemon_sum = summarize(single_daemon_ms)
        single_wall_sum = summarize(single_wall_ms)
        print(
            f"    Single warm fork (N={args.single_n}): daemon p50={single_daemon_sum['p50']} ms "
            f"(min={single_daemon_sum['min']}, p95={single_daemon_sum['p95']}, p99={single_daemon_sum['p99']}), "
            f"client-wall p50={single_wall_sum['p50']} ms"
        )

        # ---- 1-to-64 Live Parallel Fork Fan-Out ----
        fanout = args.fanout
        print(f"==> [A1 3/6] 1-to-{fanout} LIVE parallel fork fan-out ({fanout} x {GUEST_MEM_MIB} MiB = {fanout * GUEST_MEM_MIB / 1024:.1f} GiB logical RAM)...")
        wait_warm_slots(sock_path, GUEST_CPUS, 16, timeout=30.0)
        time.sleep(0.3)
        mem_before = read_meminfo_kib()

        def _fork_one(idx: int) -> dict[str, Any]:
            t0 = time.monotonic()
            with DaemonClient(sock_path) as dc:
                fr = dc.fork(snap_py, rm=True, disk_mode="ephemeral", timeout=60.0)
            return {
                "idx": idx,
                "id": fr.id,
                "pid": fr.pid,
                "daemon_ms": fr.fork_duration_ns / 1_000_000.0,
                "wall_ms": (time.monotonic() - t0) * 1000.0,
            }

        t_fan0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=16) as pool:
            forked_vms = list(pool.map(_fork_one, range(fanout)))
        fanout_wall_ms = (time.monotonic() - t_fan0) * 1000.0
        print(
            f"    All {len(forked_vms)}/{fanout} microVMs LIVE in {fanout_wall_ms:.1f} ms "
            f"({fanout_wall_ms / fanout:.2f} ms/VM amortized)"
        )

        # Exec verification inside ALL 64 live microVMs while ALL 64 stay alive!
        def _verify_one(item: dict[str, Any]) -> dict[str, Any]:
            branch_tag = f"branch-{item['idx']:02d}"
            _, stdout, _, exec_ms = run_cmd(
                [kido_bin, "exec", "--", item["id"], "python3", "/tmp/query_warm.py", branch_tag],
                env=env,
                timeout=60.0,
            )
            data = json.loads(stdout.strip().splitlines()[-1])
            data["exec_ms"] = round(exec_ms, 2)
            return data

        t_exec0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=16) as pool:
            verify_rows = list(pool.map(_verify_one, forked_vms))
        exec_all_wall_ms = (time.monotonic() - t_exec0) * 1000.0

        # Measure real host RAM WHILE ALL 64 VMs are alive and verified!
        mem_during = read_meminfo_kib()
        vmm_pids = [v["pid"] for v in forked_vms]
        smaps = read_smaps_rollup_kib(vmm_pids)

        alive_ok = sum(
            1
            for r in verify_rows
            if r["alive"]
            and r["full_sha"] == expected_sha
            and r["probe_sha"] == expected_probe
            and r["probe_ok"]
            and r["rss_kib"] >= 64000
            and r["state_ok"]
        )
        unique_urandom = len({r["urandom_hex"] for r in verify_rows})
        isolated_ok = sum(1 for r in verify_rows if r["isolated_ok"])

        logical_guest_mib = fanout * GUEST_MEM_MIB
        mem_avail_delta_mib = round(
            (mem_before.get("MemAvailable", 0) - mem_during.get("MemAvailable", 0)) / 1024.0, 2
        )
        total_pss_mib = smaps["total_mib"]["Pss"]
        total_rss_mib = smaps["total_mib"]["Rss"]
        total_priv_dirty_mib = smaps["total_mib"]["Private_Dirty"]
        cow_ratio_pss = round(logical_guest_mib / total_pss_mib, 2) if total_pss_mib > 0 else 0.0
        cow_ratio_memavail = (
            round(logical_guest_mib / mem_avail_delta_mib, 2) if mem_avail_delta_mib > 0 else 0.0
        )

        print(
            f"    Verified {alive_ok}/{fanout} live warm daemons, {unique_urandom}/{fanout} unique urandom, "
            f"{isolated_ok}/{fanout} isolated writes (exec-all wall={exec_all_wall_ms:.1f} ms)"
        )
        print(
            f"    HOST MEMORY ({smaps['alive_pids']}/{fanout} live kido-vmm PIDs): "
            f"logical={logical_guest_mib} MiB | sum(Pss)={total_pss_mib} MiB ({cow_ratio_pss}x CoW) | "
            f"sum(Private_Dirty)={total_priv_dirty_mib} MiB ({total_priv_dirty_mib / fanout:.2f} MiB/VM) | "
            f"sum(Rss)={total_rss_mib} MiB | MemAvailable delta={mem_avail_delta_mib} MiB ({cow_ratio_memavail}x)"
        )

        # Destroy all 64 VMs cleanly.
        t_rm0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=16) as pool:
            list(pool.map(lambda v: run_cmd([kido_bin, "rm", "-f", v["id"]], env=env), forked_vms))
        destroy_all_ms = (time.monotonic() - t_rm0) * 1000.0
        print(f"    Destroyed all {fanout} VMs in {destroy_all_ms:.1f} ms")

        # ---- 10 Consecutive Atomic Rollbacks ----
        print(f"==> [A1 4/6] Running {args.rollback_n} consecutive atomic kido rollback iterations via kido-d...")
        client_d = KidoClient(
            kido_bin=kido_bin,
            home=home,
            socket_path=sock_path,
            use_daemon=True,
            default_timeout=60.0,
        )
        rb_sb = client_d.fork(snap_py, name="rb-target", rm=False, disk_mode="ephemeral")
        rb_daemon_ms: list[float] = []
        rb_wall_ms: list[float] = []
        orphan_pids = 0
        rb_verified = 0
        try:
            for i in range(args.rollback_n):
                # Mutate disk + kill -9 warm Python daemon
                rb_sb.exec(
                    [
                        "sh",
                        "-c",
                        f"echo mutated-{i} > /tmp/mutated.txt && rm -f /tmp/warm_state.bin && kill -9 $(cat /tmp/warm_py.pid)",
                    ],
                    check=True,
                )
                # Confirm daemon is dead and mutation exists
                chk = rb_sb.exec(
                    ["sh", "-c", "test -f /tmp/mutated.txt && ! kill -0 $(cat /tmp/warm_py.pid) 2>/dev/null"],
                )
                if not chk.ok:
                    raise RuntimeError(f"rollback iter {i}: mutation/kill verification failed")

                wait_warm_slots(sock_path, GUEST_CPUS, 1, timeout=15.0)
                t0 = time.monotonic()
                rb_res = rb_sb.rollback(snap_py, disk_mode="ephemeral")
                wall = (time.monotonic() - t0) * 1000.0
                rb_wall_ms.append(wall)
                rb_daemon_ms.append(rb_res.duration_ms)

                # Verify restored state via logical name rb-target
                q_res = client_d.exec("rb-target", ["python3", "/tmp/query_warm.py", f"rb-{i}"], check=True)
                q = json.loads(q_res.stdout.strip().splitlines()[-1])
                if (
                    rb_res.name == "rb-target"
                    and q["alive"]
                    and q["full_sha"] == expected_sha
                    and q["probe_ok"]
                    and q["state_ok"]
                    and not q["mutated_present"]
                ):
                    rb_verified += 1
                else:
                    raise RuntimeError(f"rollback iter {i} verification mismatch: rb={rb_res} q={q}")
        finally:
            rb_sb.destroy(force=True)
            client_d.close()

        # Check orphan containers
        _, ps_out, _, _ = run_cmd([kido_bin, "ps", "-aq"], env=env)
        stray_ctrs = [x for x in ps_out.splitlines() if x.strip()]
        orphan_pids = len(stray_ctrs)
        rb_daemon_sum = summarize(rb_daemon_ms)
        rb_wall_sum = summarize(rb_wall_ms)
        print(
            f"    Atomic rollback ({rb_verified}/{args.rollback_n} verified, orphans={orphan_pids}): "
            f"daemon p50={rb_daemon_sum['p50']} ms (min={rb_daemon_sum['min']}, p95={rb_daemon_sum['p95']}), "
            f"client-wall p50={rb_wall_sum['p50']} ms"
        )

        # Stop kido-d before cold boot baseline & check 0 stray kido-vmm processes
        stop_kido_d(kidod_proc, sock_path)
        kidod_proc = None
        time.sleep(0.3)
        stray_vmm_after_a1 = count_live_vmm_pids()

        # ---- Cold Boot Baseline ----
        print(f"==> [A1 5/6] Measuring cold boot + 64 MiB Python warm-up baseline (N={args.cold_n})...")
        cold_samples: list[float] = []
        for _ in range(args.cold_n):
            csb, _, cms = boot_warm_python_vm(client_nod, args.alpine_image)
            cold_samples.append(cms)
            csb.destroy(force=True)
        cold_sum = summarize(cold_samples)
        speedup_vs_cold = round(cold_sum["p50"] / single_daemon_sum["p50"], 1) if single_daemon_sum["p50"] > 0 else 0.0
        print(
            f"    Cold boot + 64 MiB warm-up (N={args.cold_n}): p50={cold_sum['p50']} ms "
            f"(min={cold_sum['min']}, mean={cold_sum['mean']}) -> Kido fork speedup: {speedup_vs_cold}x"
        )

        client_nod.close()

        result["a1_cow_64_and_rollback"] = {
            "guest_memory_mib": GUEST_MEM_MIB,
            "guest_cpus": GUEST_CPUS,
            "warm_dataset_mib": DATASET_MIB,
            "dataset_sha256": expected_sha,
            "base_rss_kib": base_info["rss_kib"],
            "snapshot_create_ms": round(snap_ms, 2),
            "single_warm_fork_daemon_ms": single_daemon_sum,
            "single_warm_fork_wall_ms": single_wall_sum,
            "fanout": {
                "count": fanout,
                "logical_guest_ram_mib": logical_guest_mib,
                "fork_wall_ms": round(fanout_wall_ms, 2),
                "amortized_ms_per_vm": round(fanout_wall_ms / fanout, 2),
                "exec_all_wall_ms": round(exec_all_wall_ms, 2),
                "destroy_all_wall_ms": round(destroy_all_ms, 2),
                "warm_daemon_verified": alive_ok,
                "unique_urandom_count": unique_urandom,
                "isolated_writes_verified": isolated_ok,
                "meminfo_avail_before_mib": round(mem_before.get("MemAvailable", 0) / 1024.0, 2),
                "meminfo_avail_during_mib": round(mem_during.get("MemAvailable", 0) / 1024.0, 2),
                "meminfo_avail_delta_mib": mem_avail_delta_mib,
                "smaps_rollup": smaps,
                "cow_compression_ratio_pss": cow_ratio_pss,
                "cow_compression_ratio_memavail": cow_ratio_memavail,
                "avg_pss_mib_per_vm": round(total_pss_mib / fanout, 2),
                "avg_private_dirty_mib_per_vm": round(total_priv_dirty_mib / fanout, 2),
            },
            "rollback": {
                "verified": rb_verified,
                "requested": args.rollback_n,
                "orphan_containers": orphan_pids,
                "daemon_ms": rb_daemon_sum,
                "wall_ms": rb_wall_sum,
            },
            "cold_boot_plus_warm_ms": cold_sum,
            "speedup_fork_vs_cold": speedup_vs_cold,
            "stray_vmm_after_cleanup": stray_vmm_after_a1,
        }

        # ---- A2: Elixir / BEAM Untrusted-Code Isolation Speedup ----
        print("==> [A2 1/3] Measuring cold Elixir/BEAM eval baselines (cold VM+BEAM & in-VM cold BEAM)...")
        cold_vm_beam_ms: list[float] = []
        for _ in range(args.cold_n):
            _, out, _, ms = run_cmd(
                [
                    kido_bin,
                    "run",
                    "--rm",
                    "--memory",
                    str(GUEST_MEM_MIB),
                    "--cpus",
                    str(GUEST_CPUS),
                    args.elixir_image,
                    "elixir",
                    "-e",
                    "IO.puts(Enum.sum(1..10000))",
                ],
                env=env,
            )
            if "50005000" not in out:
                raise RuntimeError(f"unexpected cold elixir output: {out!r}")
            cold_vm_beam_ms.append(ms)

        client_ex = KidoClient(kido_bin=kido_bin, home=home, use_daemon=False, default_timeout=90.0)
        beam_sb = client_ex.start(
            args.elixir_image,
            cpus=GUEST_CPUS,
            memory_mb=GUEST_MEM_MIB,
            disk_mode="ephemeral",
        )
        in_vm_cold_beam_ms: list[float] = []
        for _ in range(args.cold_n):
            er = beam_sb.exec(["elixir", "-e", "IO.puts(Enum.sum(1..10000))"], check=True)
            if "50005000" not in er.stdout:
                raise RuntimeError(f"unexpected in-VM cold elixir output: {er.stdout!r}")
            in_vm_cold_beam_ms.append(er.duration_ms)

        print("==> [A2 2/3] Starting warm BEAM OTP worker with 50,000 ETS entries and snapshotting...")
        beam_sb.exec(
            ["sh", "-c", "cat > /tmp/warm_beam.exs"],
            stdin=WARM_BEAM_EXS,
            check=True,
        )
        beam_sb.exec(
            [
                "sh",
                "-c",
                "setsid elixir --no-halt /tmp/warm_beam.exs >/tmp/warm_beam.log 2>&1 </dev/null &",
            ],
            check=True,
        )
        deadline = time.monotonic() + 30.0
        beam_ready = False
        while time.monotonic() < deadline:
            chk = beam_sb.exec(
                [
                    "sh",
                    "-c",
                    f"test -f /tmp/warm_beam.ready && printf 'Enum.sum(1..10000) + :ets.info(:preloaded, :size)\\n' | nc 127.0.0.1 {WARM_BEAM_PORT}",
                ]
            )
            if chk.ok and "OK:50055000" in chk.stdout:
                beam_ready = True
                break
            time.sleep(0.1)
        if not beam_ready:
            log = beam_sb.exec(["cat", "/tmp/warm_beam.log"]).stdout
            raise RuntimeError(f"warm BEAM worker failed to start: {log}")

        t_bsnap = time.monotonic()
        beam_sb.snapshot(snap_beam)
        beam_snap_ms = (time.monotonic() - t_bsnap) * 1000.0
        beam_sb.destroy(force=True)
        client_ex.close()

        print(f"==> [A2 3/3] Measuring N={args.beam_n} warm BEAM Kido Fork + untrusted eval + destroy cycles...")
        kidod_proc, sock_path = start_kido_d(kidod_bin, home, vmm_bin, pool_size=8, shapes="2", max_ram_mib=1024)
        with DaemonClient(sock_path) as dc:
            dc.prewarm(source=snap_beam)
        wait_warm_slots(sock_path, GUEST_CPUS, 8, timeout=30.0)

        beam_fork_ms: list[float] = []
        beam_eval_ms: list[float] = []
        beam_fork_eval_ms: list[float] = []
        beam_total_ms: list[float] = []
        beam_isolation_ok = True

        with DaemonClient(sock_path) as dc:
            # 1 warmup
            wait_warm_slots(sock_path, GUEST_CPUS, 1, timeout=15.0)
            wfr = dc.fork(snap_beam, rm=True, disk_mode="ephemeral")
            run_cmd([kido_bin, "rm", "-f", wfr.id], env=env)

            for i in range(args.beam_n):
                wait_warm_slots(sock_path, GUEST_CPUS, 1, timeout=15.0)
                t0 = time.monotonic()
                fr = dc.fork(snap_beam, rm=True, disk_mode="ephemeral")
                t_fork = (time.monotonic() - t0) * 1000.0

                expr = (
                    "(:ets.insert(:preloaded, {:poison, 999}); Enum.sum(1..10000) + :ets.info(:preloaded, :size))"
                    if i == 0
                    else "Enum.sum(1..10000) + :ets.info(:preloaded, :size)"
                )
                want = "OK:50055001" if i == 0 else "OK:50055000"
                t_e0 = time.monotonic()
                _, eout, _, _ = run_cmd(
                    [
                        kido_bin,
                        "exec",
                        "--",
                        fr.id,
                        "sh",
                        "-c",
                        f"printf '%s\\n' \"{expr}\" | nc 127.0.0.1 {WARM_BEAM_PORT}",
                    ],
                    env=env,
                )
                t_eval = (time.monotonic() - t_e0) * 1000.0
                if want not in eout:
                    beam_isolation_ok = False
                    raise RuntimeError(f"beam iter {i}: expected {want!r}, got {eout!r}")

                t_fork_eval = (time.monotonic() - t0) * 1000.0
                run_cmd([kido_bin, "rm", "-f", fr.id], env=env)
                t_total = (time.monotonic() - t0) * 1000.0

                beam_fork_ms.append(t_fork)
                beam_eval_ms.append(t_eval)
                beam_fork_eval_ms.append(t_fork_eval)
                beam_total_ms.append(t_total)

        cold_vm_sum = summarize(cold_vm_beam_ms)
        in_vm_cold_sum = summarize(in_vm_cold_beam_ms)
        bfork_sum = summarize(beam_fork_ms)
        beval_sum = summarize(beam_eval_ms)
        bfe_sum = summarize(beam_fork_eval_ms)
        btot_sum = summarize(beam_total_ms)

        speedup_vs_cold_vm = round(cold_vm_sum["p50"] / bfe_sum["p50"], 1) if bfe_sum["p50"] > 0 else 0.0
        speedup_vs_cold_vm_tot = round(cold_vm_sum["p50"] / btot_sum["p50"], 1) if btot_sum["p50"] > 0 else 0.0
        speedup_vs_in_vm_beam = round(in_vm_cold_sum["p50"] / bfe_sum["p50"], 1) if bfe_sum["p50"] > 0 else 0.0

        print(
            f"    Elixir/BEAM: cold VM+BEAM p50={cold_vm_sum['p50']} ms | in-VM cold BEAM p50={in_vm_cold_sum['p50']} ms | "
            f"Kido Fork+Eval p50={bfe_sum['p50']} ms (fork={bfork_sum['p50']}, eval={beval_sum['p50']}, total+rm={btot_sum['p50']}) -> "
            f"{speedup_vs_cold_vm}x vs cold VM+BEAM, {speedup_vs_in_vm_beam}x vs cold BEAM (isolation={beam_isolation_ok})"
        )

        result["a2_elixir_beam"] = {
            "ets_preloaded_entries": 50000,
            "snapshot_create_ms": round(beam_snap_ms, 2),
            "cold_vm_plus_beam_ms": cold_vm_sum,
            "in_vm_cold_beam_ms": in_vm_cold_sum,
            "warm_fork_ms": bfork_sum,
            "warm_eval_ms": beval_sum,
            "warm_fork_plus_eval_ms": bfe_sum,
            "warm_fork_eval_destroy_ms": btot_sum,
            "speedup_fork_eval_vs_cold_vm": speedup_vs_cold_vm,
            "speedup_total_vs_cold_vm": speedup_vs_cold_vm_tot,
            "speedup_fork_eval_vs_cold_beam": speedup_vs_in_vm_beam,
            "tenant_isolation_verified": beam_isolation_ok,
        }
    finally:
        stop_kido_d(kidod_proc, sock_path)
        cleanup_all_containers(kido_bin, home, vmm_bin)
        for sn in (snap_py, snap_beam):
            run_cmd([kido_bin, "snapshot", "rm", sn], env=env, check=False)
        time.sleep(0.2)
        result["final_stray_vmm_pids"] = count_live_vmm_pids()

    return result


def build_docker_bench_image() -> str:
    _, ver, _, _ = run_cmd(["docker", "version", "--format", "{{.Server.Version}}"])
    tmpdir = tempfile.mkdtemp(prefix="kido-docker-bench-")
    try:
        (pathlib.Path(tmpdir) / "bench_worker.py").write_text(DOCKER_WORKER_CODE + "\n", encoding="utf-8")
        (pathlib.Path(tmpdir) / "Dockerfile").write_text(
            "FROM alpine:3.21\n"
            "RUN apk add --no-cache python3 >/dev/null\n"
            "COPY bench_worker.py /bench_worker.py\n",
            encoding="utf-8",
        )
        run_cmd(["docker", "build", "-q", "-t", DOCKER_BENCH_IMG, tmpdir], timeout=180.0)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    return ver.strip()


def run_suite_macos(args: argparse.Namespace) -> dict[str, Any]:
    kido_bin = args.kido
    vmm_bin = args.vmm
    home = args.home
    os.environ["KIDO_BACKEND"] = "vz"
    if vmm_bin:
        os.environ["KIDO_VMM"] = vmm_bin
    env = kido_env(home, vmm_bin, backend="vz")

    os.makedirs(home, mode=0o700, exist_ok=True)
    os.chmod(home, 0o700)
    cleanup_all_containers(kido_bin, home, vmm_bin, backend="vz")

    snap_py = "bench-mac-warm-py-64m"
    client: KidoClient | None = None
    try:
        print("==> [B 1/5] Preparing local zero-network Docker benchmark image (kido-bench-py:local)...")
        docker_ver = build_docker_bench_image()

        # Warm Docker image once unmeasured
        _, d_warm_out, _, _ = run_cmd(["docker", "run", "--rm", DOCKER_BENCH_IMG, "python3", "/bench_worker.py", "warmup"])
        docker_ref = json.loads(d_warm_out.strip().splitlines()[-1])
        expected_sha = docker_ref["full_sha"]
        expected_probe = docker_ref["probe_sha"]

        print(f"==> [B 2/5] Docker Desktop {docker_ver}: N={args.docker_n} single + {args.mac_fanout}-parallel 64 MiB warm-init...")
        docker_single_ms: list[float] = []
        for i in range(args.docker_n):
            _, out, _, ms = run_cmd(
                ["docker", "run", "--rm", DOCKER_BENCH_IMG, "python3", "/bench_worker.py", f"ds-{i}"],
            )
            row = json.loads(out.strip().splitlines()[-1])
            if row["full_sha"] != expected_sha or not row["isolated_ok"]:
                raise RuntimeError(f"docker single checksum mismatch: {row}")
            docker_single_ms.append(ms)

        def _docker_one(idx: int) -> dict[str, Any]:
            _, out, _, ms = run_cmd(
                ["docker", "run", "--rm", DOCKER_BENCH_IMG, "python3", "/bench_worker.py", f"dp-{idx:02d}"],
            )
            row = json.loads(out.strip().splitlines()[-1])
            row["wall_ms"] = round(ms, 2)
            return row

        t_dp0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=args.mac_fanout) as pool:
            docker_par_rows = list(pool.map(_docker_one, range(args.mac_fanout)))
        docker_par_wall_ms = (time.monotonic() - t_dp0) * 1000.0
        docker_par_ok = sum(1 for r in docker_par_rows if r["full_sha"] == expected_sha and r["isolated_ok"])

        docker_single_sum = summarize(docker_single_ms)
        print(
            f"    Docker Desktop {docker_ver}: single p50={docker_single_sum['p50']} ms "
            f"(min={docker_single_sum['min']}, p95={docker_single_sum['p95']}), "
            f"{args.mac_fanout}-parallel wall={docker_par_wall_ms:.1f} ms ({docker_par_wall_ms / args.mac_fanout:.1f} ms/branch, {docker_par_ok}/{args.mac_fanout} ok)"
        )

        run_cmd([kido_bin, "snapshot", "rm", snap_py], env=env, check=False)

        client = KidoClient(kido_bin=kido_bin, home=home, use_daemon=False, default_timeout=120.0)
        print(f"==> [B 3/5] Kido macOS VZ cold boot + 64 MiB warm-up baseline (N={args.mac_cold_n})...")
        cold_mac_ms: list[float] = []
        for _ in range(args.mac_cold_n):
            csb, cinfo, cms = boot_warm_python_vm(client, args.alpine_image)
            if cinfo["full_sha"] != expected_sha:
                raise RuntimeError("Kido vs Docker dataset SHA-256 mismatch!")
            cold_mac_ms.append(cms)
            csb.destroy(force=True)
        cold_mac_sum = summarize(cold_mac_ms)
        print(f"    Cold kido run + 64 MiB warm-up (N={args.mac_cold_n}): p50={cold_mac_sum['p50']} ms")

        print("==> [B 4/5] Creating warm 64 MiB snapshot on macOS VZ and running N=5 single + 16-parallel forks...")
        base_sb, base_info, _ = boot_warm_python_vm(client, args.alpine_image)
        if base_info["full_sha"] != expected_sha:
            raise RuntimeError("base VM dataset SHA mismatch")
        t_snap = time.monotonic()
        base_sb.snapshot(snap_py)
        snap_ms = (time.monotonic() - t_snap) * 1000.0
        base_sb.destroy(force=True)

        # Single fork + query (N=5)
        mac_fork_ms: list[float] = []
        mac_fork_query_ms: list[float] = []
        for i in range(args.mac_single_n):
            t0 = time.monotonic()
            _, fid_out, _, fms = run_cmd([kido_bin, "fork", "--rm", snap_py], env=env)
            fid = fid_out.strip().splitlines()[-1].strip()
            _, qout, _, _ = run_cmd([kido_bin, "exec", "--", fid, "python3", "/tmp/query_warm.py", f"ms-{i}"], env=env)
            fq_ms = (time.monotonic() - t0) * 1000.0
            row = json.loads(qout.strip().splitlines()[-1])
            if row["full_sha"] != expected_sha or not row["probe_ok"] or not row["isolated_ok"]:
                raise RuntimeError(f"macOS single fork verify mismatch: {row}")
            mac_fork_ms.append(fms)
            mac_fork_query_ms.append(fq_ms)
            run_cmd([kido_bin, "rm", "-f", fid], env=env)

        mac_fork_sum = summarize(mac_fork_ms)
        mac_fq_sum = summarize(mac_fork_query_ms)
        print(
            f"    Kido VZ single fork (N={args.mac_single_n}): fork p50={mac_fork_sum['p50']} ms, "
            f"fork+query p50={mac_fq_sum['p50']} ms"
        )

        # 16-parallel live forks via `kido fork --count 16 --rm --json`
        t_f16 = time.monotonic()
        _, f16_out, _, fork16_wall_ms = run_cmd(
            [kido_bin, "fork", "--count", str(args.mac_fanout), "--rm", "--json", snap_py],
            env=env,
            timeout=180.0,
        )
        forked16 = json.loads(f16_out)
        ids16 = [item["id"] for item in forked16]

        def _query16(pair: tuple[int, str]) -> dict[str, Any]:
            idx, cid = pair
            _, qout, _, qms = run_cmd(
                [kido_bin, "exec", "--", cid, "python3", "/tmp/query_warm.py", f"mp-{idx:02d}"],
                env=env,
                timeout=60.0,
            )
            row = json.loads(qout.strip().splitlines()[-1])
            row["exec_ms"] = round(qms, 2)
            return row

        t_q16 = time.monotonic()
        with ThreadPoolExecutor(max_workers=args.mac_fanout) as pool:
            rows16 = list(pool.map(_query16, enumerate(ids16)))
        query16_wall_ms = (time.monotonic() - t_q16) * 1000.0
        total16_wall_ms = (time.monotonic() - t_f16) * 1000.0

        with ThreadPoolExecutor(max_workers=args.mac_fanout) as pool:
            list(pool.map(lambda cid: run_cmd([kido_bin, "rm", "-f", cid], env=env), ids16))

        mac16_ok = sum(
            1
            for r in rows16
            if r["alive"]
            and r["full_sha"] == expected_sha
            and r["probe_sha"] == expected_probe
            and r["probe_ok"]
            and r["isolated_ok"]
        )
        mac16_urandom = len({r["urandom_hex"] for r in rows16})
        print(
            f"    Kido VZ {args.mac_fanout}-parallel: fork16={fork16_wall_ms:.1f} ms, "
            f"query16={query16_wall_ms:.1f} ms, total={total16_wall_ms:.1f} ms "
            f"({total16_wall_ms / args.mac_fanout:.1f} ms/branch, {mac16_ok}/{args.mac_fanout} ok, "
            f"{mac16_urandom}/{args.mac_fanout} unique urandom)"
        )

        # Atomic rollback on macOS VZ (N=5)
        print(f"==> [B 5/5] Running {args.mac_rollback_n} atomic kido rollback iterations on macOS VZ...")
        rb_sb = client.fork(snap_py, name="rb-mac", rm=False)
        mac_rb_ms: list[float] = []
        mac_rb_ok = 0
        try:
            for i in range(args.mac_rollback_n):
                rb_sb.exec(
                    [
                        "sh",
                        "-c",
                        f"echo mut-{i} > /tmp/mutated.txt && rm -f /tmp/warm_state.bin && kill -9 $(cat /tmp/warm_py.pid)",
                    ],
                    check=True,
                )
                rb_res = rb_sb.rollback(snap_py)
                mac_rb_ms.append(rb_res.duration_ms)
                q = json.loads(
                    client.exec("rb-mac", ["python3", "/tmp/query_warm.py", f"mrb-{i}"], check=True)
                    .stdout.strip()
                    .splitlines()[-1]
                )
                if rb_res.name == "rb-mac" and q["alive"] and q["full_sha"] == expected_sha and q["state_ok"] and not q["mutated_present"]:
                    mac_rb_ok += 1
                else:
                    raise RuntimeError(f"macOS rollback verify failed: {rb_res} {q}")
        finally:
            rb_sb.destroy(force=True)
        mac_rb_sum = summarize(mac_rb_ms)
        print(f"    Kido VZ atomic rollback ({mac_rb_ok}/{args.mac_rollback_n}): p50={mac_rb_sum['p50']} ms (min={mac_rb_sum['min']}, p95={mac_rb_sum['p95']})")

        return {
            "suite": "macos",
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "host": {
                "platform": platform.platform(),
                "machine": platform.machine(),
                "cpus": os.cpu_count(),
                "docker_version": docker_ver,
            },
            "workload": {
                "dataset_mib": DATASET_MIB,
                "dataset_sha256": expected_sha,
                "guest_memory_mib": GUEST_MEM_MIB,
                "guest_cpus": GUEST_CPUS,
                "fanout": args.mac_fanout,
            },
            "docker_desktop": {
                "version": docker_ver,
                "single_ms": docker_single_sum,
                "parallel_wall_ms": round(docker_par_wall_ms, 2),
                "parallel_ms_per_branch": round(docker_par_wall_ms / args.mac_fanout, 2),
                "parallel_verified": docker_par_ok,
            },
            "kido_macos_vz": {
                "cold_boot_plus_warm_ms": cold_mac_sum,
                "snapshot_create_ms": round(snap_ms, 2),
                "single_fork_ms": mac_fork_sum,
                "single_fork_plus_query_ms": mac_fq_sum,
                "parallel_fork_wall_ms": round(fork16_wall_ms, 2),
                "parallel_query_wall_ms": round(query16_wall_ms, 2),
                "parallel_total_wall_ms": round(total16_wall_ms, 2),
                "parallel_ms_per_branch": round(total16_wall_ms / args.mac_fanout, 2),
                "parallel_verified": mac16_ok,
                "parallel_unique_urandom": mac16_urandom,
                "rollback_verified": mac_rb_ok,
                "rollback_ms": mac_rb_sum,
                "speedup_single_vs_cold_kido": round(cold_mac_sum["p50"] / mac_fq_sum["p50"], 2) if mac_fq_sum["p50"] > 0 else 0.0,
                "speedup_parallel_vs_docker": round(docker_par_wall_ms / total16_wall_ms, 2) if total16_wall_ms > 0 else 0.0,
            },
            "live_gpu_cow_fork_capability": {
                "kido_capability": "supported (Metal/Vulkan live GPU checkpoint)",
                "docker_capability": "unsupported (no live process/GPU memory fork; shared host kernel)",
            },
        }
    finally:
        if client is not None:
            client.close()
        cleanup_all_containers(kido_bin, home, vmm_bin, backend="vz")
        run_cmd([kido_bin, "snapshot", "rm", snap_py], env=env, check=False)
        if not args.keep_docker_image:
            run_cmd(["docker", "rmi", "-f", DOCKER_BENCH_IMG], check=False)


def run_suite_macos_hvf(args: argparse.Namespace) -> dict[str, Any]:
    raise_nofile()
    kido_bin = args.kido
    kidod_bin = args.kido_d
    vmm_bin = args.vmm
    home = args.home
    os.environ["KIDO_BACKEND"] = "hvf"
    if vmm_bin:
        os.environ["KIDO_VMM_HVF"] = vmm_bin
    env = kido_env(home, vmm_bin, backend="hvf", vmm_env_var="KIDO_VMM_HVF")

    os.makedirs(home, mode=0o700, exist_ok=True)
    os.chmod(home, 0o700)
    cleanup_all_containers(kido_bin, home, vmm_bin, backend="hvf", vmm_env_var="KIDO_VMM_HVF")

    snap_py = "bench-hvf-warm-py-64m"
    snap_beam = "bench-hvf-warm-beam"
    kidod_proc: subprocess.Popen[str] | None = None
    sock_path: str | None = None
    client_nod: KidoClient | None = None

    try:
        for sn in (snap_py, snap_beam):
            run_cmd([kido_bin, "snapshot", "rm", sn], env=env, check=False)

        print("==> [C 1/9] Preparing local zero-network Docker benchmark image (kido-bench-py:local)...")
        docker_ver = build_docker_bench_image()
        _, d_warm_out, _, _ = run_cmd(
            ["docker", "run", "--rm", DOCKER_BENCH_IMG, "python3", "/bench_worker.py", "warmup"]
        )
        docker_ref = json.loads(d_warm_out.strip().splitlines()[-1])
        expected_sha = docker_ref["full_sha"]
        expected_probe = docker_ref["probe_sha"]

        print(
            f"==> [C 2/9] Docker Desktop {docker_ver}: N={args.docker_n} single + "
            f"{args.mac_fanout}-parallel 64 MiB warm-init..."
        )
        docker_single_ms: list[float] = []
        for i in range(args.docker_n):
            _, out, _, ms = run_cmd(
                ["docker", "run", "--rm", DOCKER_BENCH_IMG, "python3", "/bench_worker.py", f"ds-{i}"],
            )
            row = json.loads(out.strip().splitlines()[-1])
            if row["full_sha"] != expected_sha or not row["isolated_ok"]:
                raise RuntimeError(f"docker single checksum mismatch: {row}")
            docker_single_ms.append(ms)

        def _docker_one(idx: int) -> dict[str, Any]:
            _, out, _, ms = run_cmd(
                ["docker", "run", "--rm", DOCKER_BENCH_IMG, "python3", "/bench_worker.py", f"dp-{idx:02d}"],
            )
            row = json.loads(out.strip().splitlines()[-1])
            row["wall_ms"] = round(ms, 2)
            return row

        t_dp0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=args.mac_fanout) as pool:
            docker_par_rows = list(pool.map(_docker_one, range(args.mac_fanout)))
        docker_par_wall_ms = (time.monotonic() - t_dp0) * 1000.0
        docker_par_ok = sum(1 for r in docker_par_rows if r["full_sha"] == expected_sha and r["isolated_ok"])
        docker_single_sum = summarize(docker_single_ms)
        print(
            f"    Docker Desktop {docker_ver}: single p50={docker_single_sum['p50']} ms "
            f"(min={docker_single_sum['min']}, p95={docker_single_sum['p95']}), "
            f"{args.mac_fanout}-parallel wall={docker_par_wall_ms:.1f} ms "
            f"({docker_par_wall_ms / args.mac_fanout:.1f} ms/branch, {docker_par_ok}/{args.mac_fanout} ok)"
        )

        client_nod = KidoClient(kido_bin=kido_bin, home=home, use_daemon=False, default_timeout=90.0)
        print(f"==> [C 3/9] Kido macOS HVF cold boot + 64 MiB warm-up baseline (N={args.mac_cold_n})...")
        cold_hvf_ms: list[float] = []
        for _ in range(args.mac_cold_n):
            csb, cinfo, cms = boot_warm_python_vm(client_nod, args.alpine_image)
            if cinfo["full_sha"] != expected_sha:
                raise RuntimeError("Kido HVF vs Docker dataset SHA-256 mismatch!")
            cold_hvf_ms.append(cms)
            csb.destroy(force=True)
        cold_hvf_sum = summarize(cold_hvf_ms)
        print(f"    Cold HVF boot + 64 MiB warm-up (N={args.mac_cold_n}): p50={cold_hvf_sum['p50']} ms")

        print("==> [C 4/9] Booting 512 MiB HVF VM with 64 MiB resident Python daemon and snapshotting...")
        base_sb, base_info, _ = boot_warm_python_vm(client_nod, args.alpine_image)
        if base_info["full_sha"] != expected_sha:
            raise RuntimeError("base HVF VM dataset SHA mismatch")
        t_snap = time.monotonic()
        base_sb.snapshot(snap_py)
        snap_ms = (time.monotonic() - t_snap) * 1000.0
        base_sb.destroy(force=True)
        print(f"    Snapshot {snap_py} created in {snap_ms:.1f} ms (base rss={base_info['rss_kib']} KiB)")

        pool_size = 16
        print(
            f"==> [C 5/9] Starting kido-d (--pool-size {pool_size} --shapes 2) and measuring "
            f"N={args.single_n} single forks + N={args.docker_n} fork+query..."
        )
        kidod_proc, sock_path = start_kido_d(
            kidod_bin,
            home,
            vmm_bin,
            pool_size=pool_size,
            shapes="2",
            max_ram_mib=1024,
            backend="hvf",
            vmm_env_var="KIDO_VMM_HVF",
        )
        with DaemonClient(sock_path) as dc:
            dc.prewarm(source=snap_py)
        wait_warm_slots(sock_path, GUEST_CPUS, pool_size, timeout=30.0)

        single_daemon_ms: list[float] = []
        single_wall_ms: list[float] = []
        single_fq_ms: list[float] = []
        with DaemonClient(sock_path) as dc:
            for _ in range(2):
                wait_warm_slots(sock_path, GUEST_CPUS, 1, timeout=15.0)
                fr = dc.fork(snap_py, rm=True, disk_mode="ephemeral")
                run_cmd([kido_bin, "rm", "-f", fr.id], env=env)

            for _ in range(args.single_n):
                wait_warm_slots(sock_path, GUEST_CPUS, 1, timeout=15.0)
                t0 = time.monotonic()
                fr = dc.fork(snap_py, rm=True, disk_mode="ephemeral")
                wall = (time.monotonic() - t0) * 1000.0
                single_wall_ms.append(wall)
                single_daemon_ms.append(fr.fork_duration_ns / 1_000_000.0)
                run_cmd([kido_bin, "rm", "-f", fr.id], env=env)

            for i in range(args.docker_n):
                wait_warm_slots(sock_path, GUEST_CPUS, 1, timeout=15.0)
                t0 = time.monotonic()
                fr = dc.fork(snap_py, rm=True, disk_mode="ephemeral")
                _, qout, _, _ = run_cmd(
                    [kido_bin, "exec", "--", fr.id, "python3", "/tmp/query_warm.py", f"hs-{i}"],
                    env=env,
                )
                fq_ms = (time.monotonic() - t0) * 1000.0
                row = json.loads(qout.strip().splitlines()[-1])
                if row["full_sha"] != expected_sha or not row["probe_ok"] or not row["isolated_ok"]:
                    raise RuntimeError(f"HVF single fork+query mismatch: {row}")
                single_fq_ms.append(fq_ms)
                run_cmd([kido_bin, "rm", "-f", fr.id], env=env)

        single_daemon_sum = summarize(single_daemon_ms)
        single_wall_sum = summarize(single_wall_ms)
        single_fq_sum = summarize(single_fq_ms)
        print(
            f"    HVF single warm fork (N={args.single_n}): daemon p50={single_daemon_sum['p50']} ms "
            f"(min={single_daemon_sum['min']}, p95={single_daemon_sum['p95']}, p99={single_daemon_sum['p99']}), "
            f"wall p50={single_wall_sum['p50']} ms | fork+query (N={args.docker_n}): p50={single_fq_sum['p50']} ms"
        )

        # ---- 16-parallel head-to-head vs Docker Desktop 16-parallel ----
        fanout16 = args.mac_fanout
        print(f"==> [C 6/9] Kido HVF {fanout16}-parallel head-to-head vs Docker Desktop...")
        wait_warm_slots(sock_path, GUEST_CPUS, min(fanout16, pool_size), timeout=30.0)

        def _fork_one(idx: int) -> dict[str, Any]:
            t0 = time.monotonic()
            with DaemonClient(sock_path) as dc:
                fr = dc.fork(snap_py, rm=True, disk_mode="ephemeral", timeout=60.0)
            return {
                "idx": idx,
                "id": fr.id,
                "pid": fr.pid,
                "daemon_ms": fr.fork_duration_ns / 1_000_000.0,
                "wall_ms": (time.monotonic() - t0) * 1000.0,
            }

        def _verify_one(prefix: str, item: dict[str, Any]) -> dict[str, Any]:
            branch_tag = f"{prefix}-{item['idx']:02d}"
            _, stdout, _, exec_ms = run_cmd(
                [kido_bin, "exec", "--", item["id"], "python3", "/tmp/query_warm.py", branch_tag],
                env=env,
                timeout=60.0,
            )
            data = json.loads(stdout.strip().splitlines()[-1])
            data["exec_ms"] = round(exec_ms, 2)
            return data

        t_f16 = time.monotonic()
        with ThreadPoolExecutor(max_workers=fanout16) as pool:
            forked16 = list(pool.map(_fork_one, range(fanout16)))
        fork16_wall_ms = (time.monotonic() - t_f16) * 1000.0

        t_q16 = time.monotonic()
        with ThreadPoolExecutor(max_workers=fanout16) as pool:
            rows16 = list(pool.map(lambda it: _verify_one("hp16", it), forked16))
        query16_wall_ms = (time.monotonic() - t_q16) * 1000.0
        total16_wall_ms = (time.monotonic() - t_f16) * 1000.0

        with ThreadPoolExecutor(max_workers=fanout16) as pool:
            list(pool.map(lambda v: run_cmd([kido_bin, "rm", "-f", v["id"]], env=env), forked16))

        hvf16_ok = sum(
            1
            for r in rows16
            if r["alive"]
            and r["full_sha"] == expected_sha
            and r["probe_sha"] == expected_probe
            and r["probe_ok"]
            and r["rss_kib"] >= 64000
            and r["isolated_ok"]
            and r["state_ok"]
        )
        hvf16_urandom = len({r["urandom_hex"] for r in rows16})
        print(
            f"    HVF {fanout16}-parallel: fork={fork16_wall_ms:.1f} ms ({fork16_wall_ms / fanout16:.2f} ms/VM), "
            f"query={query16_wall_ms:.1f} ms, total={total16_wall_ms:.1f} ms ({total16_wall_ms / fanout16:.2f} ms/branch, "
            f"{hvf16_ok}/{fanout16} ok, {hvf16_urandom}/{fanout16} unique urandom)"
        )

        # ---- 1-to-64 Concurrent 512 MiB Linux MicroVMs + XNU CoW RAM Accounting ----
        fanout64 = args.fanout
        print(
            f"==> [C 7/9] 1-to-{fanout64} LIVE concurrent HVF microVMs "
            f"({fanout64} x {GUEST_MEM_MIB} MiB = {fanout64 * GUEST_MEM_MIB / 1024:.1f} GiB logical RAM)..."
        )
        wait_warm_slots(sock_path, GUEST_CPUS, pool_size, timeout=30.0)
        time.sleep(0.3)
        vm_stat_before = read_macos_vm_stat_mib()

        t_f64 = time.monotonic()
        with ThreadPoolExecutor(max_workers=16) as pool:
            forked64 = list(pool.map(_fork_one, range(fanout64)))
        fork64_wall_ms = (time.monotonic() - t_f64) * 1000.0
        print(
            f"    All {len(forked64)}/{fanout64} HVF microVMs LIVE in {fork64_wall_ms:.1f} ms "
            f"({fork64_wall_ms / fanout64:.2f} ms/VM amortized)"
        )

        t_q64 = time.monotonic()
        with ThreadPoolExecutor(max_workers=16) as pool:
            rows64 = list(pool.map(lambda it: _verify_one("hp64", it), forked64))
        exec64_wall_ms = (time.monotonic() - t_q64) * 1000.0

        vm_stat_during = read_macos_vm_stat_mib()
        vmm_pids64 = [v["pid"] for v in forked64]
        ram_bin_path = os.path.join(home, "snapshots", snap_py, "ram.bin")
        mac_mem = read_macos_memory(vmm_pids64, ram_bin_path)

        alive64_ok = sum(
            1
            for r in rows64
            if r["alive"]
            and r["full_sha"] == expected_sha
            and r["probe_sha"] == expected_probe
            and r["probe_ok"]
            and r["rss_kib"] >= 64000
            and r["state_ok"]
        )
        unique64_urandom = len({r["urandom_hex"] for r in rows64})
        isolated64_ok = sum(1 for r in rows64 if r["isolated_ok"])

        logical_guest_mib = fanout64 * GUEST_MEM_MIB
        mtot = mac_mem["total_mib"]
        phys_fp_mib = mtot["phys_footprint"]
        dedup_fp_mib = mtot["dedup_footprint"]
        rss_mib = mtot["rss"]
        shared_ram_mib = mtot["shared_ram_file"]
        phys_plus_shared_mib = mtot["phys_plus_shared_ram"]
        cow_ratio_phys = round(logical_guest_mib / phys_fp_mib, 2) if phys_fp_mib > 0 else 0.0
        cow_ratio_with_cache = (
            round(logical_guest_mib / phys_plus_shared_mib, 2) if phys_plus_shared_mib > 0 else 0.0
        )
        cow_ratio_dedup = round(logical_guest_mib / dedup_fp_mib, 2) if dedup_fp_mib > 0 else 0.0
        cow_ratio_rss = round(logical_guest_mib / rss_mib, 2) if rss_mib > 0 else 0.0
        vm_stat_avail_delta = round(vm_stat_before["available_mib"] - vm_stat_during["available_mib"], 2)

        print(
            f"    Verified {alive64_ok}/{fanout64} live warm daemons, {unique64_urandom}/{fanout64} unique urandom, "
            f"{isolated64_ok}/{fanout64} isolated writes (exec-all wall={exec64_wall_ms:.1f} ms)"
        )
        print(
            f"    HOST MEMORY ({mac_mem['alive_pids']}/{fanout64} live kido-vmm-hvf PIDs): "
            f"logical={logical_guest_mib} MiB | sum(phys_footprint)={phys_fp_mib} MiB ({cow_ratio_phys}x CoW) | "
            f"phys+shared_ram({shared_ram_mib} MiB)={phys_plus_shared_mib} MiB ({cow_ratio_with_cache}x) | "
            f"dedup_footprint={dedup_fp_mib} MiB ({cow_ratio_dedup}x) | sum(rss)={rss_mib} MiB ({cow_ratio_rss}x)"
        )

        t_rm64 = time.monotonic()
        with ThreadPoolExecutor(max_workers=16) as pool:
            list(pool.map(lambda v: run_cmd([kido_bin, "rm", "-f", v["id"]], env=env), forked64))
        destroy64_ms = (time.monotonic() - t_rm64) * 1000.0
        print(f"    Destroyed all {fanout64} HVF VMs in {destroy64_ms:.1f} ms")

        # ---- 10 Consecutive Atomic Rollbacks via kido-d ----
        print(f"==> [C 8/9] Running {args.rollback_n} consecutive atomic kido rollback iterations via kido-d...")
        client_d = KidoClient(
            kido_bin=kido_bin,
            home=home,
            socket_path=sock_path,
            use_daemon=True,
            default_timeout=60.0,
        )
        rb_sb = client_d.fork(snap_py, name="rb-hvf", rm=False, disk_mode="ephemeral")
        rb_daemon_ms: list[float] = []
        rb_wall_ms: list[float] = []
        rb_verified = 0
        try:
            for i in range(args.rollback_n):
                rb_sb.exec(
                    [
                        "sh",
                        "-c",
                        f"echo mutated-{i} > /tmp/mutated.txt && rm -f /tmp/warm_state.bin && kill -9 $(cat /tmp/warm_py.pid)",
                    ],
                    check=True,
                )
                chk = rb_sb.exec(
                    ["sh", "-c", "test -f /tmp/mutated.txt && ! kill -0 $(cat /tmp/warm_py.pid) 2>/dev/null"],
                )
                if not chk.ok:
                    raise RuntimeError(f"rollback iter {i}: mutation/kill verification failed")
                wait_warm_slots(sock_path, GUEST_CPUS, 1, timeout=15.0)
                t0 = time.monotonic()
                rb_res = rb_sb.rollback(snap_py, disk_mode="ephemeral")
                rb_wall_ms.append((time.monotonic() - t0) * 1000.0)
                rb_daemon_ms.append(rb_res.duration_ms)

                q_res = client_d.exec("rb-hvf", ["python3", "/tmp/query_warm.py", f"hrb-{i}"], check=True)
                q = json.loads(q_res.stdout.strip().splitlines()[-1])
                if (
                    rb_res.name == "rb-hvf"
                    and q["alive"]
                    and q["full_sha"] == expected_sha
                    and q["probe_ok"]
                    and q["state_ok"]
                    and not q["mutated_present"]
                ):
                    rb_verified += 1
                else:
                    raise RuntimeError(f"HVF rollback iter {i} mismatch: rb={rb_res} q={q}")
        finally:
            rb_sb.destroy(force=True)
            client_d.close()

        _, ps_out, _, _ = run_cmd([kido_bin, "ps", "-aq"], env=env)
        orphan_ctrs = len([x for x in ps_out.splitlines() if x.strip()])
        rb_daemon_sum = summarize(rb_daemon_ms)
        rb_wall_sum = summarize(rb_wall_ms)
        print(
            f"    HVF atomic rollback ({rb_verified}/{args.rollback_n} verified, orphans={orphan_ctrs}): "
            f"daemon p50={rb_daemon_sum['p50']} ms (min={rb_daemon_sum['min']}, p95={rb_daemon_sum['p95']}), "
            f"wall p50={rb_wall_sum['p50']} ms"
        )

        stop_kido_d(kidod_proc, sock_path)
        kidod_proc = None

        # ---- Elixir / BEAM Untrusted-Code Isolation ----
        print("==> [C 9/9] Elixir/BEAM warm OTP worker (50,000 ETS entries) on macOS HVF...")
        cold_vm_beam_ms: list[float] = []
        for _ in range(args.mac_cold_n):
            _, out, _, ms = run_cmd(
                [
                    kido_bin,
                    "run",
                    "--rm",
                    "--memory",
                    str(GUEST_MEM_MIB),
                    "--cpus",
                    str(GUEST_CPUS),
                    args.elixir_image,
                    "elixir",
                    "-e",
                    "IO.puts(Enum.sum(1..10000))",
                ],
                env=env,
            )
            if "50005000" not in out:
                raise RuntimeError(f"unexpected cold elixir output: {out!r}")
            cold_vm_beam_ms.append(ms)

        beam_sb = client_nod.start(
            args.elixir_image,
            cpus=GUEST_CPUS,
            memory_mb=GUEST_MEM_MIB,
            disk_mode="ephemeral",
        )
        in_vm_cold_beam_ms: list[float] = []
        for _ in range(args.mac_cold_n):
            er = beam_sb.exec(["elixir", "-e", "IO.puts(Enum.sum(1..10000))"], check=True)
            if "50005000" not in er.stdout:
                raise RuntimeError(f"unexpected in-VM cold elixir output: {er.stdout!r}")
            in_vm_cold_beam_ms.append(er.duration_ms)

        beam_sb.exec(["sh", "-c", "cat > /tmp/warm_beam.exs"], stdin=WARM_BEAM_EXS, check=True)
        beam_sb.exec(
            ["sh", "-c", "setsid elixir --no-halt /tmp/warm_beam.exs >/tmp/warm_beam.log 2>&1 </dev/null &"],
            check=True,
        )
        deadline = time.monotonic() + 30.0
        beam_ready = False
        while time.monotonic() < deadline:
            chk = beam_sb.exec(
                [
                    "sh",
                    "-c",
                    f"test -f /tmp/warm_beam.ready && printf 'Enum.sum(1..10000) + :ets.info(:preloaded, :size)\\n' | nc 127.0.0.1 {WARM_BEAM_PORT}",
                ]
            )
            if chk.ok and "OK:50055000" in chk.stdout:
                beam_ready = True
                break
            time.sleep(0.1)
        if not beam_ready:
            log = beam_sb.exec(["cat", "/tmp/warm_beam.log"]).stdout
            raise RuntimeError(f"warm BEAM worker failed to start on HVF: {log}")

        t_bsnap = time.monotonic()
        beam_sb.snapshot(snap_beam)
        beam_snap_ms = (time.monotonic() - t_bsnap) * 1000.0
        beam_sb.destroy(force=True)

        kidod_proc, sock_path = start_kido_d(
            kidod_bin,
            home,
            vmm_bin,
            pool_size=8,
            shapes="2",
            max_ram_mib=1024,
            backend="hvf",
            vmm_env_var="KIDO_VMM_HVF",
        )
        with DaemonClient(sock_path) as dc:
            dc.prewarm(source=snap_beam)
        wait_warm_slots(sock_path, GUEST_CPUS, 8, timeout=30.0)

        beam_fork_ms: list[float] = []
        beam_eval_ms: list[float] = []
        beam_fork_eval_ms: list[float] = []
        beam_total_ms: list[float] = []
        beam_isolation_ok = True

        with DaemonClient(sock_path) as dc:
            wait_warm_slots(sock_path, GUEST_CPUS, 1, timeout=15.0)
            wfr = dc.fork(snap_beam, rm=True, disk_mode="ephemeral")
            run_cmd([kido_bin, "rm", "-f", wfr.id], env=env)

            for i in range(args.beam_n):
                wait_warm_slots(sock_path, GUEST_CPUS, 1, timeout=15.0)
                t0 = time.monotonic()
                fr = dc.fork(snap_beam, rm=True, disk_mode="ephemeral")
                t_fork = (time.monotonic() - t0) * 1000.0

                expr = (
                    "(:ets.insert(:preloaded, {:poison, 999}); Enum.sum(1..10000) + :ets.info(:preloaded, :size))"
                    if i == 0
                    else "Enum.sum(1..10000) + :ets.info(:preloaded, :size)"
                )
                want = "OK:50055001" if i == 0 else "OK:50055000"
                t_e0 = time.monotonic()
                _, eout, _, _ = run_cmd(
                    [
                        kido_bin,
                        "exec",
                        "--",
                        fr.id,
                        "sh",
                        "-c",
                        f"printf '%s\\n' \"{expr}\" | nc 127.0.0.1 {WARM_BEAM_PORT}",
                    ],
                    env=env,
                )
                t_eval = (time.monotonic() - t_e0) * 1000.0
                if want not in eout:
                    beam_isolation_ok = False
                    raise RuntimeError(f"HVF beam iter {i}: expected {want!r}, got {eout!r}")

                t_fork_eval = (time.monotonic() - t0) * 1000.0
                run_cmd([kido_bin, "rm", "-f", fr.id], env=env)
                t_total = (time.monotonic() - t0) * 1000.0

                beam_fork_ms.append(t_fork)
                beam_eval_ms.append(t_eval)
                beam_fork_eval_ms.append(t_fork_eval)
                beam_total_ms.append(t_total)

        cold_vm_sum = summarize(cold_vm_beam_ms)
        in_vm_cold_sum = summarize(in_vm_cold_beam_ms)
        bfork_sum = summarize(beam_fork_ms)
        beval_sum = summarize(beam_eval_ms)
        bfe_sum = summarize(beam_fork_eval_ms)
        btot_sum = summarize(beam_total_ms)
        speedup_beam_vs_cold_vm = round(cold_vm_sum["p50"] / bfe_sum["p50"], 1) if bfe_sum["p50"] > 0 else 0.0
        speedup_beam_vs_in_vm = round(in_vm_cold_sum["p50"] / bfe_sum["p50"], 1) if bfe_sum["p50"] > 0 else 0.0
        print(
            f"    HVF Elixir/BEAM: cold VM+BEAM p50={cold_vm_sum['p50']} ms | "
            f"in-VM cold BEAM p50={in_vm_cold_sum['p50']} ms | "
            f"Kido HVF Fork+Eval p50={bfe_sum['p50']} ms (fork={bfork_sum['p50']}, eval={beval_sum['p50']}, "
            f"total+rm={btot_sum['p50']}) -> {speedup_beam_vs_cold_vm}x vs cold VM+BEAM, "
            f"{speedup_beam_vs_in_vm}x vs cold BEAM (isolation={beam_isolation_ok})"
        )

        speedup_single_fork_vs_docker = (
            round(docker_single_sum["p50"] / single_daemon_sum["p50"], 1) if single_daemon_sum["p50"] > 0 else 0.0
        )
        speedup_single_fq_vs_docker = (
            round(docker_single_sum["p50"] / single_fq_sum["p50"], 1) if single_fq_sum["p50"] > 0 else 0.0
        )
        speedup_16_fork_vs_docker = (
            round(docker_par_wall_ms / fork16_wall_ms, 1) if fork16_wall_ms > 0 else 0.0
        )
        speedup_16_total_vs_docker = (
            round(docker_par_wall_ms / total16_wall_ms, 1) if total16_wall_ms > 0 else 0.0
        )
        speedup_fork_vs_cold = (
            round(cold_hvf_sum["p50"] / single_daemon_sum["p50"], 1) if single_daemon_sum["p50"] > 0 else 0.0
        )

        out_data: dict[str, Any] = {
            "suite": "macos-hvf",
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "host": {
                "platform": platform.platform(),
                "machine": platform.machine(),
                "cpus": os.cpu_count(),
                "mem_total_mib": read_macos_host_mem_mib(),
                "docker_version": docker_ver,
            },
            "workload": {
                "dataset_mib": DATASET_MIB,
                "dataset_sha256": expected_sha,
                "guest_memory_mib": GUEST_MEM_MIB,
                "guest_cpus": GUEST_CPUS,
                "mac_fanout": fanout16,
                "fanout": fanout64,
            },
            "docker_desktop": {
                "version": docker_ver,
                "single_ms": docker_single_sum,
                "parallel_wall_ms": round(docker_par_wall_ms, 2),
                "parallel_ms_per_branch": round(docker_par_wall_ms / fanout16, 2),
                "parallel_verified": docker_par_ok,
            },
            "kido_macos_hvf": {
                "cold_boot_plus_warm_ms": cold_hvf_sum,
                "snapshot_create_ms": round(snap_ms, 2),
                "base_rss_kib": base_info["rss_kib"],
                "single_warm_fork_daemon_ms": single_daemon_sum,
                "single_warm_fork_wall_ms": single_wall_sum,
                "single_fork_plus_query_ms": single_fq_sum,
                "speedup_fork_vs_cold": speedup_fork_vs_cold,
                "speedup_single_fork_vs_docker": speedup_single_fork_vs_docker,
                "speedup_single_fork_query_vs_docker": speedup_single_fq_vs_docker,
                "parallel16": {
                    "count": fanout16,
                    "fork_wall_ms": round(fork16_wall_ms, 2),
                    "query_wall_ms": round(query16_wall_ms, 2),
                    "total_wall_ms": round(total16_wall_ms, 2),
                    "fork_ms_per_branch": round(fork16_wall_ms / fanout16, 2),
                    "total_ms_per_branch": round(total16_wall_ms / fanout16, 2),
                    "verified": hvf16_ok,
                    "unique_urandom": hvf16_urandom,
                    "speedup_fork_vs_docker": speedup_16_fork_vs_docker,
                    "speedup_total_vs_docker": speedup_16_total_vs_docker,
                },
                "fanout64": {
                    "count": fanout64,
                    "logical_guest_ram_mib": logical_guest_mib,
                    "fork_wall_ms": round(fork64_wall_ms, 2),
                    "amortized_ms_per_vm": round(fork64_wall_ms / fanout64, 2),
                    "exec_all_wall_ms": round(exec64_wall_ms, 2),
                    "destroy_all_wall_ms": round(destroy64_ms, 2),
                    "warm_daemon_verified": alive64_ok,
                    "unique_urandom_count": unique64_urandom,
                    "isolated_writes_verified": isolated64_ok,
                    "macos_memory": mac_mem,
                    "vm_stat_before": vm_stat_before,
                    "vm_stat_during": vm_stat_during,
                    "vm_stat_avail_delta_mib": vm_stat_avail_delta,
                    "cow_compression_ratio_phys_footprint": cow_ratio_phys,
                    "cow_compression_ratio_with_shared_ram": cow_ratio_with_cache,
                    "cow_compression_ratio_dedup_footprint": cow_ratio_dedup,
                    "cow_compression_ratio_rss": cow_ratio_rss,
                    "avg_phys_footprint_mib_per_vm": round(phys_fp_mib / fanout64, 2),
                    "avg_rss_mib_per_vm": round(rss_mib / fanout64, 2),
                },
                "rollback": {
                    "verified": rb_verified,
                    "requested": args.rollback_n,
                    "orphan_containers": orphan_ctrs,
                    "daemon_ms": rb_daemon_sum,
                    "wall_ms": rb_wall_sum,
                },
                "elixir_beam": {
                    "ets_preloaded_entries": 50000,
                    "snapshot_create_ms": round(beam_snap_ms, 2),
                    "cold_vm_plus_beam_ms": cold_vm_sum,
                    "in_vm_cold_beam_ms": in_vm_cold_sum,
                    "warm_fork_ms": bfork_sum,
                    "warm_eval_ms": beval_sum,
                    "warm_fork_plus_eval_ms": bfe_sum,
                    "warm_fork_eval_destroy_ms": btot_sum,
                    "speedup_fork_eval_vs_cold_vm": speedup_beam_vs_cold_vm,
                    "speedup_fork_eval_vs_cold_beam": speedup_beam_vs_in_vm,
                    "tenant_isolation_verified": beam_isolation_ok,
                },
            },
        }
        return out_data
    finally:
        stop_kido_d(kidod_proc, sock_path)
        if client_nod is not None:
            client_nod.close()
        cleanup_all_containers(kido_bin, home, vmm_bin, backend="hvf", vmm_env_var="KIDO_VMM_HVF")
        for sn in (snap_py, snap_beam):
            run_cmd([kido_bin, "snapshot", "rm", sn], env=env, check=False)
        if not args.keep_docker_image:
            run_cmd(["docker", "rmi", "-f", DOCKER_BENCH_IMG], check=False)
        time.sleep(0.2)
        stray = count_live_vmm_pids("kido-vmm-hvf")
        if stray > 0:
            print(f"    WARNING: {stray} stray kido-vmm-hvf processes detected after cleanup")


def render_markdown(data: dict[str, Any]) -> str:
    suite = data.get("suite")
    lines: list[str] = []
    if suite == "kvm":
        a1 = data["a1_cow_64_and_rollback"]
        f = a1["fanout"]
        sm = f["smaps_rollup"]["total_mib"]
        a2 = data["a2_elixir_beam"]
        lines.extend(
            [
                "### Suite A: Bare-Metal ARM64 Linux KVM",
                "",
                f"Host: `{data['host']['platform']}` ({data['host']['cpus']} vCPUs, {data['host']['mem_total_mib']} MiB RAM)",
                "",
                f"#### A1: 1-to-{f['count']} Concurrent {a1['guest_memory_mib']} MiB Linux MicroVM CoW Fork + Memory Density + Rollback",
                "",
                "| Metric | Result |",
                "| --- | --- |",
                f"| Cold boot + {a1['warm_dataset_mib']} MiB Python warm-up (p50) | {a1['cold_boot_plus_warm_ms']['p50']} ms |",
                f"| Live snapshot create ({a1['warm_dataset_mib']} MiB resident) | {a1['snapshot_create_ms']} ms |",
                f"| Single warm fork via kido-d (min / p50 / p95 / p99) | {a1['single_warm_fork_daemon_ms']['min']} / {a1['single_warm_fork_daemon_ms']['p50']} / {a1['single_warm_fork_daemon_ms']['p95']} / {a1['single_warm_fork_daemon_ms']['p99']} ms |",
                f"| Fork speedup vs cold boot + warm-up | {a1['speedup_fork_vs_cold']}x |",
                f"| 1-to-{f['count']} parallel fork wall-clock | {f['fork_wall_ms']} ms ({f['amortized_ms_per_vm']} ms/VM) |",
                f"| Logical guest RAM ({f['count']} x {a1['guest_memory_mib']} MiB) | {f['logical_guest_ram_mib']} MiB ({f['logical_guest_ram_mib'] / 1024:.1f} GiB) |",
                f"| Actual host physical RAM (sum Pss, {f['count']} live VMs) | {sm['Pss']} MiB ({f['avg_pss_mib_per_vm']} MiB/VM) |",
                f"| Host Private_Dirty across all {f['count']} VMs | {sm['Private_Dirty']} MiB ({f['avg_private_dirty_mib_per_vm']} MiB/VM) |",
                f"| Host MemAvailable delta (before vs {f['count']} live VMs) | {f['meminfo_avail_delta_mib']} MiB |",
                f"| CoW Memory Compression Ratio (Logical / Pss) | {f['cow_compression_ratio_pss']}x |",
                f"| Verified warm daemon / unique urandom / isolated writes | {f['warm_daemon_verified']}/{f['count']} / {f['unique_urandom_count']}/{f['count']} / {f['isolated_writes_verified']}/{f['count']} |",
                f"| Atomic kido rollback via kido-d (min / p50 / p95) | {a1['rollback']['daemon_ms']['min']} / {a1['rollback']['daemon_ms']['p50']} / {a1['rollback']['daemon_ms']['p95']} ms ({a1['rollback']['verified']}/{a1['rollback']['requested']} ok, {a1['rollback']['orphan_containers']} orphans) |",
                "",
                "#### A2: Elixir / BEAM Untrusted-Code Isolation Speedup",
                "",
                "| Mode | Min (ms) | p50 (ms) | p95 (ms) | Mean (ms) |",
                "| --- | --- | --- | --- | --- |",
                f"| Cold VM + Cold BEAM eval | {a2['cold_vm_plus_beam_ms']['min']} | {a2['cold_vm_plus_beam_ms']['p50']} | {a2['cold_vm_plus_beam_ms']['p95']} | {a2['cold_vm_plus_beam_ms']['mean']} |",
                f"| In-VM Cold BEAM eval (no VM boot) | {a2['in_vm_cold_beam_ms']['min']} | {a2['in_vm_cold_beam_ms']['p50']} | {a2['in_vm_cold_beam_ms']['p95']} | {a2['in_vm_cold_beam_ms']['mean']} |",
                f"| Kido Warm BEAM Fork only | {a2['warm_fork_ms']['min']} | {a2['warm_fork_ms']['p50']} | {a2['warm_fork_ms']['p95']} | {a2['warm_fork_ms']['mean']} |",
                f"| Kido Warm BEAM Fork + Isolated Eval | {a2['warm_fork_plus_eval_ms']['min']} | {a2['warm_fork_plus_eval_ms']['p50']} | {a2['warm_fork_plus_eval_ms']['p95']} | {a2['warm_fork_plus_eval_ms']['mean']} |",
                f"| Kido Warm BEAM Fork + Eval + Destroy | {a2['warm_fork_eval_destroy_ms']['min']} | {a2['warm_fork_eval_destroy_ms']['p50']} | {a2['warm_fork_eval_destroy_ms']['p95']} | {a2['warm_fork_eval_destroy_ms']['mean']} |",
                "",
                f"Speedup (Fork+Eval vs Cold VM+BEAM): **{a2['speedup_fork_eval_vs_cold_vm']}x** | "
                f"(Fork+Eval+Destroy vs Cold VM+BEAM): **{a2['speedup_total_vs_cold_vm']}x** | "
                f"(Fork+Eval vs In-VM Cold BEAM): **{a2['speedup_fork_eval_vs_cold_beam']}x** | "
                f"Tenant ETS isolation: **{a2['tenant_isolation_verified']}**",
            ]
        )
    elif suite == "macos":
        d = data["docker_desktop"]
        k = data["kido_macos_vz"]
        w = data["workload"]
        lines.extend(
            [
                f"### Suite B: Apple Silicon Head-to-Head vs Docker Desktop {d['version']}",
                "",
                f"Workload: {w['dataset_mib']} MiB non-zero Python dataset (SHA-256 verified) + isolated file write, {w['fanout']}-branch fan-out",
                "",
                f"| Runtime | Isolation | Single (p50 ms) | {w['fanout']}-Parallel Wall (ms) | Per-Branch (ms) | Live RAM/GPU Fork |",
                "| --- | --- | --- | --- | --- | --- |",
                f"| Docker Desktop {d['version']} | Shared Linux kernel | {d['single_ms']['p50']} | {d['parallel_wall_ms']} | {d['parallel_ms_per_branch']} | Unsupported |",
                f"| Kido Cold Boot (macOS VZ) | Hardware EL2 microVM | {k['cold_boot_plus_warm_ms']['p50']} | N/A | N/A | Baseline |",
                f"| Kido CoW Fork (macOS VZ) | Hardware EL2 microVM | {k['single_fork_plus_query_ms']['p50']} (fork {k['single_fork_ms']['p50']}) | {k['parallel_total_wall_ms']} (fork {k['parallel_fork_wall_ms']}) | {k['parallel_ms_per_branch']} | Yes (Metal/Vulkan live GPU checkpoint) |",
                "",
                f"Kido VZ atomic rollback p50: **{k['rollback_ms']['p50']} ms** (min {k['rollback_ms']['min']} ms, p95 {k['rollback_ms']['p95']} ms) | "
                f"{w['fanout']}-branch verified: **{k['parallel_verified']}/{w['fanout']}**, unique urandom: **{k['parallel_unique_urandom']}/{w['fanout']}**",
            ]
        )
    elif suite == "macos-hvf":
        d = data["docker_desktop"]
        k = data["kido_macos_hvf"]
        w = data["workload"]
        p16 = k["parallel16"]
        f64 = k["fanout64"]
        mt = f64["macos_memory"]["total_mib"]
        rb = k["rollback"]
        beam = k["elixir_beam"]
        lines.extend(
            [
                f"### Suite C: Apple Silicon Native Hypervisor.framework (HVF) vs Docker Desktop {d['version']}",
                "",
                f"Host: `{data['host']['platform']}` ({data['host']['cpus']} CPUs, {data['host']['mem_total_mib']} MiB RAM)",
                "",
                f"#### C1: Head-to-Head vs Docker Desktop {d['version']} ({w['dataset_mib']} MiB Python dataset, {p16['count']}-parallel)",
                "",
                f"| Runtime | Isolation | Single (p50 ms) | {p16['count']}-Parallel Wall (ms) | Per-Branch (ms) | Live RAM Fork |",
                "| --- | --- | --- | --- | --- | --- |",
                f"| Docker Desktop {d['version']} | Shared Linux kernel | {d['single_ms']['p50']} | {d['parallel_wall_ms']} | {d['parallel_ms_per_branch']} | Unsupported |",
                f"| Kido Cold Boot (macOS HVF) | Hardware EL2 microVM | {k['cold_boot_plus_warm_ms']['p50']} | N/A | N/A | Baseline |",
                f"| Kido CoW Fork (macOS HVF + kido-d) | Hardware EL2 microVM | {k['single_fork_plus_query_ms']['p50']} (fork {k['single_warm_fork_daemon_ms']['p50']}) | {p16['total_wall_ms']} (fork {p16['fork_wall_ms']}) | {p16['total_ms_per_branch']} (fork {p16['fork_ms_per_branch']}) | Yes (Stage-2 MAP_PRIVATE CoW) |",
                "",
                f"Speedup vs Docker Desktop: **{k['speedup_single_fork_vs_docker']}x** single fork / "
                f"**{k['speedup_single_fork_query_vs_docker']}x** single fork+query | "
                f"**{p16['speedup_fork_vs_docker']}x** {p16['count']}-parallel fork / "
                f"**{p16['speedup_total_vs_docker']}x** {p16['count']}-parallel fork+query | "
                f"Verified: **{p16['verified']}/{p16['count']}**, unique urandom: **{p16['unique_urandom']}/{p16['count']}**",
                "",
                f"#### C2: 1-to-{f64['count']} Concurrent {w['guest_memory_mib']} MiB Linux MicroVM CoW Density + Atomic Rollback",
                "",
                "| Metric | Result |",
                "| --- | --- |",
                f"| Live snapshot create ({w['dataset_mib']} MiB resident) | {k['snapshot_create_ms']} ms |",
                f"| Single warm fork via kido-d (min / p50 / p95 / p99) | {k['single_warm_fork_daemon_ms']['min']} / {k['single_warm_fork_daemon_ms']['p50']} / {k['single_warm_fork_daemon_ms']['p95']} / {k['single_warm_fork_daemon_ms']['p99']} ms |",
                f"| 1-to-{f64['count']} parallel fork wall-clock | {f64['fork_wall_ms']} ms ({f64['amortized_ms_per_vm']} ms/VM) |",
                f"| Logical guest RAM ({f64['count']} x {w['guest_memory_mib']} MiB) | {f64['logical_guest_ram_mib']} MiB ({f64['logical_guest_ram_mib'] / 1024:.1f} GiB) |",
                f"| XNU sum(phys_footprint) across {f64['count']} live VMs | {mt['phys_footprint']} MiB ({f64['avg_phys_footprint_mib_per_vm']} MiB/VM, {f64['cow_compression_ratio_phys_footprint']}x CoW) |",
                f"| XNU phys_footprint + 1x shared ram.bin ({mt['shared_ram_file']} MiB) | {mt['phys_plus_shared_ram']} MiB ({f64['cow_compression_ratio_with_shared_ram']}x CoW) |",
                f"| Apple footprint deduplicated summary | {mt['dedup_footprint']} MiB ({f64['cow_compression_ratio_dedup_footprint']}x CoW) |",
                f"| Raw un-deduplicated sum(ps rss) | {mt['rss']} MiB ({f64['avg_rss_mib_per_vm']} MiB/VM, {f64['cow_compression_ratio_rss']}x) |",
                f"| Verified warm daemon / unique urandom / isolated writes | {f64['warm_daemon_verified']}/{f64['count']} / {f64['unique_urandom_count']}/{f64['count']} / {f64['isolated_writes_verified']}/{f64['count']} |",
                f"| Atomic kido rollback via kido-d (min / p50 / p95) | {rb['daemon_ms']['min']} / {rb['daemon_ms']['p50']} / {rb['daemon_ms']['p95']} ms ({rb['verified']}/{rb['requested']} ok, {rb['orphan_containers']} orphans) |",
                "",
                "#### C3: Elixir / BEAM Untrusted-Code Isolation on macOS HVF",
                "",
                "| Mode | Min (ms) | p50 (ms) | p95 (ms) | Mean (ms) |",
                "| --- | --- | --- | --- | --- |",
                f"| Cold VM + Cold BEAM eval | {beam['cold_vm_plus_beam_ms']['min']} | {beam['cold_vm_plus_beam_ms']['p50']} | {beam['cold_vm_plus_beam_ms']['p95']} | {beam['cold_vm_plus_beam_ms']['mean']} |",
                f"| In-VM Cold BEAM eval (no VM boot) | {beam['in_vm_cold_beam_ms']['min']} | {beam['in_vm_cold_beam_ms']['p50']} | {beam['in_vm_cold_beam_ms']['p95']} | {beam['in_vm_cold_beam_ms']['mean']} |",
                f"| Kido HVF Warm BEAM Fork only | {beam['warm_fork_ms']['min']} | {beam['warm_fork_ms']['p50']} | {beam['warm_fork_ms']['p95']} | {beam['warm_fork_ms']['mean']} |",
                f"| Kido HVF Warm BEAM Fork + Isolated Eval | {beam['warm_fork_plus_eval_ms']['min']} | {beam['warm_fork_plus_eval_ms']['p50']} | {beam['warm_fork_plus_eval_ms']['p95']} | {beam['warm_fork_plus_eval_ms']['mean']} |",
                f"| Kido HVF Warm BEAM Fork + Eval + Destroy | {beam['warm_fork_eval_destroy_ms']['min']} | {beam['warm_fork_eval_destroy_ms']['p50']} | {beam['warm_fork_eval_destroy_ms']['p95']} | {beam['warm_fork_eval_destroy_ms']['mean']} |",
                "",
                f"Speedup (Fork+Eval vs Cold VM+BEAM): **{beam['speedup_fork_eval_vs_cold_vm']}x** | "
                f"(Fork+Eval vs In-VM Cold BEAM): **{beam['speedup_fork_eval_vs_cold_beam']}x** | "
                f"Tenant ETS isolation: **{beam['tenant_isolation_verified']}**",
            ]
        )
    return "\n".join(lines) + "\n"


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Run reproducible Kido CoW microVM fork benchmarks.")
    ap.add_argument("--suite", choices=["kvm", "macos", "macos-hvf"], required=True)
    ap.add_argument("--kido", default=str(REPO_ROOT / "bin" / "kido"))
    ap.add_argument("--kido-d", dest="kido_d", default=str(REPO_ROOT / "bin" / "kido-d"))
    ap.add_argument("--vmm", default="")
    ap.add_argument("--home", required=True)
    ap.add_argument("--alpine-image", default="linux-alpine:latest")
    ap.add_argument("--elixir-image", default="linux-elixir:latest")
    ap.add_argument("--single-n", type=int, default=20)
    ap.add_argument("--fanout", type=int, default=64)
    ap.add_argument("--rollback-n", type=int, default=10)
    ap.add_argument("--cold-n", type=int, default=5)
    ap.add_argument("--beam-n", type=int, default=10)
    ap.add_argument("--docker-n", type=int, default=10)
    ap.add_argument("--mac-fanout", type=int, default=16)
    ap.add_argument("--mac-single-n", type=int, default=5)
    ap.add_argument("--mac-cold-n", type=int, default=3)
    ap.add_argument("--mac-rollback-n", type=int, default=5)
    ap.add_argument("--keep-docker-image", action="store_true")
    ap.add_argument("--json", dest="json_out", default="")
    ap.add_argument("--markdown", dest="md_out", default="")
    ns = ap.parse_args()
    for flag in (
        "single_n",
        "fanout",
        "rollback_n",
        "cold_n",
        "beam_n",
        "docker_n",
        "mac_fanout",
        "mac_single_n",
        "mac_cold_n",
        "mac_rollback_n",
    ):
        if getattr(ns, flag) < 1:
            ap.error(f"--{flag.replace('_', '-')} must be >= 1")
    if not ns.vmm:
        default_vmm = "kido-vmm-hvf" if ns.suite == "macos-hvf" else "kido-vmm"
        ns.vmm = str(REPO_ROOT / "bin" / default_vmm)
    ns.kido = os.path.abspath(ns.kido)
    ns.kido_d = os.path.abspath(ns.kido_d)
    ns.vmm = os.path.abspath(ns.vmm)
    ns.home = os.path.abspath(ns.home)
    return ns


def main() -> int:
    args = parse_args()
    if args.suite == "kvm":
        data = run_suite_kvm(args)
    elif args.suite == "macos-hvf":
        data = run_suite_macos_hvf(args)
    else:
        data = run_suite_macos(args)
    md = render_markdown(data)
    if args.json_out:
        pathlib.Path(args.json_out).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    if args.md_out:
        pathlib.Path(args.md_out).write_text(md, encoding="utf-8")
    print("\n" + md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
