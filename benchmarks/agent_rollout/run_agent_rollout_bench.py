#!/usr/bin/env python3
# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

"""Reproducible AI agent rollout and concurrent microVM burst benchmark suite for kido.

Uses only the Python 3 standard library and a real kido installation to measure:
  1. Concurrent microVM burst fanout (16..512 live VMs, unique /dev/urandom, CoW RAM ratio).
  2. Multi-branch coding-agent rollout tree (git + python3 + sqlite3 or POSIX sh fallback,
     divergent candidate edits, unit test execution, and strict cross-branch isolation).
  3. Deep KIDOCOW3 nested rollout chain (depth 1..100 flat fork scaling, O(1) intermediate
     snapshot deletion, live disk gc/compact reclamation, and cold-cache read-back).
  4. Standard vs hardware-verified zero-trust --isolation=strict comparison (latency,
     anonymous RAM RSS == PSS, PR_SCHED_CORE cookies, AES-256-XTS arena, SSRF refusal).
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import ctypes
import datetime
import errno as errno_mod
import json
import math
import os
import pathlib
import platform
import posixpath
import re
import resource
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any

SCHEMA_VERSION = "sh.kido.agent-rollout-bench.v1"
NOFILE_TARGET = 65536
MAX_SOCK_PATH = 100
MAX_RPC_BYTES = 256 * 1024
FNV64_OFFSET = 0xCBF29CE484222325
FNV64_PRIME = 0x100000001B3
FNV64_MASK = 0xFFFFFFFFFFFFFFFF
PR_SCHED_CORE = 62
PR_SCHED_CORE_GET = 0
PIDTYPE_PID = 0

DEFAULT_BURST_SIZES = [16, 64, 128, 256]
STRICT_SENTINEL = "KIDO-STRICT-ROLLOUT-SENTINEL-8c3e1b7a9d4f2056a1e4c9b8d7f30219"
SSRF_TARGETS = [
    ("cloud_imds", "169.254.169.254", 80),
    ("rfc1918_private", "10.0.0.1", 80),
    ("rfc5737_testnet", "192.0.2.1", 80),
]

# Mini coding-agent repository seeded once into the warm base microVM.
REPO_CALC_PY = r'''"""Compact cost-plan evaluator and SQLite ledger used by coding-agent branches."""

from __future__ import annotations

import sqlite3


def evaluate_plan(weights: list[int], discount_pct: int = 0) -> int:
    """Compute weighted plan total with an intentional off-by-one bug in baseline."""
    if discount_pct < 0 or discount_pct > 100:
        raise ValueError("discount_pct out of range")
    subtotal = sum(w * (idx + 1) for idx, w in enumerate(weights))
    # Baseline bug: subtracts 1 when discount_pct > 0.
    discounted = (subtotal * (100 - discount_pct)) // 100
    if discount_pct > 0:
        return discounted - 1
    return discounted


def normalize_tokens(items: list[str]) -> list[str]:
    return sorted({item.strip().lower() for item in items if item.strip()})


def record_audit(db_path: str, branch_id: str, score: int) -> int:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "INSERT INTO audits (branch_id, score) VALUES (?, ?)",
            (branch_id, score),
        )
        conn.commit()
        cur = conn.execute("SELECT COUNT(*) FROM audits")
        return int(cur.fetchone()[0])
    finally:
        conn.close()
'''

REPO_TEST_CALC_PY = r'''"""Unit tests for the coding-agent rollout sandbox."""

from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest

import calc


class CalcTests(unittest.TestCase):
    def test_zero_discount(self) -> None:
        self.assertEqual(calc.evaluate_plan([10, 20, 30], 0), 140)

    def test_exact_discount(self) -> None:
        self.assertEqual(calc.evaluate_plan([10, 20, 30], 10), 126)

    def test_full_discount(self) -> None:
        self.assertEqual(calc.evaluate_plan([5, 5], 100), 0)

    def test_invalid_discount(self) -> None:
        with self.assertRaises(ValueError):
            calc.evaluate_plan([1], 101)

    def test_normalize_tokens(self) -> None:
        self.assertEqual(calc.normalize_tokens([" Beta ", "alpha", "ALPHA", ""]), ["alpha", "beta"])

    def test_ledger_insert(self) -> None:
        fd, path = tempfile.mkstemp(prefix="ledger-", suffix=".db")
        os.close(fd)
        try:
            conn = sqlite3.connect(path)
            conn.execute("CREATE TABLE audits (id INTEGER PRIMARY KEY AUTOINCREMENT, branch_id TEXT, score INTEGER)")
            conn.commit()
            conn.close()
            self.assertEqual(calc.record_audit(path, "unit", 42), 1)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
'''

# Executed inside each coding-agent branch when git + python3 + sqlite3 are present.
AGENT_BRANCH_PY = r'''
import json
import os
import sqlite3
import subprocess
import sys

branch_id = sys.argv[1]
should_fix = sys.argv[2] == "1"
repo_dir = "/workspace/repo"
os.chdir(repo_dir)

# Verify no sibling branch artifacts leaked into this microVM.
siblings = [f for f in os.listdir("/workspace") if f.startswith("branch-marker-")]

subprocess.run(["git", "checkout", "-q", "-b", f"agent/{branch_id}"], check=True)

calc_path = os.path.join(repo_dir, "calc.py")
with open(calc_path, "r", encoding="utf-8") as fh:
    src = fh.read()

if should_fix:
    patched = src.replace(
        "    if discount_pct > 0:\n        return discounted - 1\n    return discounted",
        f"    # Candidate patch from {branch_id}\n    return discounted",
    )
else:
    patched = src.replace(
        "    if discount_pct > 0:\n        return discounted - 1\n    return discounted",
        f"    # Faulty candidate patch from {branch_id}\n    return discounted - 7",
    )

with open(calc_path, "w", encoding="utf-8") as fh:
    fh.write(patched)

with open(f"/workspace/branch-marker-{branch_id}", "w", encoding="utf-8") as fh:
    fh.write(branch_id + "\n")

db_path = os.path.join(repo_dir, "ledger.db")
conn = sqlite3.connect(db_path)
conn.execute(
    "INSERT INTO audits (branch_id, score) VALUES (?, ?)",
    (branch_id, 100 if should_fix else 0),
)
conn.commit()
row_count = int(conn.execute("SELECT COUNT(*) FROM audits").fetchone()[0])
own_tags = [
    r[0]
    for r in conn.execute("SELECT branch_id FROM audits WHERE id > 200").fetchall()
]
conn.close()

subprocess.run(["git", "add", "calc.py"], check=True)
subprocess.run(
    ["git", "commit", "-q", "-m", f"agent candidate {branch_id}"],
    check=True,
)
head_sha = subprocess.check_output(
    ["git", "rev-parse", "HEAD"], text=True
).strip()

test_proc = subprocess.run(
    ["python3", "-m", "unittest", "test_calc.py"],
    capture_output=True,
    text=True,
    check=False,
)

result = {
    "branch_id": branch_id,
    "expected_pass": should_fix,
    "test_rc": test_proc.returncode,
    "tests_passed": test_proc.returncode == 0,
    "git_head_sha": head_sha,
    "sqlite_row_count": row_count,
    "sqlite_own_tags": own_tags,
    "sibling_leak_count": len(siblings),
    "urandom_hex": os.urandom(16).hex(),
}
print(json.dumps(result))
'''

# Pure-POSIX fallback coding-agent workspace if git/python3/sqlite3 cannot be installed offline.
POSIX_AGENT_BRANCH_SH = r'''
set -eu
branch_id="$1"
should_fix="$2"
repo_dir="/workspace/repo"
cd "$repo_dir"

siblings=0
for f in /workspace/branch-marker-*; do
  [ -e "$f" ] && siblings=$((siblings + 1))
done

if [ "$should_fix" = "1" ]; then
  cat > calc.sh <<EOF
#!/bin/sh
# Candidate fix $branch_id
eval_plan() {
  echo \$(( ( \$1 * (100 - \$2) ) / 100 ))
}
EOF
else
  cat > calc.sh <<EOF
#!/bin/sh
# Faulty candidate $branch_id
eval_plan() {
  echo \$(( ( \$1 * (100 - \$2) ) / 100 - 7 ))
}
EOF
fi
chmod +x calc.sh

printf '%s\n' "$branch_id" > "/workspace/branch-marker-${branch_id}"
printf '%s,%s\n' "$branch_id" "$should_fix" >> "$repo_dir/ledger.csv"
row_count="$(wc -l < "$repo_dir/ledger.csv" | tr -d ' ')"
own_tags_json="$(tail -n +201 "$repo_dir/ledger.csv" | awk -F',' 'BEGIN{printf "["} NR>1{printf ","} {printf "\"%s\"", $1} END{printf "]"}')"
head_sha="$(sha256sum "$repo_dir/calc.sh" "$repo_dir/ledger.csv" | sha256sum | awk '{print $1}')"
rng_hex="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"

test_rc=0
sh "$repo_dir/test_calc.sh" >/dev/null 2>&1 || test_rc=$?
tests_passed="false"
[ "$test_rc" -eq 0 ] && tests_passed="true"
exp_bool="false"
[ "$should_fix" = "1" ] && exp_bool="true"

printf '{"branch_id":"%s","expected_pass":%s,"test_rc":%d,"tests_passed":%s,"git_head_sha":"%s","sqlite_row_count":%s,"sqlite_own_tags":%s,"sibling_leak_count":%d,"urandom_hex":"%s"}\n' \
  "$branch_id" "$exp_bool" "$test_rc" "$tests_passed" "$head_sha" "$row_count" "$own_tags_json" "$siblings" "$rng_hex"
'''

ALLOWED_PROC_SUFFIXES = frozenset({"smaps_rollup", "status", "smaps", "maps", "limits"})

SUDO_READ_PROC_HELPER = """
import json
import pathlib
import sys

suffix = sys.argv[1]
if suffix not in ("smaps_rollup", "status", "smaps", "maps", "limits"):
    sys.exit(2)
out = {}
for raw in sys.argv[2:]:
    p = pathlib.Path(f"/proc/{int(raw)}/{suffix}")
    if p.exists():
        try:
            out[raw] = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
print(json.dumps(out))
""".strip()

SUDO_PROBE_HARDENING_HELPER = """
import ctypes
import errno
import json
import pathlib
import sys

pid = int(sys.argv[1])
out = {"smaps": "", "maps": "", "status": "", "limits": ""}
for key in ("smaps", "maps", "status", "limits"):
    p = pathlib.Path(f"/proc/{pid}/{key}")
    try:
        out[key] = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass

libc = ctypes.CDLL(None, use_errno=True)
pr = libc.prctl
pr.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
pr.restype = ctypes.c_int
ck = ctypes.c_uint64(0)
rc = pr(62, 0, pid, 0, ctypes.addressof(ck))
err = ctypes.get_errno()
if rc == 0:
    out["sched_core"] = {"supported": True, "cookie_hex": f"0x{ck.value:016x}", "nonzero": ck.value != 0}
else:
    out["sched_core"] = {"supported": False, "errno": err, "reason": errno.errorcode.get(err, str(err))}
print(json.dumps(out))
""".strip()


# ---------------------------------------------------------------------------
# Pure metric and parsing helpers (unit-tested directly)
# ---------------------------------------------------------------------------

def percentile(values: list[float], p: float) -> float:
    """Linear-interpolated percentile over numeric values (p in 0..100)."""
    if not values:
        return 0.0
    xs = sorted(float(v) for v in values)
    if len(xs) == 1:
        return xs[0]
    p_clamped = max(0.0, min(100.0, float(p)))
    idx = (len(xs) - 1) * (p_clamped / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return xs[lo]
    return xs[lo] + (xs[hi] - xs[lo]) * (idx - lo)


def summarize_ms(samples: list[float]) -> dict[str, Any]:
    """Return compact latency summary statistics rounded to 2 decimal places."""
    if not samples:
        return {
            "n": 0,
            "min": 0.0,
            "p50": 0.0,
            "p95": 0.0,
            "p99": 0.0,
            "mean": 0.0,
            "max": 0.0,
        }
    xs = [float(v) for v in samples]
    return {
        "n": len(xs),
        "min": round(min(xs), 2),
        "p50": round(percentile(xs, 50.0), 2),
        "p95": round(percentile(xs, 95.0), 2),
        "p99": round(percentile(xs, 99.0), 2),
        "mean": round(statistics.mean(xs), 2),
        "max": round(max(xs), 2),
    }


def compute_cow_ratio(logical_mib: float, physical_mib: float) -> float:
    """Compute logical-to-physical CoW compression multiplier."""
    if (
        not math.isfinite(logical_mib)
        or not math.isfinite(physical_mib)
        or logical_mib <= 0.0
        or physical_mib <= 0.0
    ):
        return 0.0
    return round(logical_mib / physical_mib, 2)


def compute_vms_per_sec(count: int, wall_ms: float) -> float:
    """Compute sustained fork throughput in microVMs per second."""
    if count <= 0 or not math.isfinite(wall_ms) or wall_ms <= 0.0:
        return 0.0
    return round(count / (wall_ms / 1000.0), 2)


def compute_reclaim_pct(before_bytes: int, after_bytes: int) -> float:
    """Compute percentage of arena segment bytes reclaimed after GC/compact."""
    if before_bytes <= 0:
        return 0.0
    reclaimed = max(0, before_bytes - after_bytes)
    return round((reclaimed * 100.0) / before_bytes, 2)


def compute_depth_drift_pct(early_ms: float, late_ms: float) -> float:
    """Compute relative latency change (%) from shallow to deep chain points."""
    if not math.isfinite(early_ms) or not math.isfinite(late_ms) or early_ms <= 0.0:
        return 0.0
    return round(((late_ms - early_ms) / early_ms) * 100.0, 2)


def resolve_burst_sizes(raw_sizes: str | None, max_burst: int | None) -> list[int]:
    """Parse and filter burst counts, extending defaults when --max-burst > 256."""
    if raw_sizes is not None:
        sizes: list[int] = []
        for token in raw_sizes.split(","):
            tok = token.strip()
            if not tok:
                continue
            val = int(tok)
            if val <= 0:
                raise ValueError(f"burst size must be positive: {val}")
            if val not in sizes:
                sizes.append(val)
        if not sizes:
            raise ValueError("--burst-sizes must specify at least one positive integer")
        sizes.sort()
    else:
        sizes = list(DEFAULT_BURST_SIZES)
        if max_burst is not None and max_burst > sizes[-1]:
            cur = sizes[-1] * 2
            while cur < max_burst:
                sizes.append(cur)
                cur *= 2
            if max_burst not in sizes:
                sizes.append(max_burst)
    if max_burst is not None:
        if max_burst <= 0:
            raise ValueError(f"--max-burst must be positive: {max_burst}")
        sizes = [n for n in sizes if n <= max_burst]
        if not sizes:
            sizes = [max_burst]
    return sizes


def parse_positive_int_list(raw: str, flag_name: str) -> list[int]:
    """Parse a comma-separated list of positive integers."""
    out: list[int] = []
    for token in raw.split(","):
        tok = token.strip()
        if not tok:
            continue
        val = int(tok)
        if val <= 0:
            raise ValueError(f"{flag_name} values must be positive: {val}")
        if val not in out:
            out.append(val)
    if not out:
        raise ValueError(f"{flag_name} must specify at least one positive integer")
    return out


def parse_meminfo_text(text: str) -> dict[str, int]:
    """Parse /proc/meminfo text into a key -> KiB dictionary."""
    out: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(":"):
            try:
                out[parts[0][:-1]] = int(parts[1])
            except ValueError:
                continue
    return out


def linux_used_mib_from_meminfo(info: dict[str, int]) -> dict[str, float]:
    """Compute free-style used MiB and MemAvailable-derived used MiB."""
    total = info.get("MemTotal", 0)
    free = info.get("MemFree", 0)
    buffers = info.get("Buffers", 0)
    cached = info.get("Cached", 0)
    sreclaim = info.get("SReclaimable", 0)
    avail = info.get("MemAvailable", free + buffers + cached)
    free_cmd_used = max(0, total - free - buffers - cached - sreclaim)
    avail_used = max(0, total - avail)
    return {
        "total_mib": round(total / 1024.0, 2),
        "available_mib": round(avail / 1024.0, 2),
        "free_used_mib": round(free_cmd_used / 1024.0, 2),
        "avail_used_mib": round(avail_used / 1024.0, 2),
    }


def parse_smaps_rollup_text(text: str) -> dict[str, int]:
    """Parse /proc/<pid>/smaps_rollup text into KiB counters."""
    keys = ("Rss", "Pss", "Shared_Clean", "Shared_Dirty", "Private_Clean", "Private_Dirty")
    vals = {k: 0 for k in keys}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(":"):
            key = parts[0][:-1]
            if key in vals:
                try:
                    vals[key] = int(parts[1])
                except ValueError:
                    pass
    return vals


def _is_ram_bin_path(path_str: str) -> bool:
    p = path_str.strip()
    return p == "ram.bin" or p.endswith("/ram.bin") or p.endswith("/ram.bin (deleted)")


def parse_smaps_guest_vma(text: str, min_vma_kib: int = 131072) -> dict[str, Any]:
    """Inspect /proc/<pid>/smaps for ram.bin mappings and the guest RAM VMA."""
    ram_bin_vmas = 0
    largest_guest_vma: dict[str, Any] | None = None
    cur_header = ""
    cur_path = ""
    cur_size = 0
    cur_rss = 0
    cur_pss = 0
    cur_priv_dirty = 0
    cur_vmflags: list[str] = []

    def _flush() -> None:
        nonlocal ram_bin_vmas, largest_guest_vma
        if not cur_header:
            return
        if _is_ram_bin_path(cur_path):
            ram_bin_vmas += 1
        if cur_size >= min_vma_kib and cur_rss > 0:
            if largest_guest_vma is None or cur_size > largest_guest_vma["size_kib"]:
                largest_guest_vma = {
                    "path": cur_path or "[anonymous]",
                    "size_kib": cur_size,
                    "rss_kib": cur_rss,
                    "pss_kib": cur_pss,
                    "private_dirty_kib": cur_priv_dirty,
                    "rss_eq_pss": cur_rss > 0 and cur_rss == cur_pss,
                    "vm_flags": list(cur_vmflags),
                }

    hdr_re = re.compile(r"^[0-9a-fA-F]+-[0-9a-fA-F]+\s+\S+\s+[0-9a-fA-F]+\s+\S+\s+\d+(?:\s+(.*))?$")
    for line in text.splitlines():
        m = hdr_re.match(line)
        if m:
            _flush()
            cur_header = line
            cur_path = (m.group(1) or "").strip()
            cur_size = 0
            cur_rss = 0
            cur_pss = 0
            cur_priv_dirty = 0
            cur_vmflags = []
            continue
        if line.startswith("Size:"):
            cur_size = int(line.split()[1])
        elif line.startswith("Rss:"):
            cur_rss = int(line.split()[1])
        elif line.startswith("Pss:"):
            cur_pss = int(line.split()[1])
        elif line.startswith("Private_Dirty:"):
            cur_priv_dirty = int(line.split()[1])
        elif line.startswith("VmFlags:"):
            cur_vmflags = line.split()[1:]
    _flush()
    return {
        "ram_bin_vmas": ram_bin_vmas,
        "guest_vma": largest_guest_vma,
    }


def parse_proc_status_text(text: str) -> dict[str, str]:
    """Extract hardening fields from /proc/<pid>/status."""
    wanted = (
        "NoNewPrivs",
        "CoreDumping",
        "Speculation_Store_Bypass",
        "SpeculationIndirectBranch",
    )
    out: dict[str, str] = {}
    for line in text.splitlines():
        for key in wanted:
            prefix = key + ":"
            if line.startswith(prefix):
                out[key] = line[len(prefix):].strip()
    return out


def parse_proc_status_rss_kib(text: str) -> dict[str, int]:
    """Parse VmRSS/RssAnon/RssFile/RssShmem KiB fields from /proc/<pid>/status."""
    keys = ("VmRSS", "RssAnon", "RssFile", "RssShmem")
    vals = {k: 0 for k in keys}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(":"):
            key = parts[0][:-1]
            if key in vals:
                try:
                    vals[key] = int(parts[1])
                except ValueError:
                    pass
    return vals


def count_ram_bin_vmas_in_maps(text: str) -> int:
    """Count ram.bin file-backed VMA entries in /proc/<pid>/maps."""
    count = 0
    for line in text.splitlines():
        parts = line.split(None, 5)
        if len(parts) >= 6 and _is_ram_bin_path(parts[5]):
            count += 1
    return count


def parse_macos_vm_stat_text(text: str) -> dict[str, float]:
    """Parse macOS vm_stat output into MiB figures."""
    page_size = 16384
    counts: dict[str, int] = {}
    for line in text.splitlines():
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


def parse_macos_footprint_json(data: dict[str, Any]) -> dict[str, Any]:
    """Extract total and per-process physical footprint metrics from macOS footprint JSON."""
    dedup_total_bytes = int(data.get("total footprint", 0) or 0)
    phys_fp_bytes: list[int] = []
    proc_fp_bytes: list[int] = []
    for proc in data.get("processes", []):
        aux = proc.get("auxiliary") or {}
        pf = int(aux.get("phys_footprint", 0) or 0)
        fp = int(proc.get("footprint", 0) or 0)
        if pf > 0:
            phys_fp_bytes.append(pf)
        if fp > 0:
            proc_fp_bytes.append(fp)
    return {
        "process_count": len(data.get("processes", [])),
        "dedup_footprint_mib": round(dedup_total_bytes / (1024.0 * 1024.0), 2),
        "sum_phys_footprint_mib": round(sum(phys_fp_bytes) / (1024.0 * 1024.0), 2),
        "sum_footprint_mib": round(sum(proc_fp_bytes) / (1024.0 * 1024.0), 2),
        "per_vm_phys_footprint_mib": summarize_ms([b / (1024.0 * 1024.0) for b in phys_fp_bytes]),
    }


def clean_posix_path(path: str) -> str:
    """Clean a POSIX path matching Go filepath.Clean without resolving symlinks."""
    if not path:
        return "."
    is_abs = path.startswith("/")
    collapsed = "/" + path.lstrip("/") if is_abs else path
    cleaned = posixpath.normpath(collapsed)
    if is_abs and cleaned.startswith("//"):
        cleaned = "/" + cleaned.lstrip("/")
    return cleaned


def _fnv1a64(data: bytes) -> int:
    h = FNV64_OFFSET
    for b in data:
        h ^= b
        h = (h * FNV64_PRIME) & FNV64_MASK
    return h


def daemon_socket_path(home: str) -> str:
    """Compute kido-d socket path matching internal/runtime/slotpool.go."""
    cleaned = clean_posix_path(home)
    candidate = clean_posix_path(f"{cleaned}/kido-d.sock")
    if len(candidate.encode("utf-8")) < MAX_SOCK_PATH:
        return candidate
    tmp = os.environ.get("TMPDIR") or "/tmp"
    digest = _fnv1a64(cleaned.encode("utf-8"))
    return clean_posix_path(f"{tmp}/kido-d-{digest:x}.sock")


# ---------------------------------------------------------------------------
# Subprocess and kido-d UDS RPC helpers
# ---------------------------------------------------------------------------

def raise_nofile() -> None:
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = min(NOFILE_TARGET, hard if hard > 0 else NOFILE_TARGET)
        if soft < target:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    except (OSError, ValueError):
        pass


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
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    if check and proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip()
        raise RuntimeError(f"command {argv!r} failed (rc={proc.returncode}): {detail}")
    return proc.returncode, proc.stdout, proc.stderr, elapsed_ms


def discover_kido_binary(explicit: str | None) -> str:
    if explicit:
        path = os.path.abspath(explicit)
        if not os.path.isfile(path) or not os.access(path, os.X_OK):
            raise FileNotFoundError(f"kido binary not executable: {path}")
        return path
    repo_root = pathlib.Path(__file__).resolve().parents[2]
    candidates = [
        repo_root / "bin" / "kido",
        pathlib.Path.cwd() / "bin" / "kido",
    ]
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    found = shutil.which("kido")
    if found:
        return found
    raise FileNotFoundError("kido binary not found; pass --kido /path/to/kido")


def discover_sibling_binary(kido_bin: str, name: str, explicit: str | None = None) -> str | None:
    if explicit:
        path = os.path.abspath(explicit)
        if not os.path.isfile(path) or not os.access(path, os.X_OK):
            raise FileNotFoundError(f"{name} binary not executable: {path}")
        return path
    kido_dir = os.path.dirname(os.path.abspath(kido_bin))
    for cand in (
        os.path.join(kido_dir, name),
        os.path.join(os.path.dirname(kido_dir), "libexec", "kido", name),
    ):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return shutil.which(name)


def build_kido_env(
    home: str,
    *,
    vmm_bin: str | None = None,
    backend: str | None = None,
) -> dict[str, str]:
    env = os.environ.copy()
    env["KIDO_HOME"] = home
    for key in ("KIDO_OFFLINE", "KIDO_NET_EGRESS", "KIDO_ISOLATION"):
        env.pop(key, None)
    if vmm_bin:
        if platform.system() == "Darwin":
            env["KIDO_VMM_HVF"] = vmm_bin
        else:
            env["KIDO_VMM"] = vmm_bin
    if backend:
        env["KIDO_BACKEND"] = backend
    return env


def daemon_rpc(sock_path: str, payload: dict[str, Any], timeout: float = 45.0) -> dict[str, Any]:
    """Send a single JSON-line RPC to kido-d over Unix domain socket."""
    raw_req = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(sock_path)
        sock.sendall(raw_req)
        chunks = bytearray()
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.extend(chunk)
            if b"\n" in chunk or len(chunks) > MAX_RPC_BYTES:
                break
    finally:
        sock.close()
    line = bytes(chunks).split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
    if not line:
        raise RuntimeError(f"empty reply from kido-d at {sock_path}")
    return json.loads(line)


class SlotDaemonController:
    """Lifecycle controller for an isolated kido-d instance."""

    def __init__(
        self,
        kido_bin: str,
        kidod_bin: str | None,
        home: str,
        env: dict[str, str],
        *,
        pool_size: int,
        cpus: int,
        max_ram_mib: int,
        vmm_bin: str | None = None,
    ) -> None:
        self.kido_bin = kido_bin
        self.kidod_bin = kidod_bin
        self.home = home
        self.env = env
        self.pool_size = max(1, pool_size)
        self.cpus = cpus
        self.max_ram_mib = max(1024, max_ram_mib)
        self.vmm_bin = vmm_bin
        self.sock_path = daemon_socket_path(home)
        self.proc: subprocess.Popen[str] | None = None
        self.log_path = os.path.join(home, "kido-d-rollout.log")

    def start(self) -> None:
        if os.path.lexists(self.sock_path):
            try:
                os.unlink(self.sock_path)
            except OSError:
                pass
        if self.kidod_bin:
            cmd = [
                self.kidod_bin,
                "--home",
                self.home,
                "--pool-size",
                str(self.pool_size),
                "--shapes",
                str(self.cpus),
                "--max-ram-mib",
                str(self.max_ram_mib),
            ]
        else:
            cmd = [
                self.kido_bin,
                "daemon",
                "start",
                "--home",
                self.home,
                "--pool-size",
                str(self.pool_size),
                "--shapes",
                str(self.cpus),
                "--max-ram-mib",
                str(self.max_ram_mib),
            ]
        if self.vmm_bin:
            cmd.extend(["--vmm", self.vmm_bin])

        with open(self.log_path, "w", encoding="utf-8") as log_fh:
            self.proc = subprocess.Popen(
                cmd,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                text=True,
                env=self.env,
            )

        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                tail = pathlib.Path(self.log_path).read_text(encoding="utf-8", errors="replace")[-1200:]
                raise RuntimeError(f"kido-d exited early (rc={self.proc.returncode}): {tail}")
            if os.path.exists(self.sock_path):
                try:
                    resp = daemon_rpc(self.sock_path, {"op": "status"}, timeout=3.0)
                    if resp.get("ok") and (resp.get("status") or {}).get("pid", 0) > 0:
                        return
                except Exception:
                    pass
            time.sleep(0.04)
        self.stop()
        raise RuntimeError(f"kido-d failed to become ready at {self.sock_path}")

    def prewarm(self, source: str) -> None:
        resp = daemon_rpc(self.sock_path, {"op": "prewarm", "source": source}, timeout=20.0)
        if not resp.get("ok"):
            raise RuntimeError(f"kido-d prewarm({source}) failed: {resp.get('error')}")

    def wait_warm_slots(self, want: int, timeout: float = 30.0) -> int:
        target = min(want, self.pool_size)
        deadline = time.monotonic() + timeout
        have = 0
        while time.monotonic() < deadline:
            try:
                resp = daemon_rpc(self.sock_path, {"op": "status"}, timeout=5.0)
                if resp.get("ok"):
                    slots = (resp.get("status") or {}).get("warmSlots") or {}
                    have = int(slots.get(str(self.cpus), slots.get(self.cpus, 0)))
                    if have >= target:
                        return have
            except Exception:
                pass
            time.sleep(0.03)
        return have

    def fork_direct(
        self,
        source: str,
        *,
        name: str = "",
        disk_mode: str = "ephemeral",
        isolation: str = "",
        timeout: float = 120.0,
    ) -> dict[str, Any]:
        req: dict[str, Any] = {
            "op": "fork",
            "fork": {
                "source": source,
                "diskMode": disk_mode,
            },
        }
        if name:
            req["fork"]["name"] = name
        if isolation:
            req["fork"]["isolation"] = isolation
        t0 = time.monotonic()
        resp = daemon_rpc(self.sock_path, req, timeout=timeout)
        wall_ms = (time.monotonic() - t0) * 1000.0
        if not resp.get("ok") or not resp.get("fork"):
            raise RuntimeError(f"kido-d fork({source}) failed: {resp.get('error')}")
        fr = resp["fork"]
        return {
            "id": str(fr["id"]),
            "name": str(fr.get("name", "")),
            "pid": int(fr.get("pid", 0)),
            "isolation": str(fr.get("isolation", "")),
            "daemon_ms": round(int(fr.get("forkDurationNs", 0)) / 1_000_000.0, 2),
            "wall_ms": round(wall_ms, 2),
        }

    def stop(self) -> None:
        if os.path.exists(self.sock_path):
            try:
                daemon_rpc(self.sock_path, {"op": "stop"}, timeout=3.0)
            except Exception:
                pass
        if self.proc is not None and self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=10.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5.0)
        deadline = time.monotonic() + 5.0
        while os.path.exists(self.sock_path) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.proc = None


# ---------------------------------------------------------------------------
# Host and memory telemetry collectors
# ---------------------------------------------------------------------------

def probe_cpu_model() -> str:
    sys_name = platform.system()
    if sys_name == "Darwin":
        rc, out, _, _ = run_cmd(["sysctl", "-n", "machdep.cpu.brand_string"], check=False)
        if rc == 0 and out.strip():
            return out.strip()
        return f"Apple Silicon ({platform.machine()})"
    if sys_name == "Linux":
        try:
            with open("/proc/cpuinfo", "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.lower().startswith("model name") and ":" in line:
                        val = line.split(":", 1)[1].strip()
                        if val:
                            return val
        except OSError:
            pass
        for dt_path in ("/proc/device-tree/model", "/proc/device-tree/compatible"):
            try:
                raw = pathlib.Path(dt_path).read_bytes()
                parts = [p.decode("utf-8", errors="ignore").strip() for p in raw.split(b"\x00") if p]
                if parts:
                    return parts[0]
            except OSError:
                pass
    return platform.processor() or platform.machine()


def probe_host_info(kido_bin: str, env: dict[str, str], label_override: str | None) -> dict[str, Any]:
    sys_name = platform.system()
    machine = platform.machine()
    cpus = os.cpu_count() or 1
    cpu_model = probe_cpu_model()
    mem_total_mib = 0.0
    if sys_name == "Linux":
        try:
            mem = parse_meminfo_text(pathlib.Path("/proc/meminfo").read_text(encoding="utf-8"))
            mem_total_mib = round(mem.get("MemTotal", 0) / 1024.0, 1)
        except OSError:
            pass
    elif sys_name == "Darwin":
        rc, out, _, _ = run_cmd(["sysctl", "-n", "hw.memsize"], check=False)
        if rc == 0 and out.strip().isdigit():
            mem_total_mib = round(int(out.strip()) / (1024.0 * 1024.0), 1)

    _, ver_out, _, _ = run_cmd([kido_bin, "--version"], env=env, check=False)
    kido_version = ver_out.strip().splitlines()[0] if ver_out.strip() else "unknown"

    caps_target = ""
    rc_caps, caps_out, _, _ = run_cmd([kido_bin, "host", "caps", "--json"], env=env, check=False)
    if rc_caps == 0 and caps_out.strip():
        try:
            caps_json = json.loads(caps_out)
            caps_target = str(caps_json.get("target", ""))
        except json.JSONDecodeError:
            pass

    backend = env.get("KIDO_BACKEND") or ("hvf" if sys_name == "Darwin" else "kvm")
    default_label = f"{sys_name} {machine} {backend.upper()}"
    return {
        "label": label_override or default_label,
        "os": sys_name,
        "arch": machine,
        "kernel": platform.release(),
        "cpu_model": cpu_model,
        "cpus": cpus,
        "mem_total_mib": mem_total_mib,
        "backend": backend,
        "kido_version": kido_version,
        "target": caps_target,
    }


def snapshot_host_memory() -> dict[str, Any]:
    if platform.system() == "Linux":
        info = parse_meminfo_text(pathlib.Path("/proc/meminfo").read_text(encoding="utf-8"))
        return linux_used_mib_from_meminfo(info)
    if platform.system() == "Darwin":
        _, out, _, _ = run_cmd(["vm_stat"], check=False)
        return parse_macos_vm_stat_text(out)
    return {}


def inspect_container_pids(kido_bin: str, env: dict[str, str], ids: list[str]) -> dict[str, int]:
    """Fetch container ID -> host VMM PID in a single batched `kido inspect` call."""
    if not ids:
        return {}
    pid_map: dict[str, int] = {}
    batch_size = 128
    for start in range(0, len(ids), batch_size):
        chunk = ids[start:start + batch_size]
        _, out, _, _ = run_cmd(
            [kido_bin, "inspect", "--type", "container", "-f", "{{.ID}} {{.PID}}", *chunk],
            env=env,
            timeout=60.0,
        )
        for line in out.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                pid_map[parts[0]] = int(parts[1])
    return pid_map


def _read_linux_proc_files_sudo(pids: list[int], suffix: str) -> dict[int, str]:
    """Batch-read /proc/<pid>/<suffix> via non-interactive sudo -n for PR_SET_DUMPABLE=0 PIDs."""
    if suffix not in ALLOWED_PROC_SUFFIXES:
        raise ValueError(f"disallowed /proc suffix: {suffix!r}")
    if not pids or not shutil.which("sudo"):
        return {}
    rc, out, _, _ = run_cmd(
        ["sudo", "-n", sys.executable, "-c", SUDO_READ_PROC_HELPER, suffix, *(str(p) for p in pids)],
        timeout=30.0,
        check=False,
    )
    if rc != 0 or not out.strip():
        return {}
    try:
        raw = json.loads(out)
    except json.JSONDecodeError:
        return {}
    if not isinstance(raw, dict):
        return {}
    return {int(k): str(v) for k, v in raw.items() if str(k).isdigit()}


def measure_live_vm_memory(
    pids: list[int],
    ram_bin_path: str | None = None,
    *,
    allow_sudo: bool = False,
) -> dict[str, Any]:
    """Measure live physical RAM across running kido-vmm processes on Linux or macOS."""
    sys_name = platform.system()
    if sys_name == "Linux":
        totals = {
            "Rss": 0,
            "Pss": 0,
            "Shared_Clean": 0,
            "Shared_Dirty": 0,
            "Private_Clean": 0,
            "Private_Dirty": 0,
        }
        alive = 0
        per_vm_pss_mib: list[float] = []
        per_vm_priv_mib: list[float] = []
        eacces_pids: list[int] = []
        enoent_count = 0

        for pid in pids:
            path = f"/proc/{pid}/smaps_rollup"
            try:
                text = pathlib.Path(path).read_text(encoding="utf-8")
            except PermissionError:
                eacces_pids.append(pid)
                continue
            except FileNotFoundError:
                if os.path.isdir(f"/proc/{pid}"):
                    enoent_count += 1
                continue
            except OSError:
                continue
            alive += 1
            vals = parse_smaps_rollup_text(text)
            for k in totals:
                totals[k] += vals[k]
            per_vm_pss_mib.append(vals["Pss"] / 1024.0)
            per_vm_priv_mib.append(vals["Private_Dirty"] / 1024.0)

        if eacces_pids and allow_sudo:
            for _pid, text in _read_linux_proc_files_sudo(eacces_pids, "smaps_rollup").items():
                alive += 1
                vals = parse_smaps_rollup_text(text)
                for k in totals:
                    totals[k] += vals[k]
                per_vm_pss_mib.append(vals["Pss"] / 1024.0)
                per_vm_priv_mib.append(vals["Private_Dirty"] / 1024.0)

        if alive > 0:
            pss_mib = round(totals["Pss"] / 1024.0, 2)
            return {
                "method": "linux_smaps_rollup_pss",
                "alive_pids": alive,
                "physical_mib": pss_mib,
                "rss_mib": round(totals["Rss"] / 1024.0, 2),
                "pss_mib": pss_mib,
                "shared_clean_mib": round(totals["Shared_Clean"] / 1024.0, 2),
                "private_dirty_mib": round(totals["Private_Dirty"] / 1024.0, 2),
                "per_vm_physical_mib": summarize_ms(per_vm_pss_mib),
                "per_vm_private_dirty_mib": summarize_ms(per_vm_priv_mib),
            }

        # Fallback for Linux kernels without CONFIG_PROC_PAGE_MONITOR or non-root EACCES on smaps_rollup.
        if enoent_count > 0 or eacces_pids:
            rss_sum_kib = 0
            anon_sum_kib = 0
            shmem_sum_kib = 0
            max_file_kib = 0
            status_alive = 0
            per_vm_anon_mib: list[float] = []
            status_texts: dict[int, str] = {}
            status_eacces: list[int] = []
            for pid in pids:
                try:
                    status_texts[pid] = pathlib.Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
                except PermissionError:
                    status_eacces.append(pid)
                except OSError:
                    pass
            if status_eacces and allow_sudo:
                status_texts.update(_read_linux_proc_files_sudo(status_eacces, "status"))
            for _pid, text in status_texts.items():
                sv = parse_proc_status_rss_kib(text)
                if sv["VmRSS"] <= 0:
                    continue
                status_alive += 1
                rss_sum_kib += sv["VmRSS"]
                anon_sum_kib += sv["RssAnon"]
                shmem_sum_kib += sv["RssShmem"]
                if sv["RssFile"] > max_file_kib:
                    max_file_kib = sv["RssFile"]
                per_vm_anon_mib.append(sv["RssAnon"] / 1024.0)
            if status_alive > 0:
                if ram_bin_path is not None:
                    phys_kib = anon_sum_kib + shmem_sum_kib + max_file_kib
                    method = "linux_proc_status_rss_split"
                else:
                    phys_kib = rss_sum_kib
                    method = "linux_proc_status_rss_anon"
                phys_mib = round(phys_kib / 1024.0, 2)
                return {
                    "method": method,
                    "alive_pids": status_alive,
                    "physical_mib": phys_mib,
                    "rss_mib": round(rss_sum_kib / 1024.0, 2),
                    "private_dirty_mib": round(anon_sum_kib / 1024.0, 2),
                    "shared_file_peak_mib": round(max_file_kib / 1024.0, 2),
                    "per_vm_physical_mib": summarize_ms(per_vm_anon_mib),
                }

        return {
            "method": "linux_smaps_rollup_pss",
            "alive_pids": 0,
            "physical_mib": 0.0,
            "rss_mib": 0.0,
            "pss_mib": 0.0,
            "shared_clean_mib": 0.0,
            "private_dirty_mib": 0.0,
            "per_vm_physical_mib": summarize_ms([]),
            "per_vm_private_dirty_mib": summarize_ms([]),
        }

    if sys_name == "Darwin":
        live_pids: list[int] = []
        rss_kib: list[int] = []
        if pids:
            pid_csv = ",".join(str(p) for p in pids)
            _, ps_out, _, _ = run_cmd(["ps", "-o", "pid=,rss=", "-p", pid_csv], check=False)
            for line in ps_out.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                    live_pids.append(int(parts[0]))
                    rss_kib.append(int(parts[1]))
        fp_info: dict[str, Any] = {
            "process_count": 0,
            "dedup_footprint_mib": 0.0,
            "sum_phys_footprint_mib": 0.0,
            "sum_footprint_mib": 0.0,
            "per_vm_phys_footprint_mib": summarize_ms([]),
        }
        if live_pids:
            fd, tmp_json = tempfile.mkstemp(prefix="kido-rollout-fp-", suffix=".json")
            os.close(fd)
            try:
                cmd = ["footprint", "-f", "bytes", "--noCategories", "-j", tmp_json]
                for pid in live_pids:
                    cmd.extend(["-p", str(pid)])
                rc_fp, _, _, _ = run_cmd(cmd, timeout=90.0, check=False)
                if rc_fp == 0 and os.path.exists(tmp_json) and os.path.getsize(tmp_json) > 0:
                    try:
                        fp_raw = json.loads(pathlib.Path(tmp_json).read_text(encoding="utf-8"))
                        fp_info = parse_macos_footprint_json(fp_raw)
                    except (json.JSONDecodeError, OSError):
                        pass
            finally:
                try:
                    os.unlink(tmp_json)
                except OSError:
                    pass
        ram_file_mib = 0.0
        if ram_bin_path and os.path.exists(ram_bin_path):
            st = os.stat(ram_bin_path)
            ram_file_mib = round((st.st_blocks * 512.0) / (1024.0 * 1024.0), 2)
        phys_sum = float(fp_info["sum_phys_footprint_mib"])
        rss_total_mib = round(sum(rss_kib) / 1024.0, 2)
        # Conservative physical total: per-VM private phys_footprint + single shared snapshot ram.bin.
        physical_mib = round(phys_sum + ram_file_mib, 2) if phys_sum > 0 else rss_total_mib
        return {
            "method": "macos_phys_footprint_plus_shared_ram",
            "alive_pids": len(live_pids),
            "physical_mib": physical_mib,
            "phys_footprint_mib": phys_sum,
            "dedup_footprint_mib": fp_info["dedup_footprint_mib"],
            "shared_ram_file_mib": ram_file_mib,
            "rss_mib": rss_total_mib,
            "per_vm_physical_mib": fp_info["per_vm_phys_footprint_mib"],
        }

    return {"method": "unsupported", "alive_pids": 0, "physical_mib": 0.0}


def probe_pr_sched_core_cookie(pid: int) -> dict[str, Any]:
    """Query Linux PR_SCHED_CORE cookie for a PID via ctypes libc.prctl."""
    if platform.system() != "Linux":
        return {"supported": False, "reason": "non-linux"}
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        prctl = libc.prctl
        prctl.argtypes = [
            ctypes.c_int,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        prctl.restype = ctypes.c_int
        cookie = ctypes.c_uint64(0)
        rc = prctl(
            PR_SCHED_CORE,
            PR_SCHED_CORE_GET,
            ctypes.c_ulong(pid),
            PIDTYPE_PID,
            ctypes.addressof(cookie),
        )
        if rc == 0:
            return {
                "supported": True,
                "cookie_hex": f"0x{cookie.value:016x}",
                "nonzero": cookie.value != 0,
            }
        err = ctypes.get_errno()
        return {
            "supported": False,
            "errno": err,
            "reason": errno_mod.errorcode.get(err, str(err)),
        }
    except Exception as exc:
        return {"supported": False, "reason": str(exc)}


def probe_linux_pid_hardening(pid: int, *, allow_sudo: bool = False) -> dict[str, Any]:
    """Inspect Linux /proc/<pid> hardening telemetry for a live microVM."""
    result: dict[str, Any] = {
        "pid": pid,
        "non_root_maps_eacces": False,
        "privileged_probe": False,
    }
    if platform.system() != "Linux" or pid <= 0:
        return result

    is_root = os.geteuid() == 0
    maps_path = f"/proc/{pid}/maps"
    try:
        pathlib.Path(maps_path).read_text(encoding="utf-8")
        direct_readable = True
    except PermissionError:
        direct_readable = False
        result["non_root_maps_eacces"] = True
    except OSError:
        direct_readable = False

    if direct_readable or is_root:
        result["privileged_probe"] = is_root or direct_readable
        try:
            smaps_text = pathlib.Path(f"/proc/{pid}/smaps").read_text(encoding="utf-8")
            result["smaps"] = parse_smaps_guest_vma(smaps_text)
        except OSError:
            try:
                maps_text = pathlib.Path(maps_path).read_text(encoding="utf-8")
                result["smaps"] = {
                    "ram_bin_vmas": count_ram_bin_vmas_in_maps(maps_text),
                    "guest_vma": None,
                }
            except OSError:
                pass
        try:
            status_text = pathlib.Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
            result["status"] = parse_proc_status_text(status_text)
            result["status_rss_kib"] = parse_proc_status_rss_kib(status_text)
        except OSError:
            pass
        try:
            limits_text = pathlib.Path(f"/proc/{pid}/limits").read_text(encoding="utf-8")
            for line in limits_text.splitlines():
                if line.startswith("Max core file size"):
                    result["max_core_file_size"] = " ".join(line.split()[4:])
        except OSError:
            pass
        result["sched_core"] = probe_pr_sched_core_cookie(pid)
        return result

    if allow_sudo and shutil.which("sudo"):
        rc, out, _, _ = run_cmd(
            ["sudo", "-n", sys.executable, "-c", SUDO_PROBE_HARDENING_HELPER, str(pid)],
            timeout=15.0,
            check=False,
        )
        if rc == 0 and out.strip():
            try:
                raw = json.loads(out)
            except json.JSONDecodeError:
                return result
            result["privileged_probe"] = True
            if raw.get("smaps"):
                result["smaps"] = parse_smaps_guest_vma(raw["smaps"])
            elif raw.get("maps"):
                result["smaps"] = {
                    "ram_bin_vmas": count_ram_bin_vmas_in_maps(raw["maps"]),
                    "guest_vma": None,
                }
            if raw.get("status"):
                result["status"] = parse_proc_status_text(raw["status"])
                result["status_rss_kib"] = parse_proc_status_rss_kib(raw["status"])
            for line in str(raw.get("limits", "")).splitlines():
                if line.startswith("Max core file size"):
                    result["max_core_file_size"] = " ".join(line.split()[4:])
            result["sched_core"] = raw.get("sched_core") or {"supported": False, "reason": "missing"}
    return result


# ---------------------------------------------------------------------------
# Cleanup helper
# ---------------------------------------------------------------------------

def remove_containers_parallel(
    kido_bin: str,
    env: dict[str, str],
    ids: list[str],
    workers: int = 16,
) -> float:
    """Force-remove containers concurrently and return wall-clock duration in ms."""
    if not ids:
        return 0.0
    t0 = time.monotonic()
    chunk_size = max(1, min(8, math.ceil(len(ids) / max(1, workers))))
    chunks = [ids[i:i + chunk_size] for i in range(0, len(ids), chunk_size)]
    with ThreadPoolExecutor(max_workers=min(workers, len(chunks))) as pool:
        futs = [
            pool.submit(run_cmd, [kido_bin, "rm", "-f", *chunk], env=env, timeout=180.0, check=False)
            for chunk in chunks
        ]
        for fut in futs:
            fut.result()
    return round((time.monotonic() - t0) * 1000.0, 2)


def cleanup_kido_home(kido_bin: str, env: dict[str, str], image_tag: str | None = None) -> None:
    try:
        _, out, _, _ = run_cmd([kido_bin, "ps", "-aq"], env=env, timeout=30.0, check=False)
        cids = [line.strip() for line in out.splitlines() if line.strip()]
        if cids:
            remove_containers_parallel(kido_bin, env, cids, workers=16)
    except (subprocess.TimeoutExpired, OSError):
        pass
    try:
        _, sout, _, _ = run_cmd([kido_bin, "snapshot", "ls", "-q"], env=env, timeout=30.0, check=False)
        snaps = [line.strip() for line in sout.splitlines() if line.strip()]
        if snaps:
            run_cmd([kido_bin, "snapshot", "rm", *snaps], env=env, timeout=60.0, check=False)
    except (subprocess.TimeoutExpired, OSError):
        pass
    if image_tag:
        try:
            run_cmd([kido_bin, "rmi", "-f", image_tag], env=env, timeout=30.0, check=False)
        except (subprocess.TimeoutExpired, OSError):
            pass


# ---------------------------------------------------------------------------
# Benchmark Workloads
# ---------------------------------------------------------------------------

def run_burst_fanout_workload(
    kido_bin: str,
    env: dict[str, str],
    home: str,
    daemon: SlotDaemonController,
    snap_name: str,
    burst_sizes: list[int],
    mem_mb: int,
    cpus: int,
) -> dict[str, Any]:
    """Workload 1: Concurrent microVM burst fanout with live urandom & CoW RAM accounting."""
    print(f"\n==> [Workload 1] Massive Concurrent MicroVM Burst Fanout ({burst_sizes}, {mem_mb} MiB / {cpus} vCPU)")
    ram_bin_path = os.path.join(home, "snapshots", snap_name, "ram.bin")
    daemon.prewarm(snap_name)

    # Measure single warm fork baseline (N=10) through kido-d direct RPC.
    single_daemon_ms: list[float] = []
    single_wall_ms: list[float] = []
    for i in range(12):
        daemon.wait_warm_slots(1, timeout=20.0)
        fr = daemon.fork_direct(snap_name, disk_mode="ephemeral")
        if i >= 2:
            single_daemon_ms.append(fr["daemon_ms"])
            single_wall_ms.append(fr["wall_ms"])
        run_cmd([kido_bin, "rm", "-f", fr["id"]], env=env, check=False)

    single_summary = {
        "daemon_ms": summarize_ms(single_daemon_ms),
        "wall_ms": summarize_ms(single_wall_ms),
    }
    print(
        f"    Single warm fork (N={len(single_daemon_ms)}): "
        f"daemon p50={single_summary['daemon_ms']['p50']} ms "
        f"(p95={single_summary['daemon_ms']['p95']} ms), "
        f"wall p50={single_summary['wall_ms']['p50']} ms"
    )

    exec_workers = min(32, max(8, (os.cpu_count() or 8) * 2))
    runs: list[dict[str, Any]] = []

    for count in burst_sizes:
        prefix = f"burst-{count}"
        daemon.wait_warm_slots(min(count, daemon.pool_size), timeout=45.0)
        time.sleep(0.25)
        host_mem_before = snapshot_host_memory()

        fork_timeout = max(120.0, count * 1.5)
        _, fork_out, _, fork_wall_ms = run_cmd(
            [
                kido_bin,
                "fork",
                "--count",
                str(count),
                "--name-prefix",
                prefix,
                "--disk-mode=ephemeral",
                "--json",
                snap_name,
            ],
            env=env,
            timeout=fork_timeout,
        )
        forked_rows = json.loads(fork_out)
        ids = [str(row["id"]) for row in forked_rows]
        if len(ids) != count:
            raise RuntimeError(f"burst {count}: expected {count} forked containers, got {len(ids)}")

        pid_map = inspect_container_pids(kido_bin, env, ids)
        pids = [pid_map[cid] for cid in ids if cid in pid_map]

        mem_pre_exec = measure_live_vm_memory(pids, ram_bin_path=ram_bin_path)
        host_mem_after_fork = snapshot_host_memory()

        # Verify all N live microVMs concurrently while ALL N remain running.
        def _verify_vm(idx_cid: tuple[int, str]) -> dict[str, Any]:
            idx, cid = idx_cid
            token = f"vm-{count}-{idx}"
            guest_cmd = (
                f"seed=$(cat /tmp/rollout_seed.txt 2>/dev/null || true); "
                f"printf '%s' '{token}' > /tmp/vm_token; "
                f"got=$(cat /tmp/vm_token 2>/dev/null || true); "
                f"rng=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \\n'); "
                f"printf '%s|%s|%s\\n' \"$seed\" \"$got\" \"$rng\""
            )
            rc, out, err, ms = run_cmd(
                [kido_bin, "exec", cid, "/bin/sh", "-c", guest_cmd],
                env=env,
                timeout=60.0,
                check=False,
            )
            line = out.strip().splitlines()[-1] if out.strip() else ""
            parts = line.split("|")
            seed_ok = rc == 0 and len(parts) == 3 and parts[0] == "rollout-seed-ok"
            iso_ok = rc == 0 and len(parts) == 3 and parts[1] == token
            rng_hex = parts[2] if len(parts) == 3 else ""
            rng_valid = rc == 0 and len(rng_hex) == 32 and all(c in "0123456789abcdef" for c in rng_hex)
            return {
                "cid": cid,
                "ok": seed_ok and iso_ok and rng_valid,
                "seed_ok": seed_ok,
                "iso_ok": iso_ok,
                "rng_hex": rng_hex if rng_valid else "",
                "exec_ms": ms,
                "err": err.strip() if rc != 0 else "",
            }

        t_ver0 = time.monotonic()
        verify_results: list[dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=exec_workers) as pool:
            futs = [pool.submit(_verify_vm, item) for item in enumerate(ids)]
            for fut in as_completed(futs):
                verify_results.append(fut.result())
        verify_wall_ms = round((time.monotonic() - t_ver0) * 1000.0, 2)

        mem_post_exec = measure_live_vm_memory(pids, ram_bin_path=ram_bin_path)
        host_mem_post_exec = snapshot_host_memory()

        exec_ok_count = sum(1 for r in verify_results if r["ok"])
        unique_rng = len({r["rng_hex"] for r in verify_results if r["rng_hex"]})
        destroy_ms = remove_containers_parallel(kido_bin, env, ids, workers=16)

        logical_mib = float(count * mem_mb)
        phys_pre_mib = float(mem_pre_exec.get("physical_mib", 0.0))
        phys_post_mib = float(mem_post_exec.get("physical_mib", 0.0))
        cow_ratio_pre = compute_cow_ratio(logical_mib, phys_pre_mib)
        cow_ratio_post = compute_cow_ratio(logical_mib, phys_post_mib)
        ms_per_vm = round(fork_wall_ms / count, 2)
        vms_per_sec = compute_vms_per_sec(count, fork_wall_ms)

        host_delta_fork_mib = 0.0
        host_delta_post_mib = 0.0
        if "free_used_mib" in host_mem_before:
            host_delta_fork_mib = round(
                host_mem_after_fork["free_used_mib"] - host_mem_before["free_used_mib"], 2
            )
            host_delta_post_mib = round(
                host_mem_post_exec["free_used_mib"] - host_mem_before["free_used_mib"], 2
            )
        elif "available_mib" in host_mem_before:
            host_delta_fork_mib = round(
                host_mem_before["available_mib"] - host_mem_after_fork["available_mib"], 2
            )
            host_delta_post_mib = round(
                host_mem_before["available_mib"] - host_mem_post_exec["available_mib"], 2
            )

        entry = {
            "count": count,
            "guest_mem_mib": mem_mb,
            "logical_ram_mib": logical_mib,
            "logical_ram_gib": round(logical_mib / 1024.0, 2),
            "fork_wall_ms": round(fork_wall_ms, 2),
            "ms_per_vm": ms_per_vm,
            "vms_per_sec": vms_per_sec,
            "verify_wall_ms": verify_wall_ms,
            "exec_pass": exec_ok_count,
            "unique_urandom": unique_rng,
            "all_passed": exec_ok_count == count and unique_rng == count,
            "memory_pre_exec": mem_pre_exec,
            "memory_post_exec": mem_post_exec,
            "cow_ratio_pre_exec": cow_ratio_pre,
            "cow_ratio_post_exec": cow_ratio_post,
            "host_mem_delta_fork_mib": host_delta_fork_mib,
            "host_mem_delta_post_exec_mib": host_delta_post_mib,
            "destroy_ms": destroy_ms,
        }
        runs.append(entry)
        print(
            f"    Burst {count:>3d}: fork={fork_wall_ms:>7.1f} ms ({ms_per_vm:>5.2f} ms/VM, "
            f"{vms_per_sec:>6.1f} VMs/s) | logical={logical_mib/1024:.1f} GiB -> "
            f"phys={phys_pre_mib:.1f} MiB ({cow_ratio_pre:.1f}x CoW) | "
            f"exec={exec_ok_count}/{count}, rng={unique_rng}/{count} | rm={destroy_ms:.0f} ms"
        )
        if not entry["all_passed"]:
            bad = [r for r in verify_results if not r["ok"]][:3]
            raise RuntimeError(f"burst {count} verification failed ({exec_ok_count}/{count}): {bad}")

    return {
        "guest_mem_mib": mem_mb,
        "guest_cpus": cpus,
        "pool_size": daemon.pool_size,
        "single_warm_fork": single_summary,
        "runs": runs,
    }


def _seed_coding_agent_repo(
    kido_bin: str,
    env: dict[str, str],
    base_ctr: str,
    allow_apk: bool,
) -> str:
    """Install git+python3+sqlite3 if available, seed /workspace/repo, and return toolchain name."""
    has_tools_rc, _, _, _ = run_cmd(
        [kido_bin, "exec", base_ctr, "/bin/sh", "-c", "command -v git && command -v python3 && command -v sqlite3"],
        env=env,
        check=False,
    )
    use_rich = has_tools_rc == 0
    if not use_rich and allow_apk:
        apk_rc, _, _, _ = run_cmd(
            [
                kido_bin,
                "exec",
                base_ctr,
                "/bin/sh",
                "-c",
                "command -v apk >/dev/null 2>&1 && apk add --no-cache -q git python3 sqlite",
            ],
            env=env,
            timeout=180.0,
            check=False,
        )
        if apk_rc == 0:
            check_rc, _, _, _ = run_cmd(
                [kido_bin, "exec", base_ctr, "/bin/sh", "-c", "command -v git && command -v python3 && command -v sqlite3"],
                env=env,
                check=False,
            )
            use_rich = check_rc == 0

    if use_rich:
        setup_py = r'''
import os, sqlite3, subprocess, sys

repo_dir = "/workspace/repo"
os.makedirs(repo_dir, exist_ok=True)
with open(os.path.join(repo_dir, "calc.py"), "w", encoding="utf-8") as fh:
    fh.write(sys.argv[1])
with open(os.path.join(repo_dir, "test_calc.py"), "w", encoding="utf-8") as fh:
    fh.write(sys.argv[2])
with open("/workspace/run_branch.py", "w", encoding="utf-8") as fh:
    fh.write(sys.argv[3])

db_path = os.path.join(repo_dir, "ledger.db")
if os.path.exists(db_path):
    os.unlink(db_path)
conn = sqlite3.connect(db_path)
conn.execute("CREATE TABLE audits (id INTEGER PRIMARY KEY AUTOINCREMENT, branch_id TEXT, score INTEGER)")
conn.executemany(
    "INSERT INTO audits (branch_id, score) VALUES (?, ?)",
    [(f"seed-{i:03d}", i) for i in range(200)],
)
conn.commit()
conn.close()

os.chdir(repo_dir)
subprocess.run(["git", "init", "-q"], check=True)
subprocess.run(["git", "config", "user.name", "Rollout Agent"], check=True)
subprocess.run(["git", "config", "user.email", "agent@example.invalid"], check=True)
subprocess.run(["git", "add", "calc.py", "test_calc.py"], check=True)
subprocess.run(["git", "commit", "-q", "-m", "initial baseline repo"], check=True)
'''
        run_cmd(
            [
                kido_bin,
                "exec",
                base_ctr,
                "python3",
                "-c",
                setup_py,
                REPO_CALC_PY,
                REPO_TEST_CALC_PY,
                AGENT_BRANCH_PY,
            ],
            env=env,
            timeout=60.0,
        )
        return "git+python3+sqlite3"

    # POSIX sh fallback when offline or non-Alpine without git/python3/sqlite3.
    posix_setup = r'''
set -eu
mkdir -p /workspace/repo
cat > /workspace/repo/calc.sh <<'EOF'
#!/bin/sh
eval_plan() {
  echo $(( ( $1 * (100 - $2) ) / 100 - 1 ))
}
EOF
cat > /workspace/repo/test_calc.sh <<'EOF'
#!/bin/sh
set -eu
. /workspace/repo/calc.sh
got="$(eval_plan 140 10)"
[ "$got" -eq 126 ]
EOF
chmod +x /workspace/repo/calc.sh /workspace/repo/test_calc.sh
: > /workspace/repo/ledger.csv
i=0
while [ "$i" -lt 200 ]; do
  printf 'seed-%03d,%d\n' "$i" "$i" >> /workspace/repo/ledger.csv
  i=$((i + 1))
done
'''
    run_cmd([kido_bin, "exec", base_ctr, "/bin/sh", "-c", posix_setup], env=env, timeout=60.0)
    run_cmd(
        [
            kido_bin,
            "exec",
            base_ctr,
            "/bin/sh",
            "-c",
            "printf '%s\\n' \"$1\" > /workspace/run_branch.sh && chmod +x /workspace/run_branch.sh",
            "sh",
            POSIX_AGENT_BRANCH_SH,
        ],
        env=env,
        timeout=30.0,
    )
    return "posix-sh"


def run_coding_agent_workload(
    kido_bin: str,
    env: dict[str, str],
    home: str,
    daemon: SlotDaemonController,
    image_tag: str,
    branch_counts: list[int],
    mem_mb: int,
    cpus: int,
    allow_apk: bool,
) -> dict[str, Any]:
    """Workload 2: Coding-agent parallel rollout tree with divergent edits & unit tests."""
    print(f"\n==> [Workload 2] Coding-Agent Multi-Branch Rollout Tree (branches={branch_counts})")
    base_ctr = "agent-repo-base"
    snap_name = "agent-repo-snap"
    run_cmd([kido_bin, "rm", "-f", base_ctr], env=env, check=False)
    run_cmd([kido_bin, "snapshot", "rm", snap_name], env=env, check=False)

    _, _, _, boot_ms = run_cmd(
        [
            kido_bin,
            "run",
            "-d",
            "--name",
            base_ctr,
            "-m",
            f"{mem_mb}M",
            "--cpus",
            str(cpus),
            "--disk-mode=ephemeral",
            image_tag,
            "/bin/sleep",
            "1800",
        ],
        env=env,
        timeout=120.0,
    )
    t_seed0 = time.monotonic()
    toolchain = _seed_coding_agent_repo(kido_bin, env, base_ctr, allow_apk=allow_apk)
    seed_ms = round((time.monotonic() - t_seed0) * 1000.0, 2)

    _, _, _, snap_ms = run_cmd([kido_bin, "snapshot", "create", base_ctr, snap_name], env=env, timeout=120.0)
    run_cmd([kido_bin, "rm", "-f", base_ctr], env=env, check=False)
    daemon.prewarm(snap_name)

    ram_bin_path = os.path.join(home, "snapshots", snap_name, "ram.bin")
    exec_workers = min(32, max(8, (os.cpu_count() or 8) * 2))
    runs: list[dict[str, Any]] = []

    try:
        for branches in branch_counts:
            prefix = f"agent-b{branches}"
            daemon.wait_warm_slots(min(branches, daemon.pool_size), timeout=45.0)
            time.sleep(0.2)

            t_e2e0 = time.monotonic()
            _, fork_out, _, fork_wall_ms = run_cmd(
                [
                    kido_bin,
                    "fork",
                    "--count",
                    str(branches),
                    "--name-prefix",
                    prefix,
                    "--disk-mode=ephemeral",
                    "--json",
                    snap_name,
                ],
                env=env,
                timeout=max(120.0, branches * 2.0),
            )
            forked_rows = json.loads(fork_out)
            ids = [str(row["id"]) for row in forked_rows]

            def _run_branch(idx_cid: tuple[int, str]) -> dict[str, Any]:
                idx, cid = idx_cid
                branch_id = f"b{idx + 1:03d}"
                # 75% valid candidate patches, 25% intentionally faulty patches.
                should_fix = "1" if (idx % 4) != 3 else "0"
                if toolchain == "git+python3+sqlite3":
                    argv = [kido_bin, "exec", cid, "python3", "/workspace/run_branch.py", branch_id, should_fix]
                else:
                    argv = [kido_bin, "exec", cid, "/bin/sh", "/workspace/run_branch.sh", branch_id, should_fix]
                t_b0 = time.monotonic()
                _, out, _, _ = run_cmd(argv, env=env, timeout=90.0)
                branch_exec_ms = round((time.monotonic() - t_b0) * 1000.0, 2)
                payload = json.loads(out.strip().splitlines()[-1])
                payload["exec_ms"] = branch_exec_ms
                return payload

            t_exec0 = time.monotonic()
            branch_results: list[dict[str, Any]] = []
            with ThreadPoolExecutor(max_workers=exec_workers) as pool:
                futs = [pool.submit(_run_branch, item) for item in enumerate(ids)]
                for fut in as_completed(futs):
                    branch_results.append(fut.result())
            exec_wall_ms = round((time.monotonic() - t_exec0) * 1000.0, 2)
            e2e_wall_ms = round((time.monotonic() - t_e2e0) * 1000.0, 2)

            pid_map = inspect_container_pids(kido_bin, env, ids)
            pids = [pid_map[cid] for cid in ids if cid in pid_map]
            live_mem = measure_live_vm_memory(pids, ram_bin_path=ram_bin_path)
            destroy_ms = remove_containers_parallel(kido_bin, env, ids, workers=16)

            distinct_commits = len({r["git_head_sha"] for r in branch_results})
            distinct_rng = len({r["urandom_hex"] for r in branch_results if len(r["urandom_hex"]) == 32})
            expected_pass_n = sum(1 for r in branch_results if r["expected_pass"])
            expected_fail_n = branches - expected_pass_n
            actual_pass_n = sum(1 for r in branch_results if r["tests_passed"])
            exact_verdict_matches = sum(
                1 for r in branch_results if bool(r["tests_passed"]) == bool(r["expected_pass"])
            )
            sibling_leaks = sum(int(r["sibling_leak_count"]) for r in branch_results)
            sqlite_isolated = all(
                int(r["sqlite_row_count"]) == 201 and r["sqlite_own_tags"] == [r["branch_id"]]
                for r in branch_results
            )
            logical_mib = float(branches * mem_mb)
            phys_mib = float(live_mem.get("physical_mib", 0.0))

            entry = {
                "branches": branches,
                "toolchain": toolchain,
                "fork_wall_ms": round(fork_wall_ms, 2),
                "exec_wall_ms": exec_wall_ms,
                "end_to_end_ms": e2e_wall_ms,
                "ms_per_branch": round(e2e_wall_ms / branches, 2),
                "branches_per_sec": compute_vms_per_sec(branches, e2e_wall_ms),
                "per_branch_exec_ms": summarize_ms([float(r["exec_ms"]) for r in branch_results]),
                "distinct_commits": distinct_commits,
                "distinct_urandom": distinct_rng,
                "expected_pass_branches": expected_pass_n,
                "expected_fail_branches": expected_fail_n,
                "actual_pass_branches": actual_pass_n,
                "verdict_matches": exact_verdict_matches,
                "sibling_leak_count": sibling_leaks,
                "sqlite_isolated": sqlite_isolated,
                "isolation_verified": (
                    distinct_commits == branches
                    and distinct_rng == branches
                    and exact_verdict_matches == branches
                    and sibling_leaks == 0
                    and sqlite_isolated
                ),
                "memory": live_mem,
                "cow_ratio": compute_cow_ratio(logical_mib, phys_mib),
                "destroy_ms": destroy_ms,
            }
            runs.append(entry)
            print(
                f"    Agent {branches:>2d} branches ({toolchain}): "
                f"fork={fork_wall_ms:.1f} ms + edit/test={exec_wall_ms:.1f} ms = "
                f"e2e={e2e_wall_ms:.1f} ms ({entry['ms_per_branch']:.1f} ms/branch) | "
                f"commits={distinct_commits}/{branches}, verdicts={exact_verdict_matches}/{branches}, "
                f"leaks={sibling_leaks}, phys={phys_mib:.1f} MiB ({entry['cow_ratio']:.1f}x CoW)"
            )
            if not entry["isolation_verified"]:
                raise RuntimeError(f"coding-agent isolation check failed for {branches} branches: {entry}")
    finally:
        run_cmd([kido_bin, "snapshot", "rm", snap_name], env=env, check=False)

    return {
        "toolchain": toolchain,
        "base_boot_ms": round(boot_ms, 2),
        "repo_seed_ms": seed_ms,
        "snapshot_ms": round(snap_ms, 2),
        "runs": runs,
    }


def run_cow3_deep_chain_workload(
    kido_bin: str,
    env: dict[str, str],
    daemon: SlotDaemonController,
    image_tag: str,
    chain_depth: int,
    seg_size: str,
    payload_kib: int,
    mem_mb: int,
    cpus: int,
) -> dict[str, Any]:
    """Workload 3: Deep KIDOCOW3 nested rollout chain, O(1) intermediate deletes, and GC/compact."""
    print(
        f"\n==> [Workload 3] Deep KIDOCOW3 Rollout Chain "
        f"(depth=1..{chain_depth}, seg_max={seg_size}, payload={payload_kib} KiB/depth)"
    )
    ctr_prefix = "cow3-roll-c"
    snap_prefix = "cow3-roll-s"
    cur_ctr = f"{ctr_prefix}0"
    created_snaps: list[str] = []
    live_ctr: str | None = None

    try:
        run_cmd([kido_bin, "rm", "-f", cur_ctr], env=env, check=False)
        _, _, _, boot_ms = run_cmd(
            [
                kido_bin,
                "run",
                "-d",
                "--name",
                cur_ctr,
                "-m",
                f"{mem_mb}M",
                "--cpus",
                str(cpus),
                "--disk-mode=persistent",
                "--disk-opt",
                f"segment_max_bytes={seg_size}",
                image_tag,
                "/bin/sleep",
                "3600",
            ],
            env=env,
            timeout=120.0,
        )
        live_ctr = cur_ctr
        _, insp0_out, _, _ = run_cmd([kido_bin, "disk", "inspect", "--json", cur_ctr], env=env)
        insp0 = json.loads(insp0_out)[0]
        if insp0.get("format") != "KIDOCOW3":
            raise RuntimeError(f"expected KIDOCOW3 persistent disk, got: {insp0}")

        # Seed depth 0 marker and initial overwritten payload.
        run_cmd(
            [
                kido_bin,
                "exec",
                cur_ctr,
                "/bin/sh",
                "-c",
                (
                    f"mkdir -p /var/cow3-rollout && echo depth-0 > /var/cow3-rollout/d0 && "
                    f"dd if=/dev/urandom of=/var/cow3-rollout/state.bin bs=1024 count={payload_kib} 2>/dev/null && sync"
                ),
            ],
            env=env,
            timeout=60.0,
        )

        depth_points: list[dict[str, Any]] = []
        last_state_sha = ""
        for depth in range(1, chain_depth + 1):
            snap_name = f"{snap_prefix}{depth}"
            next_ctr = f"{ctr_prefix}{depth}"
            _, _, _, snap_ms = run_cmd(
                [kido_bin, "snapshot", "create", cur_ctr, snap_name],
                env=env,
                timeout=120.0,
            )
            created_snaps.append(snap_name)

            daemon.wait_warm_slots(1, timeout=20.0)
            fr = daemon.fork_direct(snap_name, name=next_ctr, disk_mode="persistent", timeout=120.0)
            live_ctr = next_ctr
            run_cmd([kido_bin, "rm", "-f", cur_ctr], env=env, timeout=60.0)

            write_cmd = (
                f"echo depth-{depth} > /var/cow3-rollout/d{depth} && "
                f"dd if=/dev/urandom of=/var/cow3-rollout/state.bin bs=1024 count={payload_kib} conv=notrunc 2>/dev/null && "
                f"sync"
            )
            if depth == chain_depth:
                write_cmd += " && sha256sum /var/cow3-rollout/state.bin | awk '{print $1}'"
            _, w_out, _, _ = run_cmd([kido_bin, "exec", next_ctr, "/bin/sh", "-c", write_cmd], env=env, timeout=60.0)
            if depth == chain_depth:
                last_state_sha = w_out.strip().splitlines()[-1]

            depth_points.append(
                {
                    "depth": depth,
                    "snapshot_ms": round(snap_ms, 2),
                    "fork_daemon_ms": fr["daemon_ms"],
                    "fork_wall_ms": fr["wall_ms"],
                }
            )
            cur_ctr = next_ctr
            if depth in (1, 10, 25, 50, 75, 100) or depth == chain_depth:
                print(
                    f"    Depth {depth:>3d}/{chain_depth}: "
                    f"snap={snap_ms:>6.1f} ms | fork_daemon={fr['daemon_ms']:>5.2f} ms "
                    f"(wall={fr['wall_ms']:>5.2f} ms)"
                )

        # Snapshot final depth tip so intermediate state can be reclaimed after lease release.
        tip_snap = f"{snap_prefix}tip"
        run_cmd([kido_bin, "snapshot", "create", cur_ctr, tip_snap], env=env, timeout=120.0)
        created_snaps.append(tip_snap)

        # Inspect arena before intermediate deletes and GC.
        _, before_out, _, _ = run_cmd([kido_bin, "disk", "inspect", "--json", cur_ctr], env=env)
        inspect_before = json.loads(before_out)[0]

        # Delete intermediate snapshots s2..sD in O(1) while keeping s1, tip_snap, and live tip cD.
        inter_snaps = [f"{snap_prefix}{d}" for d in range(2, chain_depth + 1)]
        delete_ms_samples: list[float] = []
        for sn in inter_snaps:
            _, _, _, del_ms = run_cmd([kido_bin, "snapshot", "rm", sn], env=env, timeout=60.0)
            delete_ms_samples.append(del_ms)
            created_snaps.remove(sn)

        # Online GC + compact while cD holds an active EpochLease (safe quarantine without disrupting live VM).
        _, live_gc_out, _, live_gc_wall_ms = run_cmd(
            [kido_bin, "disk", "gc", "--grace-epochs", "0", "--json", cur_ctr],
            env=env,
            timeout=120.0,
        )
        live_gc_res = json.loads(live_gc_out)[0]

        # Release the old tip container EpochLease, then compact + GC to unlink quarantined dead segments.
        run_cmd([kido_bin, "rm", "-f", cur_ctr], env=env, timeout=60.0)
        live_ctr = None

        _, compact_out, _, compact_wall_ms = run_cmd(
            [
                kido_bin,
                "disk",
                "compact",
                "--live-ratio",
                "90",
                "--grace-epochs",
                "0",
                "--json",
                tip_snap,
            ],
            env=env,
            timeout=120.0,
        )
        compact_res = json.loads(compact_out)[0]

        _, gc_out, _, gc_wall_ms = run_cmd(
            [kido_bin, "disk", "gc", "--grace-epochs", "0", "--json", tip_snap],
            env=env,
            timeout=120.0,
        )
        gc_res = json.loads(gc_out)[0]

        _, after_out, _, _ = run_cmd([kido_bin, "disk", "inspect", "--json", tip_snap], env=env)
        inspect_after = json.loads(after_out)[0]

        # Fork fresh verifier VM from compacted tip_snap, drop guest caches, and verify every marker + SHA-256.
        verify_ctr = f"{ctr_prefix}verify"
        daemon.wait_warm_slots(1, timeout=20.0)
        daemon.fork_direct(tip_snap, name=verify_ctr, disk_mode="persistent", timeout=120.0)
        live_ctr = verify_ctr
        verify_cmd = (
            f"sync && echo 3 > /proc/sys/vm/drop_caches && "
            f"ok=0; i=0; while [ \"$i\" -le {chain_depth} ]; do "
            f"val=$(cat /var/cow3-rollout/d$i 2>/dev/null || true); "
            f"[ \"$val\" = \"depth-$i\" ] && ok=$((ok + 1)); "
            f"i=$((i + 1)); done; "
            f"sha=$(sha256sum /var/cow3-rollout/state.bin | awk '{{print $1}}'); "
            f"printf '%d|%s\\n' \"$ok\" \"$sha\""
        )
        _, ver_out, _, _ = run_cmd([kido_bin, "exec", verify_ctr, "/bin/sh", "-c", verify_cmd], env=env, timeout=90.0)
        ver_line = ver_out.strip().splitlines()[-1]
        ok_markers_str, got_sha = ver_line.split("|", 1)
        ok_markers = int(ok_markers_str)
        integrity_ok = ok_markers == (chain_depth + 1) and got_sha == last_state_sha
        if not integrity_ok:
            raise RuntimeError(
                f"KIDOCOW3 post-compact integrity failed: markers={ok_markers}/{chain_depth + 1}, "
                f"sha={got_sha} want {last_state_sha}"
            )

        early_window = [pt["fork_daemon_ms"] for pt in depth_points[: min(5, len(depth_points))]]
        late_window = [pt["fork_daemon_ms"] for pt in depth_points[-min(5, len(depth_points)):]]
        early_p50 = round(percentile(early_window, 50.0), 2)
        late_p50 = round(percentile(late_window, 50.0), 2)
        drift_pct = compute_depth_drift_pct(early_p50, late_p50)

        seg_before = int(inspect_before.get("segment_bytes", 0))
        seg_after = int(inspect_after.get("segment_bytes", 0))
        reclaim_pct = compute_reclaim_pct(seg_before, seg_after)
        del_sum = summarize_ms(delete_ms_samples)

        print(
            f"    Scaling summary: early p50={early_p50} ms -> late p50={late_p50} ms "
            f"(delta={drift_pct:+.1f}%) | O(1) delete {len(inter_snaps)} snaps p50={del_sum['p50']} ms | "
            f"arena {seg_before/1048576:.2f} -> {seg_after/1048576:.2f} MiB ({reclaim_pct:.1f}% reclaimed) | "
            f"post-compact readback={ok_markers}/{chain_depth + 1} OK"
        )

        return {
            "depth": chain_depth,
            "segment_max_bytes_opt": seg_size,
            "payload_kib_per_depth": payload_kib,
            "base_boot_ms": round(boot_ms, 2),
            "depth_points": depth_points,
            "fork_daemon_ms": summarize_ms([pt["fork_daemon_ms"] for pt in depth_points]),
            "fork_wall_ms": summarize_ms([pt["fork_wall_ms"] for pt in depth_points]),
            "snapshot_ms": summarize_ms([pt["snapshot_ms"] for pt in depth_points]),
            "early_window_p50_ms": early_p50,
            "late_window_p50_ms": late_p50,
            "depth_drift_pct": drift_pct,
            "intermediate_deletes": {
                "count": len(inter_snaps),
                "latency_ms": del_sum,
            },
            "inspect_before": {
                "snapshot_count": inspect_before.get("snapshot_count", 0),
                "segment_count": inspect_before.get("segment_count", 0),
                "segment_bytes": seg_before,
                "allocated_bytes": inspect_before.get("allocated_bytes", 0),
                "manifest_bytes": inspect_before.get("manifest_bytes", 0),
            },
            "online_gc": {
                "wall_ms": round(live_gc_wall_ms, 2),
                "live_snaps": live_gc_res.get("live_snaps", 0),
                "visited_radix_nodes": live_gc_res.get("visited_radix_nodes", 0),
                "dead_segments_quarantined": live_gc_res.get("dead_segments_quarantined", 0),
            },
            "gc": {
                "wall_ms": round(gc_wall_ms, 2),
                "live_snaps": gc_res.get("live_snaps", 0),
                "visited_radix_nodes": gc_res.get("visited_radix_nodes", 0),
                "segments_unlinked": gc_res.get("segments_unlinked", 0),
                "bytes_reclaimed": gc_res.get("bytes_reclaimed", 0),
                "segment_bytes_before": gc_res.get("segment_bytes_before", 0),
                "segment_bytes_after": gc_res.get("segment_bytes_after", 0),
            },
            "compact": {
                "wall_ms": round(compact_wall_ms, 2),
                "segments_compacted": compact_res.get("segments_compacted", 0),
                "segments_unlinked": compact_res.get("segments_unlinked", 0),
                "bytes_reclaimed": compact_res.get("bytes_reclaimed", 0),
                "segment_bytes_before": compact_res.get("segment_bytes_before", 0),
                "segment_bytes_after": compact_res.get("segment_bytes_after", 0),
                "manifest_bytes_before": compact_res.get("manifest_bytes_before", 0),
                "manifest_bytes_after": compact_res.get("manifest_bytes_after", 0),
            },
            "inspect_after": {
                "snapshot_count": inspect_after.get("snapshot_count", 0),
                "segment_count": inspect_after.get("segment_count", 0),
                "segment_bytes": seg_after,
                "allocated_bytes": inspect_after.get("allocated_bytes", 0),
                "manifest_bytes": inspect_after.get("manifest_bytes", 0),
            },
            "total_reclaimed_bytes": max(0, seg_before - seg_after),
            "total_reclaimed_pct": reclaim_pct,
            "post_compact_markers_verified": ok_markers,
            "post_compact_integrity_ok": integrity_ok,
        }
    finally:
        if live_ctr:
            run_cmd([kido_bin, "rm", "-f", live_ctr], env=env, check=False)
        if created_snaps:
            run_cmd([kido_bin, "snapshot", "rm", *created_snaps], env=env, check=False)


def _check_ssrf_egress_refusal(kido_bin: str, env: dict[str, str], ctr: str) -> list[dict[str, Any]]:
    """Probe RFC 1918 and Cloud IMDS endpoints inside a strict microVM and verify TCP RST."""
    probes: list[dict[str, Any]] = []
    for label, ip_addr, port in SSRF_TARGETS:
        guest_cmd = (
            f"command -v nc >/dev/null 2>&1 || {{ echo NO_NC; exit 0; }}; "
            f"nc -n -z -vv -w 5 {ip_addr} {port} 2>&1; printf 'NC_RC=%d\\n' $?"
        )
        rc, out, _, elapsed_ms = run_cmd(
            [kido_bin, "exec", ctr, "/bin/sh", "-c", guest_cmd],
            env=env,
            timeout=15.0,
            check=False,
        )
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        has_nc_rc_1 = any(ln == "NC_RC=1" for ln in lines)
        conn_refused = "connection refused" in out.lower()
        no_nc = "NO_NC" in out
        refused = rc == 0 and not no_nc and has_nc_rc_1 and conn_refused and elapsed_ms < 4000.0
        probes.append(
            {
                "name": label,
                "target": f"{ip_addr}:{port}",
                "elapsed_ms": round(elapsed_ms, 2),
                "refused": refused,
                "detail": " ".join(lines)[:160],
            }
        )
    return probes


def run_strict_isolation_workload(
    kido_bin: str,
    env: dict[str, str],
    home: str,
    daemon: SlotDaemonController,
    image_tag: str,
    snap_name: str,
    samples: int,
    mem_mb: int,
    cpus: int,
    allow_sudo: bool,
) -> dict[str, Any]:
    """Workload 4: Standard vs hardware-verified zero-trust --isolation=strict comparison."""
    print(f"\n==> [Workload 4] Standard vs Zero-Trust --isolation=strict (samples={samples})")
    ram_bin_path = os.path.join(home, "snapshots", snap_name, "ram.bin")
    daemon.prewarm(snap_name)

    std_daemon_ms: list[float] = []
    std_wall_ms: list[float] = []
    for _ in range(samples):
        daemon.wait_warm_slots(1, timeout=20.0)
        fr = daemon.fork_direct(snap_name, disk_mode="ephemeral", isolation="standard")
        std_daemon_ms.append(fr["daemon_ms"])
        std_wall_ms.append(fr["wall_ms"])
        run_cmd([kido_bin, "rm", "-f", fr["id"]], env=env, check=False)

    strict_daemon_ms: list[float] = []
    strict_wall_ms: list[float] = []
    for _ in range(samples):
        daemon.wait_warm_slots(1, timeout=20.0)
        fr = daemon.fork_direct(
            snap_name,
            disk_mode="ephemeral",
            isolation="strict",
            timeout=180.0,
        )
        strict_daemon_ms.append(fr["daemon_ms"])
        strict_wall_ms.append(fr["wall_ms"])
        run_cmd([kido_bin, "rm", "-f", fr["id"]], env=env, check=False)

    # Boot 2 concurrent standard VMs and 2 concurrent strict VMs for live memory/kernel proofs.
    live_ids: list[str] = []
    strict_disk_ctr = "strict-aes-disk"
    strict_disk_snap = "strict-aes-snap"
    try:
        daemon.wait_warm_slots(2, timeout=20.0)
        std_a = daemon.fork_direct(snap_name, name="iso-std-1", disk_mode="ephemeral", isolation="standard")
        std_b = daemon.fork_direct(snap_name, name="iso-std-2", disk_mode="ephemeral", isolation="standard")
        live_ids.extend([std_a["id"], std_b["id"]])

        strict_a = daemon.fork_direct(
            snap_name, name="iso-strict-1", disk_mode="ephemeral", isolation="strict", timeout=180.0
        )
        strict_b = daemon.fork_direct(
            snap_name, name="iso-strict-2", disk_mode="ephemeral", isolation="strict", timeout=180.0
        )
        live_ids.extend([strict_a["id"], strict_b["id"]])

        # Touch guest memory cleanly in all 4 VMs to verify responsiveness.
        for cid in (std_a["id"], std_b["id"], strict_a["id"], strict_b["id"]):
            run_cmd([kido_bin, "exec", cid, "/bin/cat", "/tmp/rollout_seed.txt"], env=env, timeout=30.0)

        std_mem = measure_live_vm_memory([std_a["pid"], std_b["pid"]], ram_bin_path=ram_bin_path)
        strict_mem = measure_live_vm_memory(
            [strict_a["pid"], strict_b["pid"]],
            ram_bin_path=None,
            allow_sudo=allow_sudo,
        )

        std_probe_a = probe_linux_pid_hardening(std_a["pid"], allow_sudo=allow_sudo)
        strict_probe_a = probe_linux_pid_hardening(strict_a["pid"], allow_sudo=allow_sudo)
        strict_probe_b = probe_linux_pid_hardening(strict_b["pid"], allow_sudo=allow_sudo)

        cookies_distinct = False
        ck_a = (strict_probe_a.get("sched_core") or {})
        ck_b = (strict_probe_b.get("sched_core") or {})
        if ck_a.get("supported") and ck_b.get("supported"):
            cookies_distinct = (
                bool(ck_a.get("nonzero"))
                and bool(ck_b.get("nonzero"))
                and ck_a.get("cookie_hex") != ck_b.get("cookie_hex")
            )

        ssrf_probes = _check_ssrf_egress_refusal(kido_bin, env, strict_a["id"])
        ssrf_all_refused = all(p["refused"] for p in ssrf_probes)

        # Verify strict persistent KIDOCOW3 AES-256-XTS encryption (zero plaintext on disk).
        run_cmd([kido_bin, "rm", "-f", strict_disk_ctr], env=env, check=False)
        run_cmd([kido_bin, "snapshot", "rm", strict_disk_snap], env=env, check=False)
        run_cmd(
            [
                kido_bin,
                "run",
                "-d",
                "--name",
                strict_disk_ctr,
                "--isolation=strict",
                "--disk-mode=persistent",
                "-m",
                f"{mem_mb}M",
                "--cpus",
                str(cpus),
                image_tag,
                "/bin/sleep",
                "600",
            ],
            env=env,
            timeout=120.0,
        )
        live_ids.append(strict_disk_ctr)
        run_cmd(
            [
                kido_bin,
                "exec",
                strict_disk_ctr,
                "/bin/sh",
                "-c",
                (
                    f"i=0; : > /var/strict-secret.txt; "
                    f"while [ $i -lt 512 ]; do printf '%s\\n' '{STRICT_SENTINEL}' >> /var/strict-secret.txt; "
                    f"i=$((i + 1)); done; sync"
                ),
            ],
            env=env,
            timeout=60.0,
        )
        run_cmd([kido_bin, "snapshot", "create", strict_disk_ctr, strict_disk_snap], env=env, timeout=120.0)
        _, disk_insp_out, _, _ = run_cmd([kido_bin, "disk", "inspect", "--json", strict_disk_ctr], env=env)
        disk_insp = json.loads(disk_insp_out)[0]
        arena_dir = str(disk_insp.get("arena_dir", ""))

        key_mode = ""
        key_size = 0
        scanned_files = 0
        plaintext_hits = 0
        if arena_dir and os.path.isdir(arena_dir):
            key_path = os.path.join(arena_dir, "master.key")
            if os.path.exists(key_path):
                st = os.stat(key_path)
                key_mode = oct(st.st_mode & 0o777)[2:]
                key_size = st.st_size
            needle = STRICT_SENTINEL.encode("ascii")
            for root_dir, _, files in os.walk(arena_dir):
                for fname in files:
                    if fname == "base.img":
                        continue
                    fpath = os.path.join(root_dir, fname)
                    try:
                        blob = pathlib.Path(fpath).read_bytes()
                    except OSError:
                        continue
                    scanned_files += 1
                    if needle in blob:
                        plaintext_hits += 1

        aes_verified = (
            bool(disk_insp.get("encrypted"))
            and not bool(disk_insp.get("dedup_offline"))
            and key_mode == "600"
            and key_size == 32
            and scanned_files > 0
            and plaintext_hits == 0
        )

        std_sum = {"daemon_ms": summarize_ms(std_daemon_ms), "wall_ms": summarize_ms(std_wall_ms)}
        strict_sum = {"daemon_ms": summarize_ms(strict_daemon_ms), "wall_ms": summarize_ms(strict_wall_ms)}

        print(
            f"    Standard fork p50={std_sum['daemon_ms']['p50']} ms | "
            f"Strict fork p50={strict_sum['daemon_ms']['p50']} ms | "
            f"2-VM phys: std={std_mem.get('physical_mib', 0):.1f} MiB vs strict={strict_mem.get('physical_mib', 0):.1f} MiB | "
            f"SSRF refused={sum(p['refused'] for p in ssrf_probes)}/{len(ssrf_probes)} | "
            f"AES-256-XTS={aes_verified} ({plaintext_hits}/{scanned_files} plaintext)"
        )

        return {
            "samples": samples,
            "standard_fork": std_sum,
            "strict_fork": strict_sum,
            "two_vm_memory": {
                "standard": std_mem,
                "strict": strict_mem,
            },
            "linux_hardening": {
                "standard_vm1": std_probe_a,
                "strict_vm1": strict_probe_a,
                "strict_vm2": strict_probe_b,
                "sched_core_distinct": cookies_distinct,
            },
            "ssrf_egress": {
                "all_refused": ssrf_all_refused,
                "probes": ssrf_probes,
            },
            "strict_encrypted_arena": {
                "encrypted": bool(disk_insp.get("encrypted")),
                "dedup_offline": bool(disk_insp.get("dedup_offline")),
                "master_key_mode": key_mode,
                "master_key_bytes": key_size,
                "scanned_files": scanned_files,
                "plaintext_hits": plaintext_hits,
                "verified": aes_verified,
            },
        }
    finally:
        remove_containers_parallel(kido_bin, env, live_ids, workers=8)
        run_cmd([kido_bin, "snapshot", "rm", strict_disk_snap], env=env, check=False)


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run reproducible AI agent rollout and concurrent microVM burst benchmarks on kido.",
    )
    parser.add_argument("--kido", help="Path to kido binary (auto-detected if omitted)")
    parser.add_argument("--kido-d", dest="kido_d", help="Path to kido-d binary (auto-detected if omitted)")
    parser.add_argument("--vmm", help="Path to kido-vmm or kido-vmm-hvf binary")
    parser.add_argument("--backend", choices=["kvm", "hvf", "vz"], help="Override KIDO_BACKEND")
    parser.add_argument("--home", help="Isolated KIDO_HOME directory (default: temporary directory in /tmp)")
    parser.add_argument("--image", default="alpine:3.21", help="OCI image to import (default: alpine:3.21)")
    parser.add_argument("--existing-image", help="Use an already imported image tag in --home instead of import-oci")
    parser.add_argument("--memory-mb", type=int, default=512, help="Guest RAM per microVM in MiB (default: 512)")
    parser.add_argument("--cpus", type=int, default=2, help="Guest vCPUs per microVM (default: 2)")
    parser.add_argument(
        "--workloads",
        default="all",
        help="Comma-separated workloads from {burst,agent,cow3,strict} or 'all' (default: all)",
    )
    parser.add_argument(
        "--burst-sizes",
        help="Comma-separated burst counts (default: 16,64,128,256; extended by --max-burst)",
    )
    parser.add_argument(
        "--max-burst",
        type=int,
        help="Maximum concurrent burst count (e.g. 64, 256, or 512 on high-RAM hosts)",
    )
    parser.add_argument("--pool-size", type=int, help="kido-d warm slot pool size (default: min(max_burst, 64))")
    parser.add_argument(
        "--agent-branches",
        default="16",
        help="Comma-separated parallel coding-agent branch counts (default: 16)",
    )
    parser.add_argument("--chain-depth", type=int, default=50, help="KIDOCOW3 nested chain depth (default: 50)")
    parser.add_argument(
        "--cow3-seg-size",
        default="1M",
        help="KIDOCOW3 segment_max_bytes for deep chain workload (default: 1M)",
    )
    parser.add_argument(
        "--cow3-payload-kib",
        type=int,
        default=256,
        help="KiB overwritten per depth in KIDOCOW3 chain workload (default: 256)",
    )
    parser.add_argument(
        "--strict-samples",
        type=int,
        default=5,
        help="Warm fork samples per mode in standard vs strict comparison (default: 5)",
    )
    parser.add_argument(
        "--no-apk",
        action="store_true",
        help="Skip apk add inside guest and use the pure POSIX sh coding-agent fallback",
    )
    parser.add_argument(
        "--probe-sudo",
        action="store_true",
        help="Allow non-interactive sudo -n on non-root Linux to inspect strict VM /proc/<pid> and PR_SCHED_CORE",
    )
    parser.add_argument("--label", help="Human-readable platform label recorded in JSON output")
    parser.add_argument("--output", help="Write JSON benchmark report to PATH")
    parser.add_argument("--keep-home", action="store_true", help="Keep temporary KIDO_HOME after exit")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    raise_nofile()

    if args.memory_mb < 128:
        raise ValueError("--memory-mb must be >= 128")
    if args.cpus < 1:
        raise ValueError("--cpus must be >= 1")
    if args.chain_depth < 2:
        raise ValueError("--chain-depth must be >= 2")
    if args.cow3_payload_kib < 1:
        raise ValueError("--cow3-payload-kib must be >= 1")
    if args.pool_size is not None and args.pool_size < 1:
        raise ValueError("--pool-size must be >= 1")
    if args.strict_samples < 1:
        raise ValueError("--strict-samples must be >= 1")

    valid_workloads = {"burst", "agent", "cow3", "strict"}
    if args.workloads.strip().lower() == "all":
        selected = ["burst", "agent", "cow3", "strict"]
    else:
        selected = []
        for raw_w in args.workloads.split(","):
            w = raw_w.strip().lower()
            if not w:
                continue
            if w not in valid_workloads:
                raise ValueError(f"unknown workload: {w!r} (valid: burst, agent, cow3, strict, all)")
            if w not in selected:
                selected.append(w)
        if not selected:
            raise ValueError("--workloads must specify at least one workload or 'all'")

    burst_sizes = resolve_burst_sizes(args.burst_sizes, args.max_burst)
    agent_branches = parse_positive_int_list(args.agent_branches, "--agent-branches")

    kido_bin = discover_kido_binary(args.kido)
    kidod_bin = discover_sibling_binary(kido_bin, "kido-d", args.kido_d)
    default_vmm_name = "kido-vmm-hvf" if platform.system() == "Darwin" else "kido-vmm"
    vmm_bin = discover_sibling_binary(kido_bin, default_vmm_name, args.vmm)

    created_temp_home = False
    if args.home:
        home = os.path.abspath(args.home)
        os.makedirs(home, mode=0o700, exist_ok=True)
        os.chmod(home, 0o700)
    else:
        tmp_base = "/tmp" if os.path.isdir("/tmp") and os.access("/tmp", os.W_OK) else tempfile.gettempdir()
        home = tempfile.mkdtemp(prefix="kido-rollout-", dir=tmp_base)
        os.chmod(home, 0o700)
        created_temp_home = True

    env = build_kido_env(home, vmm_bin=vmm_bin, backend=args.backend)
    host_info = probe_host_info(kido_bin, env, args.label)

    max_needed_pool = max(
        [max(burst_sizes) if "burst" in selected else 1]
        + [max(agent_branches) if "agent" in selected else 1]
        + [4]
    )
    default_pool_cap = 16 if platform.system() == "Darwin" else 64
    pool_size = args.pool_size if args.pool_size else min(max_needed_pool, default_pool_cap)

    print(
        f"==> Kido Agent Rollout Benchmark | host={host_info['label']} "
        f"({host_info['cpu_model']}, {host_info['cpus']}T, {host_info['mem_total_mib']/1024:.1f} GiB RAM) | "
        f"home={home}"
    )

    daemon = SlotDaemonController(
        kido_bin,
        kidod_bin,
        home,
        env,
        pool_size=pool_size,
        cpus=args.cpus,
        max_ram_mib=max(1024, args.memory_mb * 2),
        vmm_bin=vmm_bin,
    )

    def _handle_signal(signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt(f"interrupted by signal {signum}")

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    image_tag = args.existing_image or "rollout-bench-alpine:3.21"
    imported_image = False
    base_snap = "rollout-base-snap"
    report: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "host": host_info,
        "config": {
            "image": args.image if not args.existing_image else args.existing_image,
            "memory_mb": args.memory_mb,
            "cpus": args.cpus,
            "pool_size": pool_size,
            "workloads": selected,
            "burst_sizes": burst_sizes,
            "agent_branches": agent_branches,
            "chain_depth": args.chain_depth,
        },
        "setup": {},
        "workloads": {},
    }

    try:
        cleanup_kido_home(kido_bin, env)
        if not args.existing_image:
            print(f"==> Importing OCI image {args.image} as {image_tag}...")
            _, _, _, import_ms = run_cmd(
                [kido_bin, "import-oci", args.image, image_tag],
                env=env,
                timeout=300.0,
            )
            imported_image = True
            report["setup"]["import_oci_ms"] = round(import_ms, 2)
            print(f"    Imported {image_tag} in {import_ms:.1f} ms")

        daemon.start()

        # Create shared warm base snapshot for Workload 1 (burst) and Workload 4 (strict).
        if "burst" in selected or "strict" in selected:
            base_ctr = "rollout-base-ctr"
            _, _, _, base_boot_ms = run_cmd(
                [
                    kido_bin,
                    "run",
                    "-d",
                    "--name",
                    base_ctr,
                    "-m",
                    f"{args.memory_mb}M",
                    "--cpus",
                    str(args.cpus),
                    "--disk-mode=ephemeral",
                    image_tag,
                    "/bin/sleep",
                    "1800",
                ],
                env=env,
                timeout=120.0,
            )
            run_cmd(
                [
                    kido_bin,
                    "exec",
                    base_ctr,
                    "/bin/sh",
                    "-c",
                    (
                        "printf 'rollout-seed-ok\\n' > /tmp/rollout_seed.txt && "
                        "dd if=/dev/urandom of=/tmp/warm_pages.bin bs=1M count=8 2>/dev/null"
                    ),
                ],
                env=env,
                timeout=60.0,
            )
            _, _, _, base_snap_ms = run_cmd(
                [kido_bin, "snapshot", "create", base_ctr, base_snap],
                env=env,
                timeout=120.0,
            )
            run_cmd([kido_bin, "rm", "-f", base_ctr], env=env, check=False)
            report["setup"]["base_boot_ms"] = round(base_boot_ms, 2)
            report["setup"]["base_snapshot_ms"] = round(base_snap_ms, 2)
            print(f"    Warm base snapshot ready: boot={base_boot_ms:.1f} ms, snap={base_snap_ms:.1f} ms")

        if "burst" in selected:
            report["workloads"]["burst_fanout"] = run_burst_fanout_workload(
                kido_bin, env, home, daemon, base_snap, burst_sizes, args.memory_mb, args.cpus
            )

        if "agent" in selected:
            report["workloads"]["coding_agent_tree"] = run_coding_agent_workload(
                kido_bin,
                env,
                home,
                daemon,
                image_tag,
                agent_branches,
                args.memory_mb,
                args.cpus,
                allow_apk=not args.no_apk,
            )

        if "cow3" in selected:
            report["workloads"]["cow3_deep_chain"] = run_cow3_deep_chain_workload(
                kido_bin,
                env,
                daemon,
                image_tag,
                args.chain_depth,
                args.cow3_seg_size,
                args.cow3_payload_kib,
                args.memory_mb,
                args.cpus,
            )

        if "strict" in selected:
            report["workloads"]["isolation_comparison"] = run_strict_isolation_workload(
                kido_bin,
                env,
                home,
                daemon,
                image_tag,
                base_snap,
                args.strict_samples,
                args.memory_mb,
                args.cpus,
                allow_sudo=args.probe_sudo,
            )

        if args.output:
            out_path = pathlib.Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            print(f"\n==> Wrote benchmark JSON report to {out_path}")
        else:
            print("\n" + json.dumps(report, indent=2))
        return 0
    finally:
        try:
            cleanup_kido_home(kido_bin, env, image_tag=image_tag if imported_image else None)
        finally:
            try:
                daemon.stop()
            finally:
                if created_temp_home and not args.keep_home:
                    shutil.rmtree(home, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
