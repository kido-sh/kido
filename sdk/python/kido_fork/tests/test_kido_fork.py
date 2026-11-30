# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

"""Comprehensive unittest suite for zero-dependency kido_fork Python SDK."""

from __future__ import annotations

import asyncio
import json
import os
import pathlib
import shutil
import socket
import stat
import sys
import tempfile
import threading
import unittest
from typing import Any

PKG_ROOT = str(pathlib.Path(__file__).resolve().parents[1])
if PKG_ROOT not in sys.path:
    sys.path.insert(0, PKG_ROOT)

from kido_fork import (  # noqa: E402
    AsyncDaemonClient,
    AsyncKidoClient,
    AsyncSandbox,
    DaemonClient,
    DaemonUnavailableError,
    ExecTimeoutError,
    KidoClient,
    KidoError,
    Sandbox,
    ValidationError,
    daemon_socket_path,
)


class MockKidoDaemon:
    """In-process Unix domain socket mock speaking kido-d JSON-line RPC."""

    def __init__(self, *, fail_on_fork_n: int = 0) -> None:
        self._dir = tempfile.mkdtemp(prefix="kd-", dir="/tmp")
        self.socket_path = os.path.join(self._dir, "kido-d.sock")
        self.requests: list[dict[str, Any]] = []
        self.connections = 0
        self.fail_on_fork_n = fail_on_fork_n
        self._fork_seq = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(self.socket_path)
        self._sock.listen(128)
        self._sock.settimeout(0.1)
        self._threads: list[threading.Thread] = []
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self._lock:
                self.connections += 1
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            t.start()
            self._threads.append(t)

    def _handle_conn(self, conn: socket.socket) -> None:
        with conn:
            conn.settimeout(2.0)
            buf = b""
            while not self._stop.is_set():
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if not line.strip():
                        continue
                    req = json.loads(line.decode("utf-8"))
                    with self._lock:
                        self.requests.append(req)
                    resp = self._dispatch(req)
                    conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))

    def _dispatch(self, req: dict[str, Any]) -> dict[str, Any]:
        op = req.get("op", "")
        if op == "status":
            return {
                "ok": True,
                "status": {
                    "pid": os.getpid(),
                    "socket": self.socket_path,
                    "poolSize": 4,
                    "maxRamMiB": 4096,
                    "isolation": "strict",
                    "warmSlots": {"2": 4, "4": 2},
                    "cachedSnapshots": 1,
                    "cacheHits": 12,
                    "cacheMisses": 1,
                    "claimsServed": 10,
                    "forksServed": self._fork_seq,
                    "startedAt": "2026-11-30T00:00:00Z",
                },
            }
        if op == "prewarm":
            if req.get("source") == "missing":
                return {"ok": False, "error": "no such snapshot: missing"}
            return {
                "ok": True,
                "status": {
                    "pid": os.getpid(),
                    "socket": self.socket_path,
                    "poolSize": 4,
                    "maxRamMiB": 4096,
                    "isolation": "strict",
                    "warmSlots": {"2": 4},
                    "cachedSnapshots": 2,
                    "cacheHits": 12,
                    "cacheMisses": 2,
                    "claimsServed": 10,
                    "forksServed": self._fork_seq,
                    "startedAt": "2026-11-30T00:00:00Z",
                },
            }
        if op == "fork":
            f = req.get("fork") or {}
            with self._lock:
                self._fork_seq += 1
                seq = self._fork_seq
            if self.fail_on_fork_n > 0 and seq == self.fail_on_fork_n:
                return {"ok": False, "error": f"simulated daemon fork failure #{seq}"}
            cid = f"dfk{seq:09d}"
            return {
                "ok": True,
                "pid": 10000 + seq,
                "fork": {
                    "id": cid,
                    "name": f.get("name") or f"fork-{seq}",
                    "state": "running",
                    "backend": "kvm",
                    "pid": 10000 + seq,
                    "agentPort": 20000 + seq,
                    "guestIP": "10.0.2.15",
                    "guestMAC": "52:54:00:12:34:56",
                    "diskMode": f.get("diskMode") or "ephemeral",
                    "isolation": f.get("isolation") or "strict",
                    "forkDurationNs": 4_200_000,
                },
            }
        return {"ok": False, "error": f"unknown op {op!r}"}

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._accept_thread.join(timeout=1.0)
        shutil.rmtree(self._dir, ignore_errors=True)


FAKE_KIDO_SCRIPT = r"""#!{python}
import json, os, pathlib, subprocess, sys, time

state_dir = pathlib.Path(os.environ["KIDO_HOME"])
state_dir.mkdir(parents=True, exist_ok=True)
log_file = state_dir / "cli_calls.jsonl"
seq_file = state_dir / "seq.txt"
vfs_dir = state_dir / "vfs"
vfs_dir.mkdir(exist_ok=True)

args = sys.argv[1:]
with open(log_file, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\n")

def next_id(prefix):
    n = int(seq_file.read_text().strip()) + 1 if seq_file.exists() else 1
    seq_file.write_text(str(n))
    return f"{prefix}{n:09d}"

cmd = args[0] if args else ""
if cmd == "run":
    print(next_id("run"))
    sys.exit(0)

if cmd == "snapshot":
    sub = args[1] if len(args) > 1 else ""
    if sub == "create":
        print(args[-1])
        sys.exit(0)
    if sub == "rm":
        print(args[-1])
        sys.exit(0)

if cmd == "fork":
    if os.environ.get("FAKE_KIDO_FAIL_FORK") == "1":
        sys.stderr.write("kido: fork failed\n")
        sys.exit(125)
    print(next_id("cfk"))
    sys.exit(0)

if cmd == "rm":
    sys.exit(0)

if cmd == "exec":
    idx = args.index("--")
    sb_id = args[idx + 1]
    guest_argv = args[idx + 2:]
    if guest_argv[0] == "sleep":
        time.sleep(float(guest_argv[1]))
        sys.exit(0)
    if guest_argv[0] == "exit":
        sys.stderr.write("forced failure\n")
        sys.exit(int(guest_argv[1]))
    if guest_argv[0] == "echo-argv":
        print(json.dumps({"id": sb_id, "argv": guest_argv[1:]}))
        sys.exit(0)
    if guest_argv[0] == "python3" and len(guest_argv) >= 4 and guest_argv[1] == "-c":
        # Map guest /tmp/... path into local fake VFS under state_dir so read_file/write_file work end-to-end.
        target = guest_argv[3]
        mapped = str(vfs_dir / sb_id / target.lstrip("/"))
        proc = subprocess.run(
            [sys.executable, "-c", guest_argv[2], mapped],
            input=sys.stdin.buffer.read(),
            capture_output=True,
            check=False,
        )
        sys.stdout.buffer.write(proc.stdout)
        sys.stderr.buffer.write(proc.stderr)
        sys.exit(proc.returncode)
    print(" ".join(guest_argv))
    sys.exit(0)

sys.stderr.write(f"unknown fake kido cmd: {args}\n")
sys.exit(125)
"""


def make_fake_kido(base_dir: str) -> str:
    bin_path = os.path.join(base_dir, "kido")
    with open(bin_path, "w", encoding="utf-8") as fh:
        fh.write(FAKE_KIDO_SCRIPT.replace("{python}", sys.executable))
    os.chmod(bin_path, stat.S_IRWXU)
    return bin_path


def read_cli_calls(home: str) -> list[list[str]]:
    log_path = os.path.join(home, "cli_calls.jsonl")
    if not os.path.exists(log_path):
        return []
    with open(log_path, "r", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


class TestDaemonProtocolParity(unittest.TestCase):
    def test_persistent_socket_status_prewarm_fork(self) -> None:
        daemon = MockKidoDaemon()
        self.addCleanup(daemon.close)

        with DaemonClient(daemon.socket_path) as dc:
            st = dc.status()
            self.assertEqual(st.pool_size, 4)
            self.assertEqual(st.max_ram_mib, 4096)
            self.assertEqual(st.isolation, "strict")
            self.assertEqual(st.warm_slots, {2: 4, 4: 2})

            pre = dc.prewarm(source="warm-state")
            self.assertIsNotNone(pre)
            assert pre is not None
            self.assertEqual(pre.cached_snapshots, 2)

            fres = dc.fork(
                "warm-state",
                name="branch-a",
                network="none",
                rm=True,
                disk_mode="ephemeral",
                disk_ram_budget="64M",
                disk_quota="512M",
                hugepages=True,
                isolation="strict",
                headless=True,
            )
            self.assertEqual(fres.id, "dfk000000001")
            self.assertEqual(fres.name, "branch-a")
            self.assertEqual(fres.disk_mode, "ephemeral")
            self.assertEqual(fres.isolation, "strict")
            self.assertEqual(fres.fork_duration_ns, 4_200_000)

        # All 3 RPCs must have reused the single persistent Unix socket connection.
        self.assertEqual(daemon.connections, 1)
        fork_wire = daemon.requests[2]
        self.assertEqual(fork_wire["op"], "fork")
        self.assertEqual(
            fork_wire["fork"],
            {
                "source": "warm-state",
                "name": "branch-a",
                "network": "none",
                "autoRemove": True,
                "diskMode": "ephemeral",
                "diskRamBudget": "64M",
                "diskQuota": "512M",
                "hugepages": True,
                "isolation": "strict",
                "headless": True,
            },
        )

    def test_daemon_errors_and_unavailable(self) -> None:
        daemon = MockKidoDaemon()
        self.addCleanup(daemon.close)
        with DaemonClient(daemon.socket_path) as dc:
            with self.assertRaises(KidoError) as ctx:
                dc.prewarm(source="missing")
            self.assertIn("no such snapshot", str(ctx.exception))

        missing_sock = os.path.join(tempfile.gettempdir(), "kido-d-nonexistent-99999.sock")
        with DaemonClient(missing_sock) as dc:
            with self.assertRaises(DaemonUnavailableError):
                dc.status()

    def test_long_home_socket_hash_matches_go(self) -> None:
        short_home = "/tmp/kido"
        self.assertEqual(daemon_socket_path(short_home), "/tmp/kido/kido-d.sock")
        long_home = "/" + ("a" * 110)
        sock = daemon_socket_path(long_home)
        self.assertTrue(os.path.basename(sock).startswith("kido-d-"))
        self.assertTrue(sock.endswith(".sock"))
        self.assertLess(len(sock), 100)


class TestSyncSDK(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="kido-sdk-test-")
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.fake_bin = make_fake_kido(self.tmp)
        self.home = os.path.join(self.tmp, "home")

    def test_five_line_workflow_with_daemon_fast_path(self) -> None:
        daemon = MockKidoDaemon()
        self.addCleanup(daemon.close)
        client = KidoClient(kido_bin=self.fake_bin, home=self.home, socket_path=daemon.socket_path)
        self.addCleanup(client.close)

        with Sandbox.start("linux-alpine:latest", cpus=2, memory_mb=512, client=client) as base:
            orig_id = base.id
            snap = base.snapshot("warm-state")
            with snap.fork_many(16, max_workers=4, disk_mode="ephemeral", isolation="strict") as branches:
                self.assertEqual(len(branches), 16)
                # All 16 forks came directly from kido-d, not CLI spawn.
                self.assertTrue(all(b.id.startswith("dfk") for b in branches))
                results = branches.exec_many(["echo-argv", "hello", "world"], max_workers=4)
                self.assertEqual(len(results), 16)
                for b, r in zip(branches, results):
                    self.assertTrue(r.ok)
                    payload = json.loads(r.stdout)
                    self.assertEqual(payload["id"], b.id)
                    self.assertEqual(payload["argv"], ["hello", "world"])

            rb = base.rollback(snap)
            self.assertEqual(rb.previous_id, orig_id)
            self.assertNotEqual(rb.id, orig_id)
            self.assertEqual(base.id, rb.id)
            rewound_id = base.id

        calls = read_cli_calls(self.home)
        # Verify CLI fork was never called (all forks used kido-d).
        self.assertFalse(any(c[0] == "fork" for c in calls))
        # Verify rm -f cleaned up all 16 branches, old base ID on rollback, and rewound ID on exit.
        rm_targets = [c[-1] for c in calls if c[0] == "rm"]
        self.assertIn(orig_id, rm_targets)
        self.assertIn(rewound_id, rm_targets)
        self.assertEqual(len([t for t in rm_targets if t.startswith("dfk")]), 17)

    def test_cli_fallback_when_daemon_absent_and_argv_safety(self) -> None:
        missing_sock = os.path.join(self.tmp, "absent.sock")
        client = KidoClient(kido_bin=self.fake_bin, home=self.home, socket_path=missing_sock)
        self.addCleanup(client.close)

        with Sandbox.start("linux-alpine:latest", network="none", isolation="strict", client=client) as sb:
            child = sb.fork(name="cli-child", rm=True, disk_mode="ephemeral")
            self.assertTrue(child.id.startswith("cfk"))
            # Hostile shell metacharacters must pass verbatim in argv, never interpreted.
            hostile = ["; touch /tmp/pwned", "$(whoami)", "`id`", "--flag-like"]
            res = child.exec(["echo-argv", *hostile])
            self.assertEqual(json.loads(res.stdout)["argv"], hostile)

            # Safe base64 read_file / write_file with binary bytes and hostile filename.
            weird_path = "/tmp/sub dir/file'quote; $(id).bin"
            raw_bytes = b"\x00\x01\x02hello\xff\xfe\n"
            child.write_file(weird_path, raw_bytes)
            got_bytes = child.read_file(weird_path)
            self.assertEqual(got_bytes, raw_bytes)
            child.destroy()

    def test_atomic_fork_many_rollback_on_failure(self) -> None:
        daemon = MockKidoDaemon(fail_on_fork_n=3)
        self.addCleanup(daemon.close)
        client = KidoClient(kido_bin=self.fake_bin, home=self.home, socket_path=daemon.socket_path)
        self.addCleanup(client.close)

        with self.assertRaises(KidoError):
            client.fork_many("warm-state", 5, max_workers=1, atomic=True)

        calls = read_cli_calls(self.home)
        destroyed = [c[-1] for c in calls if c[0] == "rm"]
        # Forks 1, 2, 4, 5 succeeded; fork 3 failed -> all 4 siblings must be destroyed.
        self.assertEqual(len(destroyed), 4)

    def test_exec_timeout_and_nonzero_check(self) -> None:
        client = KidoClient(kido_bin=self.fake_bin, home=self.home, use_daemon=False)
        self.addCleanup(client.close)
        sb = Sandbox("run000000001", client=client)

        with self.assertRaises(ExecTimeoutError):
            sb.exec(["sleep", "5"], timeout=0.1)

        res = sb.exec(["exit", "42"])
        self.assertEqual(res.exit_code, 42)
        self.assertFalse(res.ok)
        with self.assertRaises(KidoError) as ctx:
            res.check()
        self.assertEqual(ctx.exception.exit_code, 42)

    def test_validation_rejects_unsafe_inputs(self) -> None:
        client = KidoClient(kido_bin=self.fake_bin, home=self.home, use_daemon=False)
        self.addCleanup(client.close)
        with self.assertRaises(ValidationError):
            client.start("alpine:latest;id")
        with self.assertRaises(ValidationError):
            client.exec("../escape", ["id"])
        with self.assertRaises(ValidationError):
            client.exec("sb1", "echo shell-string-forbidden")  # type: ignore[arg-type]
        with self.assertRaises(ValidationError):
            client.exec("sb1", ["id"], workdir="relative/path")
        with self.assertRaises(ValidationError):
            client.exec("sb1", ["id"], env=["INVALID_NO_EQ"])
        with self.assertRaises(ValidationError):
            client.fork_many("snap1", 0)
        with self.assertRaises(ValidationError):
            client.fork_many("snap1", 65)


class TestAsyncSDK(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="kido-async-test-")
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.fake_bin = make_fake_kido(self.tmp)
        self.home = os.path.join(self.tmp, "home")

    async def test_async_64_branch_fanout_and_rollback(self) -> None:
        daemon = MockKidoDaemon()
        self.addCleanup(daemon.close)
        client = AsyncKidoClient(kido_bin=self.fake_bin, home=self.home, socket_path=daemon.socket_path)

        st = await AsyncDaemonClient(daemon.socket_path).status()
        self.assertEqual(st.pool_size, 4)

        async with AsyncSandbox.start("linux-alpine:latest", cpus=2, memory_mb=512, client=client) as base:
            orig_id = base.id
            snap = await base.snapshot("warm-async")
            async with await snap.fork_many(64, max_concurrency=16, name_prefix="w") as branches:
                self.assertEqual(len(branches), 64)
                self.assertTrue(all(b.id.startswith("dfk") for b in branches))
                results = await branches.exec_many(["echo-argv", "async-ok"], max_concurrency=16)
                self.assertEqual(len(results), 64)
                self.assertTrue(all(r.ok for r in results))
            rb = await base.rollback(snap)
            self.assertEqual(rb.previous_id, orig_id)
            self.assertEqual(base.id, rb.id)

        # Confirm all 64 async forks hit kido-d directly.
        fork_ops = [r for r in daemon.requests if r.get("op") == "fork"]
        # 64 branches + 1 rollback fork = 65 direct daemon forks.
        self.assertEqual(len(fork_ops), 65)

    async def test_async_timeout_and_cli_fallback(self) -> None:
        missing_sock = os.path.join(self.tmp, "missing.sock")
        client = AsyncKidoClient(kido_bin=self.fake_bin, home=self.home, socket_path=missing_sock)
        async with AsyncSandbox.start("linux-alpine:latest", client=client) as sb:
            child = await sb.fork(rm=True)
            self.assertTrue(child.id.startswith("cfk"))
            with self.assertRaises(ExecTimeoutError):
                await child.exec(["sleep", "5"], timeout=0.1)
            await child.destroy()


if __name__ == "__main__":
    unittest.main()
