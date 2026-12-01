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
import struct
import sys
import tempfile
import threading
import time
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
    DaemonRollbackResult,
    DaemonUnavailableError,
    ExecTimeoutError,
    KidoClient,
    KidoError,
    PartialForkError,
    Sandbox,
    ValidationError,
    daemon_socket_path,
)
from kido_fork.async_client import DEF_ASYNC_CONC  # noqa: E402
from kido_fork.client import (  # noqa: E402
    DEF_DAEMON_POOL,
    DEF_WORKERS,
    MAX_SAFE_CPUS,
    MAX_SAFE_MEM_MB,
    parse_rollback_json,
)


class MockKidoDaemon:
    """In-process Unix domain socket mock speaking kido-d JSON-line RPC."""

    def __init__(
        self,
        *,
        fail_on_fork_n: int = 0,
        delay_fork_sec: float = 0.0,
        oversized_status: bool = False,
        trickle_status: bool = False,
        fail_rollback: bool = False,
        reset_on_rollback: bool = False,
        eof_on_rollback: bool = False,
    ) -> None:
        self._dir = tempfile.mkdtemp(prefix="kd-", dir="/tmp")
        self.socket_path = os.path.join(self._dir, "kido-d.sock")
        self.requests: list[dict[str, Any]] = []
        self.connections = 0
        self.fail_on_fork_n = fail_on_fork_n
        self.delay_fork_sec = delay_fork_sec
        self.oversized_status = oversized_status
        self.trickle_status = trickle_status
        self.fail_rollback = fail_rollback
        self.reset_on_rollback = reset_on_rollback
        self.eof_on_rollback = eof_on_rollback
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
                    if req.get("op") == "status" and self.oversized_status:
                        try:
                            conn.sendall((b'{"ok":true,"pad":"' + b"A" * 70000 + b'"}\n'))
                        except OSError:
                            pass
                        return
                    if req.get("op") == "status" and self.trickle_status:
                        # Trickle 1 byte every 30ms to test total monotonic deadline.
                        for _ in range(30):
                            if self._stop.is_set():
                                return
                            try:
                                conn.sendall(b" ")
                            except OSError:
                                return
                            time.sleep(0.03)
                        return
                    if req.get("op") == "rollback" and self.reset_on_rollback:
                        try:
                            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                        except OSError:
                            pass
                        return
                    if req.get("op") == "rollback" and self.eof_on_rollback:
                        return
                    resp = self._dispatch(req)
                    try:
                        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                    except OSError:
                        return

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
            if self.delay_fork_sec > 0:
                time.sleep(self.delay_fork_sec)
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
        if op == "rollback":
            if self.fail_rollback:
                return {"ok": False, "error": "simulated rollback failure"}
            rb = req.get("rollback") or {}
            with self._lock:
                self._fork_seq += 1
                seq = self._fork_seq
            cid = f"drb{seq:09d}"
            return {
                "ok": True,
                "pid": 11000 + seq,
                "rollback": {
                    "id": cid,
                    "previousId": rb.get("container") or "",
                    "name": "preserved-name",
                    "snapshot": rb.get("snapshot") or "",
                    "state": "running",
                    "backend": "kvm",
                    "pid": 11000 + seq,
                    "agentPort": 21000 + seq,
                    "durationNs": 28_500_000,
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
    if sub in ("create", "rm"):
        print(args[-1])
        sys.exit(0)

if cmd == "fork":
    print(next_id("cfk"))
    sys.exit(0)

if cmd == "rollback":
    idx = args.index("--")
    prev_id = args[idx + 1]
    snap_name = args[idx + 2]
    new_id = next_id("crb")
    if "--json" in args:
        print(
            json.dumps(
                {
                    "id": new_id,
                    "previous_id": prev_id,
                    "name": "cli-preserved",
                    "snapshot": snap_name,
                    "state": "running",
                    "duration_ms": 34.5,
                }
            )
        )
    else:
        print(new_id)
    sys.exit(0)

if cmd == "rm":
    sys.exit(0)

if cmd == "exec":
    idx = args.index("--")
    sb_id = args[idx + 1]
    guest_argv = args[idx + 2:]
    if guest_argv[0] == "sleep-pid":
        (state_dir / "sleep.pid").write_text(str(os.getpid()))
        time.sleep(float(guest_argv[1]))
        sys.exit(0)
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
        target = guest_argv[3]
        if target == "/tmp/corrupt-b64":
            print("NOT!!VALID!!BASE64!!")
            sys.exit(0)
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

            rb = dc.rollback(
                "run000000001",
                "warm-state",
                disk_mode="ephemeral",
                disk_ram_budget="64M",
                disk_quota="512M",
                hugepages=True,
                isolation="strict",
                headless=True,
            )
            self.assertEqual(rb.id, "drb000000002")
            self.assertEqual(rb.previous_id, "run000000001")
            self.assertEqual(rb.name, "preserved-name")
            self.assertEqual(rb.snapshot, "warm-state")
            self.assertEqual(rb.duration_ns, 28_500_000)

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
        rb_wire = daemon.requests[3]
        self.assertEqual(rb_wire["op"], "rollback")
        self.assertEqual(
            rb_wire["rollback"],
            {
                "container": "run000000001",
                "snapshot": "warm-state",
                "diskMode": "ephemeral",
                "diskRamBudget": "64M",
                "diskQuota": "512M",
                "hugepages": True,
                "isolation": "strict",
                "headless": True,
            },
        )

    def test_daemon_oversized_and_trickle_deadline(self) -> None:
        # Oversized response closes socket and raises KidoError.
        d_over = MockKidoDaemon(oversized_status=True)
        self.addCleanup(d_over.close)
        with DaemonClient(d_over.socket_path) as dc:
            with self.assertRaises(KidoError):
                dc.status(timeout=2.0)
            self.assertIsNone(dc._sock)

        # Trickle server fails at total wall deadline rather than resetting per chunk.
        d_slow = MockKidoDaemon(trickle_status=True)
        self.addCleanup(d_slow.close)
        with DaemonClient(d_slow.socket_path) as dc:
            t0 = time.monotonic()
            with self.assertRaises(KidoError):
                dc.status(timeout=0.15)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 0.8)
            self.assertIsNone(dc._sock)

    def test_daemon_socket_path_go_clean_parity(self) -> None:
        # Clean POSIX path before <100 check and before FNV-1a hash; obey TMPDIR.
        self.assertEqual(daemon_socket_path("/tmp//kido/./sub/.."), "/tmp/kido/kido-d.sock")
        long_unclean = (
            "/tmp//very/long/kido/data/path/./exceeding/one/hundred/bytes/for/fnv1a/parity/check/1234567890/abcdef/"
        )
        old_tmp = os.environ.get("TMPDIR")
        os.environ["TMPDIR"] = "/tmp"
        try:
            sock = daemon_socket_path(long_unclean)
        finally:
            if old_tmp is None:
                os.environ.pop("TMPDIR", None)
            else:
                os.environ["TMPDIR"] = old_tmp
        self.assertEqual(sock, "/tmp/kido-d-39463f737a2c2511.sock")

    def test_daemon_errors_and_unavailable(self) -> None:
        daemon = MockKidoDaemon()
        self.addCleanup(daemon.close)
        with DaemonClient(daemon.socket_path) as dc:
            with self.assertRaises(KidoError):
                dc.prewarm(source="missing")

        missing_sock = os.path.join(tempfile.gettempdir(), "kido-d-nonexistent-99999.sock")
        with DaemonClient(missing_sock) as dc:
            with self.assertRaises(DaemonUnavailableError):
                dc.status()


class TestSyncSDK(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="kido-sdk-test-")
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.fake_bin = make_fake_kido(self.tmp)
        self.home = os.path.join(self.tmp, "home")

    def test_five_line_workflow_and_bounded_daemon_pool(self) -> None:
        daemon = MockKidoDaemon()
        self.addCleanup(daemon.close)
        client = KidoClient(
            kido_bin=self.fake_bin,
            home=self.home,
            socket_path=daemon.socket_path,
            max_daemon_pool=4,
        )
        self.addCleanup(client.close)

        with Sandbox.start("linux-alpine:latest", cpus=2, memory_mb=512, client=client) as base:
            orig_id = base.id
            snap = base.snapshot("warm-state")
            # Repeat fork_many rounds to prove bounded pool reuses sockets without FD growth.
            for _ in range(3):
                with snap.fork_many(8, max_workers=4, disk_mode="ephemeral", isolation="strict") as branches:
                    self.assertEqual(len(branches), 8)
                    self.assertTrue(all(b.id.startswith("dfk") for b in branches))
            self.assertLessEqual(len(client._live_daemons), 4)

            rb = base.rollback(snap, disk_mode="ephemeral", isolation="strict")
            self.assertEqual(rb.previous_id, orig_id)
            self.assertEqual(rb.name, "preserved-name")
            self.assertTrue(rb.id.startswith("drb"))
            self.assertAlmostEqual(rb.duration_ms, 28.5, places=1)
            self.assertEqual(base.id, rb.id)
            self.assertEqual(base.name, "preserved-name")
            rewound_id = base.id

        calls = read_cli_calls(self.home)
        self.assertFalse(any(c[0] in ("fork", "rollback") for c in calls))
        rm_targets = [c[-1] for c in calls if c[0] == "rm"]
        self.assertNotIn(orig_id, rm_targets)
        self.assertIn(rewound_id, rm_targets)
        self.assertTrue(any(r.get("op") == "rollback" for r in daemon.requests))

    def test_partial_fork_error_exposes_batch_without_leaks(self) -> None:
        # atomic=False raises PartialForkError with usable ForkBatch.
        daemon = MockKidoDaemon(fail_on_fork_n=3)
        self.addCleanup(daemon.close)
        client = KidoClient(kido_bin=self.fake_bin, home=self.home, socket_path=daemon.socket_path)
        self.addCleanup(client.close)

        with self.assertRaises(PartialForkError) as ctx:
            client.fork_many("warm-state", 5, max_workers=1, atomic=False)
        self.assertEqual(len(ctx.exception.batch), 4)
        self.assertEqual(len(ctx.exception.errors), 1)
        with ctx.exception.batch:
            pass
        calls = read_cli_calls(self.home)
        self.assertEqual(len([c for c in calls if c[0] == "rm"]), 4)

    def test_cli_fallback_argv_safety_and_strict_base64(self) -> None:
        missing_sock = os.path.join(self.tmp, "absent.sock")
        client = KidoClient(kido_bin=self.fake_bin, home=self.home, socket_path=missing_sock)
        self.addCleanup(client.close)

        with Sandbox.start("linux-alpine:latest", network="none", isolation="strict", client=client) as sb:
            child = sb.fork(name="cli-child", rm=True, disk_mode="ephemeral", disk_quota="256M", disk_ram_budget="64M")
            self.assertTrue(child.id.startswith("cfk"))
            hostile = ["; touch /tmp/pwned", "$(whoami)", "`id`", "--flag-like"]
            res = child.exec(["echo-argv", *hostile])
            self.assertEqual(json.loads(res.stdout)["argv"], hostile)

            weird_path = "/tmp/sub dir/file'quote; $(id).bin"
            raw_bytes = b"\x00\x01\x02hello\xff\xfe\n"
            child.write_file(weird_path, raw_bytes)
            self.assertEqual(child.read_file(weird_path), raw_bytes)

            # Corrupt base64 wraps into KidoError instead of raw binascii.Error.
            with self.assertRaises(KidoError):
                child.read_file("/tmp/corrupt-b64")
            rb = sb.rollback("warm-snap", disk_mode="ephemeral", disk_quota="256M")
            self.assertTrue(rb.id.startswith("crb"))
            self.assertEqual(rb.name, "cli-preserved")
            self.assertAlmostEqual(rb.duration_ms, 34.5, places=1)
            child.destroy()

        calls = read_cli_calls(self.home)
        rb_calls = [c for c in calls if c[0] == "rollback"]
        self.assertEqual(len(rb_calls), 1)
        self.assertIn("--json", rb_calls[0])
        self.assertIn("--disk-mode", rb_calls[0])
        self.assertIn("--disk-quota", rb_calls[0])

    def test_validation_rejects_trailing_newlines_bools_and_bad_sizes(self) -> None:
        client = KidoClient(kido_bin=self.fake_bin, home=self.home, use_daemon=False)
        self.addCleanup(client.close)
        # \A...\Z anchors reject trailing newline bypasses.
        for bad_call in [
            lambda: client.start("linux-alpine:latest\n"),
            lambda: client.start("linux-alpine:latest", cpus=True),  # type: ignore[arg-type]
            lambda: client.start("linux-alpine:latest", memory_mb=False),  # type: ignore[arg-type]
            lambda: client.exec("sb1\n", ["id"]),
            lambda: client.exec("sb1", ["id"], user="-root"),
            lambda: client.exec("sb1", ["id"], user="root\n"),
            lambda: client.exec("sb1", "echo string-forbidden"),  # type: ignore[arg-type]
            lambda: client.fork("snap1", disk_quota="256M\n"),
            lambda: client.fork("snap1", disk_ram_budget="-128M"),
            lambda: client.fork_many("snap1", True),  # type: ignore[arg-type]
            lambda: client.rollback("sb1\n", "snap1"),
            lambda: client.rollback("sb..1", "snap1"),
            lambda: client.rollback("sb1", "snap1\n"),
            lambda: client.rollback("sb1", "snap..1"),
            lambda: client.rollback("sb1", "snap1", disk_mode="bogus"),
            lambda: client.rollback("sb1", "snap1", isolation="bogus"),
            lambda: client.rollback("sb1", "snap1", disk_quota="256M\n"),
            lambda: client.rollback("sb1", "snap1", disk_ram_budget="-64M"),
        ]:
            with self.assertRaises(ValidationError):
                bad_call()

    def test_sync_rollback_fails_closed_on_daemon_error_reset_eof_and_closed_client(self) -> None:
        # Daemon error must not fall through to CLI double-execution.
        d_err = MockKidoDaemon(fail_rollback=True)
        self.addCleanup(d_err.close)
        c_err = KidoClient(kido_bin=self.fake_bin, home=self.home, socket_path=d_err.socket_path)
        self.addCleanup(c_err.close)
        with self.assertRaises(KidoError) as ctx:
            c_err.rollback("run000000001", "warm-state")
        self.assertNotIsInstance(ctx.exception, DaemonUnavailableError)
        self.assertEqual(read_cli_calls(self.home), [])

        # Peer RST (SO_LINGER) after receiving rollback must fail closed with 0 CLI calls.
        d_rst = MockKidoDaemon(reset_on_rollback=True)
        self.addCleanup(d_rst.close)
        c_rst = KidoClient(kido_bin=self.fake_bin, home=self.home, socket_path=d_rst.socket_path)
        self.addCleanup(c_rst.close)
        with self.assertRaises(KidoError) as ctx:
            c_rst.rollback("run000000001", "warm-state")
        self.assertNotIsInstance(ctx.exception, DaemonUnavailableError)
        self.assertEqual(read_cli_calls(self.home), [])

        # Peer EOF after receiving rollback must fail closed with 0 CLI calls.
        d_eof = MockKidoDaemon(eof_on_rollback=True)
        self.addCleanup(d_eof.close)
        c_eof = KidoClient(kido_bin=self.fake_bin, home=self.home, socket_path=d_eof.socket_path)
        self.addCleanup(c_eof.close)
        with self.assertRaises(KidoError) as ctx:
            c_eof.rollback("run000000001", "warm-state")
        self.assertNotIsInstance(ctx.exception, DaemonUnavailableError)
        self.assertEqual(read_cli_calls(self.home), [])

        # Closed client must fail closed without falling through to CLI subprocess.
        c_closed = KidoClient(kido_bin=self.fake_bin, home=self.home, socket_path=d_err.socket_path)
        c_closed.close()
        with self.assertRaises(KidoError) as ctx:
            c_closed.rollback("run000000001", "warm-state")
        self.assertNotIsInstance(ctx.exception, DaemonUnavailableError)
        self.assertEqual(read_cli_calls(self.home), [])

    def test_rollback_json_and_wire_type_validation(self) -> None:
        # Malformed CLI JSON id/fields raise KidoError; non-finite duration_ms falls back cleanly.
        for bad_json in [
            json.dumps({"id": None}),
            json.dumps({"id": 12345}),
            json.dumps({"id": "crb000000001", "name": 99}),
            json.dumps({"id": "crb000000001", "previous_id": ["x"]}),
        ]:
            with self.assertRaises(KidoError):
                parse_rollback_json(bad_json, sandbox_id="sb1", snap_name="s1", fallback_ms=12.0)

        rb_nan = parse_rollback_json(
            '{"id":"crb000000001","previous_id":null,"name":null,"snapshot":null,"duration_ms":NaN}',
            sandbox_id="sb1",
            snap_name="s1",
            fallback_ms=12.5,
        )
        self.assertEqual(rb_nan.previous_id, "sb1")
        self.assertEqual(rb_nan.name, "crb000000001")
        self.assertEqual(rb_nan.snapshot, "s1")
        self.assertAlmostEqual(rb_nan.duration_ms, 12.5, places=1)

        # Malformed DaemonRollbackResult wire payloads raise KidoError (never "None" or TypeError).
        for bad_wire in [
            {"id": None},
            {"id": 123},
            {"id": "drb1", "name": 42},
            {"id": "drb1", "pid": "not-an-int"},
            {"id": "drb1", "durationNs": True},
        ]:
            with self.assertRaises(KidoError):
                DaemonRollbackResult.from_wire(bad_wire)
        good = DaemonRollbackResult.from_wire({"id": "drb1", "previousId": None, "name": None, "pid": None})
        self.assertEqual(good.previous_id, "")
        self.assertEqual(good.name, "")
        self.assertEqual(good.pid, 0)

    def test_uncapped_sync_batch_pool_cpus_memory_and_optional_quota(self) -> None:
        self.assertGreaterEqual(DEF_WORKERS, 8)
        self.assertGreaterEqual(DEF_DAEMON_POOL, 32)
        self.assertGreaterEqual(DEF_ASYNC_CONC, 16)

        daemon = MockKidoDaemon()
        self.addCleanup(daemon.close)
        # Arbitrary positive pool size > 32 and unlimited default max_fork_batch.
        client = KidoClient(
            kido_bin=self.fake_bin,
            home=self.home,
            socket_path=daemon.socket_path,
            max_daemon_pool=128,
        )
        self.addCleanup(client.close)
        self.assertEqual(client.max_daemon_pool, 128)
        self.assertIsNone(client.max_fork_batch)

        # cpus > 32 and memory_mb > 65536 pass validation cleanly.
        with client.start("linux-alpine:latest", cpus=64, memory_mb=131072) as sb:
            self.assertTrue(sb.id.startswith("run"))
        calls = read_cli_calls(self.home)
        run_args = next(c for c in calls if c[0] == "run")
        self.assertIn("64", run_args)
        self.assertIn("131072", run_args)

        # > 64 branches succeed by default (no hardcoded 64 cap).
        with client.fork_many("warm-state", 72, max_workers=16) as batch:
            self.assertEqual(len(batch), 72)

        # Explicit max_fork_batch quota on client and per-call is enforced; 0/None is unlimited.
        quoted = KidoClient(
            kido_bin=self.fake_bin,
            home=self.home,
            socket_path=daemon.socket_path,
            max_fork_batch=10,
        )
        self.addCleanup(quoted.close)
        with self.assertRaises(ValidationError):
            quoted.fork_many("warm-state", 11)
        # Per-call max_fork_batch=0 or > client quota must fail closed against client quota=10.
        with self.assertRaises(ValidationError):
            quoted.fork_many("warm-state", 11, max_fork_batch=0)
        with self.assertRaises(ValidationError):
            quoted.fork_many("warm-state", 11, max_fork_batch=20)
        with quoted.fork_many("warm-state", 10) as b10:
            self.assertEqual(len(b10), 10)
        with self.assertRaises(ValidationError):
            client.fork_many("warm-state", 5, max_fork_batch=4)

        unlimited0 = KidoClient(
            kido_bin=self.fake_bin,
            home=self.home,
            socket_path=daemon.socket_path,
            max_fork_batch=0,
        )
        self.addCleanup(unlimited0.close)
        self.assertIsNone(unlimited0.max_fork_batch)

        # Distinct overflow message for memory_mb > MAX_SAFE_MEM_MB and cpus > MAX_SAFE_CPUS.
        with self.assertRaisesRegex(ValidationError, "exceeds byte-size range"):
            client.start("linux-alpine:latest", memory_mb=MAX_SAFE_MEM_MB + 1)
        with self.assertRaises(ValidationError):
            client.start("linux-alpine:latest", cpus=MAX_SAFE_CPUS + 1)

        # Invalid lower bounds, bool-as-int, and pool sizes still fail validation.
        for bad in [
            lambda: KidoClient(max_daemon_pool=0),
            lambda: KidoClient(max_daemon_pool=True),  # type: ignore[arg-type]
            lambda: KidoClient(max_fork_batch=-1),
            lambda: KidoClient(max_fork_batch=True),  # type: ignore[arg-type]
            lambda: client.start("linux-alpine:latest", cpus=0),
            lambda: client.start("linux-alpine:latest", memory_mb=128),
            lambda: client.fork_many("warm-state", 0),
            lambda: client.fork_many("warm-state", 1, max_workers=True),  # type: ignore[arg-type]
            lambda: client.fork_many("warm-state", 1, max_fork_batch=True),  # type: ignore[arg-type]
        ]:
            with self.assertRaises(ValidationError):
                bad()


class TestAsyncSDK(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="kido-async-test-")
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.fake_bin = make_fake_kido(self.tmp)
        self.home = os.path.join(self.tmp, "home")

    async def test_async_64_branch_fanout_prewarm_and_rollback(self) -> None:
        daemon = MockKidoDaemon()
        self.addCleanup(daemon.close)
        client = AsyncKidoClient(kido_bin=self.fake_bin, home=self.home, socket_path=daemon.socket_path)

        st = await AsyncDaemonClient(daemon.socket_path).status()
        self.assertEqual(st.pool_size, 4)

        async with AsyncSandbox.start("linux-alpine:latest", cpus=2, memory_mb=512, client=client) as base:
            orig_id = base.id
            snap = await base.snapshot("warm-async")
            await snap.prewarm()
            async with await snap.fork_many(
                64, max_concurrency=16, name_prefix="w", disk_quota="256M", disk_ram_budget="64M"
            ) as branches:
                self.assertEqual(len(branches), 64)
                results = await branches.exec_many(["echo-argv", "async-ok"], max_concurrency=16)
                self.assertEqual(len(results), 64)
                self.assertTrue(all(r.ok for r in results))
            rb = await base.rollback(snap)
            self.assertEqual(rb.previous_id, orig_id)
            self.assertEqual(rb.name, "preserved-name")
            self.assertTrue(rb.id.startswith("drb"))
            self.assertEqual(base.id, rb.id)
            await snap.remove()

        # Verify async CLI rollback fallback when daemon socket is absent.
        cli_only = AsyncKidoClient(
            kido_bin=self.fake_bin,
            home=self.home,
            socket_path=os.path.join(self.tmp, "missing-async.sock"),
        )
        rb_cli = await cli_only.rollback("run000000001", "warm-async", disk_mode="ephemeral")
        self.assertTrue(rb_cli.id.startswith("crb"))
        self.assertEqual(rb_cli.name, "cli-preserved")

    async def test_async_cancel_kills_subprocess_and_reaps_atomic_forks(self) -> None:
        # Cancelling an async CLI subprocess kills and reaps the OS child process.
        client = AsyncKidoClient(kido_bin=self.fake_bin, home=self.home, use_daemon=False)
        task = asyncio.create_task(client.exec("run000000001", ["sleep-pid", "30"], timeout=30.0))
        pid_file = pathlib.Path(self.home) / "sleep.pid"
        for _ in range(50):
            if pid_file.exists():
                break
            await asyncio.sleep(0.02)
        self.assertTrue(pid_file.exists(), "fake kido sleep-pid never started")
        child_pid = int(pid_file.read_text().strip())

        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.05)
        with self.assertRaises(ProcessLookupError):
            os.kill(child_pid, 0)

        # Cancelling async fork_many(atomic=True) propagates CancelledError and cleans up.
        daemon = MockKidoDaemon(delay_fork_sec=0.05)
        self.addCleanup(daemon.close)
        dclient = AsyncKidoClient(kido_bin=self.fake_bin, home=self.home, socket_path=daemon.socket_path)
        ftask = asyncio.create_task(dclient.fork_many("warm", 6, max_concurrency=2, atomic=True))
        await asyncio.sleep(0.08)
        ftask.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await ftask

    async def test_async_partial_fork_error(self) -> None:
        daemon = MockKidoDaemon(fail_on_fork_n=2)
        self.addCleanup(daemon.close)
        client = AsyncKidoClient(kido_bin=self.fake_bin, home=self.home, socket_path=daemon.socket_path)
        with self.assertRaises(PartialForkError) as ctx:
            await client.fork_many("warm", 4, max_concurrency=1, atomic=False)
        self.assertEqual(len(ctx.exception.batch), 3)
        await ctx.exception.batch.destroy_all()

    async def test_async_rollback_fail_closed_and_validation(self) -> None:
        daemon = MockKidoDaemon(fail_rollback=True)
        self.addCleanup(daemon.close)
        client = AsyncKidoClient(kido_bin=self.fake_bin, home=self.home, socket_path=daemon.socket_path)
        with self.assertRaises(KidoError) as ctx:
            await client.rollback("run000000001", "warm-async")
        self.assertNotIsInstance(ctx.exception, DaemonUnavailableError)
        self.assertEqual(read_cli_calls(self.home), [])

        for bad_coro in [
            client.rollback("sb1\n", "snap1"),
            client.rollback("sb..1", "snap1"),
            client.rollback("sb1", "snap1\n"),
            client.rollback("sb1", "snap..1"),
            client.rollback("sb1", "snap1", disk_mode="bogus"),
            client.rollback("sb1", "snap1", isolation="bogus"),
            client.rollback("sb1", "snap1", disk_quota="256M\n"),
            client.rollback("sb1", "snap1", disk_ram_budget="-64M"),
        ]:
            with self.assertRaises(ValidationError):
                await bad_coro

    async def test_uncapped_async_batch_cpus_memory_and_optional_quota(self) -> None:
        daemon = MockKidoDaemon()
        self.addCleanup(daemon.close)
        client = AsyncKidoClient(
            kido_bin=self.fake_bin,
            home=self.home,
            socket_path=daemon.socket_path,
        )
        async with AsyncSandbox.start("linux-alpine:latest", cpus=96, memory_mb=262144, client=client) as sb:
            self.assertTrue(sb.id.startswith("run"))

        # > 64 branches succeed asynchronously without artificial 64 ceiling.
        async with await client.fork_many("warm-async", 80, max_concurrency=32) as branches:
            self.assertEqual(len(branches), 80)

        quoted = AsyncKidoClient(
            kido_bin=self.fake_bin,
            home=self.home,
            socket_path=daemon.socket_path,
            max_fork_batch=12,
        )
        with self.assertRaises(ValidationError):
            await quoted.fork_many("warm-async", 13)
        with self.assertRaises(ValidationError):
            await quoted.fork_many("warm-async", 13, max_fork_batch=0)
        with self.assertRaises(ValidationError):
            await quoted.fork_many("warm-async", 13, max_fork_batch=20)
        with self.assertRaises(ValidationError):
            await client.fork_many("warm-async", 5, max_fork_batch=3)
        with self.assertRaises(ValidationError):
            await client.fork_many("warm-async", 1, max_concurrency=True)  # type: ignore[arg-type]
        with self.assertRaises(ValidationError):
            await client.fork_many("warm-async", 1, max_fork_batch=True)  # type: ignore[arg-type]
        with self.assertRaises(ValidationError):
            await client.start("linux-alpine:latest", cpus=0)
        with self.assertRaises(ValidationError):
            await client.start("linux-alpine:latest", cpus=MAX_SAFE_CPUS + 1)
        with self.assertRaises(ValidationError):
            await client.start("linux-alpine:latest", memory_mb=128)
        with self.assertRaisesRegex(ValidationError, "exceeds byte-size range"):
            await client.start("linux-alpine:latest", memory_mb=MAX_SAFE_MEM_MB + 1)


if __name__ == "__main__":
    unittest.main()
