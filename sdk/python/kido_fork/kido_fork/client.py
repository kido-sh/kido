# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

"""Synchronous Kido SDK: KidoClient, Sandbox, Snapshot, ExecResult, ForkBatch."""

from __future__ import annotations

import base64
import binascii
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import dataclasses
import json
import math
import os
import queue
import re
import secrets
import shutil
import subprocess
import threading
import time
from typing import Any, Iterator, Sequence, overload

from .daemon import DaemonClient, ForkResult, daemon_socket_path, default_home
from .errors import (
    DaemonUnavailableError,
    ExecTimeoutError,
    KidoError,
    PartialForkError,
    ValidationError,
)

REF_RE = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}\Z")
IMAGE_RE = re.compile(
    r"\A[a-z0-9]+(?:[._-][a-z0-9]+)*(?::[0-9]+)?"
    r"(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*"
    r"(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?\Z"
)
ENV_KEY_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")
USER_RE = re.compile(r"\A[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}(?::[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62})?\Z")
BYTE_SIZE_RE = re.compile(r"\A[0-9]+[kKmMgGtT]?\Z")

VALID_DISK_MODES = frozenset({"auto", "ephemeral", "persistent"})
VALID_ISOLATIONS = frozenset({"standard", "strict"})
DEF_WORKERS = max(8, os.cpu_count() or 8)
DEF_DAEMON_POOL = max(32, DEF_WORKERS * 4)
MIN_MEM_MB = 256
MAX_SAFE_MEM_MB = ((1 << 63) - 1) >> 20
MAX_SAFE_CPUS = (1 << 31) - 1
CLEANUP_TIMEOUT_SEC = 15.0

READ_FILE_PY = (
    "import base64,pathlib,sys;"
    "sys.stdout.buffer.write(base64.b64encode(pathlib.Path(sys.argv[1]).read_bytes()))"
)
WRITE_FILE_PY = (
    "import base64,pathlib,sys;"
    "p=pathlib.Path(sys.argv[1]);"
    "p.parent.mkdir(parents=True,exist_ok=True);"
    "p.write_bytes(base64.b64decode(sys.stdin.buffer.read()))"
)


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def validate_max_fork_batch(value: int | None) -> int | None:
    if value is None:
        return None
    if not _is_strict_int(value) or value < 0:
        raise ValidationError("max_fork_batch must be a non-negative integer or None")
    return value if value > 0 else None


def resolve_fork_batch_limit(client_limit: int | None, call_limit: int | None) -> int | None:
    eff_call = validate_max_fork_batch(call_limit)
    if client_limit is not None and eff_call is not None:
        return min(client_limit, eff_call)
    return eff_call if eff_call is not None else client_limit


def validate_ref(label: str, value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValidationError(f"{label} must be a non-empty string")
    if ".." in value or not REF_RE.match(value):
        raise ValidationError(f"invalid {label} {value!r}")
    return value


def validate_image(image: str) -> str:
    if not isinstance(image, str) or not image or len(image) > 255:
        raise ValidationError("image must be a non-empty string (<= 255 chars)")
    if "@" in image or ".." in image or "//" in image or not IMAGE_RE.match(image):
        raise ValidationError(f"invalid image {image!r}")
    return image


def validate_guest_path(path: str) -> str:
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path:
        raise ValidationError(f"guest path must be an absolute path without NUL bytes: {path!r}")
    for ch in path:
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            raise ValidationError(f"guest path contains control character: {path!r}")
    return path


def validate_argv(cmd: Sequence[str]) -> list[str]:
    if isinstance(cmd, (str, bytes)):
        raise ValidationError("cmd must be an argv sequence of strings, never a shell string")
    args = list(cmd)
    if not args or not args[0]:
        raise ValidationError("cmd must contain at least one non-empty argument")
    for item in args:
        if not isinstance(item, str) or "\x00" in item:
            raise ValidationError("each argv item must be a string without NUL bytes")
    return args


def validate_env(env: dict[str, str] | Sequence[str] | None) -> list[str]:
    if env is None:
        return []
    out: list[str] = []
    if isinstance(env, dict):
        for k, v in env.items():
            if not isinstance(k, str) or not ENV_KEY_RE.match(k):
                raise ValidationError(f"invalid env key {k!r}")
            if not isinstance(v, str) or "\x00" in v:
                raise ValidationError(f"invalid env value for {k!r}")
            out.append(f"{k}={v}")
        return out
    for entry in env:
        if not isinstance(entry, str) or "=" not in entry or "\x00" in entry:
            raise ValidationError(f"invalid env entry {entry!r}")
        k, _ = entry.split("=", 1)
        if not ENV_KEY_RE.match(k):
            raise ValidationError(f"invalid env key {k!r}")
        out.append(entry)
    return out


def validate_disk_mode(mode: str | None) -> str | None:
    if mode is None or mode == "":
        return None
    if mode not in VALID_DISK_MODES:
        raise ValidationError(f"invalid disk_mode {mode!r}")
    return mode


def validate_isolation(iso: str | None) -> str | None:
    if iso is None or iso == "":
        return None
    if iso not in VALID_ISOLATIONS:
        raise ValidationError(f"invalid isolation {iso!r}")
    return iso


def validate_network(network: str | None) -> str | None:
    if network is None or network == "":
        return None
    if network in ("default", "bridge", "none"):
        return network
    return validate_ref("network", network)


def validate_user(user: str | None) -> str | None:
    if user is None or user == "":
        return None
    if not isinstance(user, str) or ".." in user or not USER_RE.match(user):
        raise ValidationError(f"invalid user {user!r}")
    return user


def validate_byte_size(label: str, size: str | None) -> str | None:
    if size is None or size == "":
        return None
    if not isinstance(size, str) or not BYTE_SIZE_RE.match(size):
        raise ValidationError(f"invalid {label} {size!r}: want digits with optional K/M/G/T suffix")
    return size


def decode_b64_strict(text: str) -> bytes:
    """Decode strict ASCII base64, wrapping malformed payloads in KidoError."""
    try:
        raw = text.strip().encode("ascii")
        return base64.b64decode(raw, validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise KidoError(f"invalid base64 payload from guest: {exc}") from exc


@dataclasses.dataclass(frozen=True)
class ExecResult:
    """Result of executing a command inside a Kido sandbox."""

    exit_code: int
    stdout: str
    stderr: str
    duration_ms: float

    @property
    def ok(self) -> bool:
        return self.exit_code == 0

    def check(self) -> ExecResult:
        if self.exit_code != 0:
            raise KidoError(
                f"command exited with status {self.exit_code}",
                exit_code=self.exit_code,
                stderr=self.stderr,
            )
        return self


@dataclasses.dataclass(frozen=True)
class RollbackResult:
    """Result of rewinding a sandbox to a saved snapshot."""

    id: str
    previous_id: str
    name: str
    snapshot: str
    duration_ms: float


def _opt_json_str(data: dict[str, Any], key: str, fallback: str) -> str:
    val = data.get(key)
    if val is None or val == "":
        return fallback
    if not isinstance(val, str):
        raise KidoError(f"invalid kido rollback JSON field {key!r}: expected string")
    return val


def parse_rollback_json(
    stdout: str,
    *,
    sandbox_id: str,
    snap_name: str,
    fallback_ms: float,
) -> RollbackResult:
    """Parse `kido rollback --json` stdout into a validated RollbackResult."""
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise KidoError(f"invalid kido rollback JSON output: {exc}") from exc
    if not isinstance(data, dict):
        raise KidoError("invalid kido rollback JSON output: expected object")
    raw_id = data.get("id")
    if not isinstance(raw_id, str) or not raw_id:
        raise KidoError("kido rollback returned missing or non-string container ID")
    validate_ref("sandbox_id", raw_id)
    prev_id = _opt_json_str(data, "previous_id", sandbox_id)
    name = _opt_json_str(data, "name", raw_id)
    snapshot = _opt_json_str(data, "snapshot", snap_name)
    raw_ms = data.get("duration_ms")
    dur_ms = (
        float(raw_ms)
        if isinstance(raw_ms, (int, float))
        and not isinstance(raw_ms, bool)
        and math.isfinite(raw_ms)
        and raw_ms > 0
        else fallback_ms
    )
    return RollbackResult(
        id=raw_id,
        previous_id=prev_id,
        name=name,
        snapshot=snapshot,
        duration_ms=dur_ms,
    )


class KidoClient:
    """Synchronous client combining a bounded kido-d socket pool with kido CLI fallback."""

    def __init__(
        self,
        *,
        kido_bin: str | None = None,
        home: str | None = None,
        socket_path: str | None = None,
        use_daemon: bool = True,
        default_timeout: float = 60.0,
        max_daemon_pool: int | None = None,
        max_fork_batch: int | None = None,
    ) -> None:
        if max_daemon_pool is None:
            pool_size = DEF_DAEMON_POOL
        else:
            if not _is_strict_int(max_daemon_pool) or max_daemon_pool < 1:
                raise ValidationError("max_daemon_pool must be a positive integer")
            pool_size = max_daemon_pool
        self.kido_bin = kido_bin or os.environ.get("KIDO_BIN") or shutil.which("kido") or "kido"
        self.home = home or default_home()
        self.socket_path = socket_path or daemon_socket_path(self.home)
        self.use_daemon = use_daemon
        self.default_timeout = default_timeout
        self.max_daemon_pool = pool_size
        self.max_fork_batch = validate_max_fork_batch(max_fork_batch)
        self._pool_lock = threading.Lock()
        self._closed = False
        self._pool: queue.LifoQueue[DaemonClient] = queue.LifoQueue(maxsize=pool_size)
        self._live_daemons: set[DaemonClient] = set()

    def __enter__(self) -> KidoClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        with self._pool_lock:
            self._closed = True
            clients = list(self._live_daemons)
            self._live_daemons.clear()
            while True:
                try:
                    self._pool.get_nowait()
                except queue.Empty:
                    break
        for dc in clients:
            dc.close()

    @contextmanager
    def _borrow_daemon(self) -> Iterator[DaemonClient]:
        dc: DaemonClient | None = None
        with self._pool_lock:
            if self._closed:
                raise KidoError("client is closed")
            try:
                dc = self._pool.get_nowait()
            except queue.Empty:
                dc = DaemonClient(self.socket_path)
                self._live_daemons.add(dc)
        try:
            yield dc
        finally:
            should_close = False
            with self._pool_lock:
                if self._closed:
                    self._live_daemons.discard(dc)
                    should_close = True
                else:
                    try:
                        self._pool.put_nowait(dc)
                    except queue.Full:
                        self._live_daemons.discard(dc)
                        should_close = True
            if should_close:
                dc.close()

    def _cli_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["KIDO_HOME"] = self.home
        return env

    def _run_cli(
        self,
        args: list[str],
        *,
        stdin_bytes: bytes | None = None,
        timeout: float | None = None,
        allow_nonzero: bool = False,
    ) -> tuple[int, str, str, float]:
        full_argv = [self.kido_bin, *args]
        eff_timeout = self.default_timeout if timeout is None else timeout
        t0 = time.monotonic()
        try:
            run_kwargs: dict[str, Any] = {
                "capture_output": True,
                "timeout": eff_timeout,
                "env": self._cli_env(),
                "shell": False,
                "check": False,
            }
            if stdin_bytes is not None:
                run_kwargs["input"] = stdin_bytes
            else:
                run_kwargs["stdin"] = subprocess.DEVNULL
            proc = subprocess.run(full_argv, **run_kwargs)
        except subprocess.TimeoutExpired as exc:
            raise ExecTimeoutError(
                f"kido {args[0]} timed out after {eff_timeout}s",
                timeout=eff_timeout,
            ) from exc
        except FileNotFoundError as exc:
            raise KidoError(f"kido binary not found: {self.kido_bin}") from exc
        except OSError as exc:
            raise KidoError(f"failed to launch {self.kido_bin}: {exc}") from exc

        dur_ms = (time.monotonic() - t0) * 1000.0
        stdout = proc.stdout.decode("utf-8", errors="replace")
        stderr = proc.stderr.decode("utf-8", errors="replace")
        if proc.returncode != 0 and not allow_nonzero:
            msg = stderr.strip() or f"kido {args[0]} failed with exit code {proc.returncode}"
            raise KidoError(msg, exit_code=proc.returncode, stderr=stderr)
        return proc.returncode, stdout, stderr, dur_ms

    def start(
        self,
        image: str,
        *,
        name: str | None = None,
        cpus: int | None = None,
        memory_mb: int | None = None,
        gpu: bool = False,
        network: str | None = None,
        disk_mode: str | None = None,
        isolation: str | None = None,
        rm: bool = False,
        timeout: float | None = None,
    ) -> Sandbox:
        """Boot a detached Kido microVM sandbox and return a Sandbox handle."""
        validate_image(image)
        if name is not None:
            validate_ref("name", name)
        validate_network(network)
        validate_disk_mode(disk_mode)
        validate_isolation(isolation)
        if cpus is not None:
            if not _is_strict_int(cpus) or cpus < 1:
                raise ValidationError("cpus must be a positive integer")
            if cpus > MAX_SAFE_CPUS:
                raise ValidationError(f"cpus must be <= {MAX_SAFE_CPUS}")
        if memory_mb is not None:
            if not _is_strict_int(memory_mb) or memory_mb < MIN_MEM_MB:
                raise ValidationError(f"memory_mb must be an integer >= {MIN_MEM_MB}")
            if memory_mb > MAX_SAFE_MEM_MB:
                raise ValidationError("memory_mb exceeds byte-size range")

        args: list[str] = ["run", "-d", "--entrypoint", ""]
        if name:
            args.extend(["--name", name])
        if cpus is not None:
            args.extend(["--cpus", str(cpus)])
        if memory_mb is not None:
            args.extend(["--memory", str(memory_mb)])
        if gpu:
            args.append("--gpu")
        if network:
            args.extend(["--network", network])
        if disk_mode:
            args.extend(["--disk-mode", disk_mode])
        if isolation:
            args.extend(["--isolation", isolation])
        if rm:
            args.append("--rm")
        args.extend(["--", image])

        _, stdout, _, _ = self._run_cli(args, timeout=timeout)
        sandbox_id = stdout.strip().splitlines()[-1].strip() if stdout.strip() else ""
        if not sandbox_id:
            raise KidoError("kido run returned empty container ID")
        validate_ref("sandbox_id", sandbox_id)
        return Sandbox(id=sandbox_id, name=name or sandbox_id, image=image, client=self)

    def exec(
        self,
        sandbox_id: str,
        cmd: Sequence[str],
        *,
        env: dict[str, str] | Sequence[str] | None = None,
        workdir: str | None = None,
        user: str | None = None,
        stdin: bytes | str | None = None,
        timeout: float | None = None,
        check: bool = False,
    ) -> ExecResult:
        """Run an argv command inside a sandbox with zero shell interpolation."""
        validate_ref("sandbox_id", sandbox_id)
        argv = validate_argv(cmd)
        env_list = validate_env(env)
        if workdir is not None:
            validate_guest_path(workdir)
        validate_user(user)

        args: list[str] = ["exec"]
        stdin_bytes: bytes | None = None
        if stdin is not None:
            args.append("-i")
            stdin_bytes = stdin.encode("utf-8") if isinstance(stdin, str) else stdin
        for item in env_list:
            args.extend(["-e", item])
        if workdir:
            args.extend(["-w", workdir])
        if user:
            args.extend(["-u", user])
        args.extend(["--", sandbox_id, *argv])

        code, stdout, stderr, dur_ms = self._run_cli(
            args,
            stdin_bytes=stdin_bytes,
            timeout=timeout,
            allow_nonzero=True,
        )
        res = ExecResult(exit_code=code, stdout=stdout, stderr=stderr, duration_ms=dur_ms)
        if check:
            res.check()
        return res

    def snapshot(
        self,
        sandbox_id: str,
        name: str | None = None,
        *,
        stop: bool = False,
        timeout: float | None = None,
    ) -> Snapshot:
        """Create a named copy-on-write snapshot from a running sandbox."""
        validate_ref("sandbox_id", sandbox_id)
        snap_name = name or f"snap-{secrets.token_hex(4)}"
        validate_ref("snapshot", snap_name)
        args = ["snapshot", "create"]
        if stop:
            args.append("--stop")
        args.extend(["--", sandbox_id, snap_name])
        self._run_cli(args, timeout=timeout)
        return Snapshot(name=snap_name, source_id=sandbox_id, client=self)

    def remove_snapshot(self, name: str, *, timeout: float | None = None) -> None:
        validate_ref("snapshot", name)
        self._run_cli(["snapshot", "rm", "--", name], timeout=timeout)

    def fork(
        self,
        source: str,
        *,
        name: str | None = None,
        network: str | None = None,
        rm: bool = True,
        disk_mode: str | None = None,
        disk_ram_budget: str | None = None,
        disk_quota: str | None = None,
        hugepages: bool = False,
        isolation: str | None = None,
        headless: bool = False,
        timeout: float | None = None,
    ) -> Sandbox:
        """Fork one isolated microVM using kido-d direct socket with CLI fallback."""
        validate_ref("source", source)
        if name is not None:
            validate_ref("name", name)
        validate_network(network)
        validate_disk_mode(disk_mode)
        validate_byte_size("disk_ram_budget", disk_ram_budget)
        validate_byte_size("disk_quota", disk_quota)
        validate_isolation(isolation)

        if self.use_daemon:
            try:
                with self._borrow_daemon() as dc:
                    fres: ForkResult = dc.fork(
                        source,
                        name=name,
                        network=network,
                        rm=rm,
                        disk_mode=disk_mode,
                        disk_ram_budget=disk_ram_budget,
                        disk_quota=disk_quota,
                        hugepages=hugepages,
                        isolation=isolation,
                        headless=headless,
                        timeout=self.default_timeout if timeout is None else timeout,
                    )
                validate_ref("sandbox_id", fres.id)
                return Sandbox(
                    id=fres.id,
                    name=fres.name or name or fres.id,
                    client=self,
                    fork_duration_ns=fres.fork_duration_ns,
                )
            except DaemonUnavailableError:
                pass

        args = ["fork"]
        if name:
            args.extend(["--name", name])
        if network:
            args.extend(["--network", network])
        if rm:
            args.append("--rm")
        if disk_mode:
            args.extend(["--disk-mode", disk_mode])
        if disk_ram_budget:
            args.extend(["--disk-ram-budget", disk_ram_budget])
        if disk_quota:
            args.extend(["--disk-quota", disk_quota])
        if hugepages:
            args.append("--hugepages")
        if isolation:
            args.extend(["--isolation", isolation])
        if headless:
            args.append("--headless")
        args.extend(["--", source])

        _, stdout, _, dur_ms = self._run_cli(args, timeout=timeout)
        sandbox_id = stdout.strip().splitlines()[-1].strip() if stdout.strip() else ""
        if not sandbox_id:
            raise KidoError("kido fork returned empty container ID")
        validate_ref("sandbox_id", sandbox_id)
        return Sandbox(
            id=sandbox_id,
            name=name or sandbox_id,
            client=self,
            fork_duration_ns=int(dur_ms * 1_000_000),
        )

    def fork_many(
        self,
        source: str,
        count: int,
        *,
        max_workers: int = DEF_WORKERS,
        max_fork_batch: int | None = None,
        name_prefix: str | None = None,
        network: str | None = None,
        rm: bool = True,
        disk_mode: str | None = None,
        disk_ram_budget: str | None = None,
        disk_quota: str | None = None,
        hugepages: bool = False,
        isolation: str | None = None,
        headless: bool = False,
        atomic: bool = True,
        timeout: float | None = None,
    ) -> ForkBatch:
        """Concurrently fork count isolated sandboxes from source."""
        validate_ref("source", source)
        if not _is_strict_int(count) or count < 1:
            raise ValidationError("count must be a positive integer")
        eff_batch = resolve_fork_batch_limit(self.max_fork_batch, max_fork_batch)
        if eff_batch is not None and count > eff_batch:
            raise ValidationError(f"count must be between 1 and {eff_batch}")
        if not _is_strict_int(max_workers) or max_workers < 1:
            raise ValidationError("max_workers must be a positive integer")
        if name_prefix is not None:
            validate_ref("name_prefix", name_prefix)
            validate_ref("name_prefix", f"{name_prefix}-{count}")
        validate_network(network)
        validate_disk_mode(disk_mode)
        validate_byte_size("disk_ram_budget", disk_ram_budget)
        validate_byte_size("disk_quota", disk_quota)
        validate_isolation(isolation)
        workers = max(1, min(max_workers, count))

        created_lock = threading.Lock()
        created_by_idx: list[Sandbox | None] = [None] * count
        errors: list[BaseException] = []

        def _one(idx: int) -> Sandbox:
            child_name = f"{name_prefix}-{idx + 1}" if name_prefix else None
            sb = self.fork(
                source,
                name=child_name,
                network=network,
                rm=rm,
                disk_mode=disk_mode,
                disk_ram_budget=disk_ram_budget,
                disk_quota=disk_quota,
                hugepages=hugepages,
                isolation=isolation,
                headless=headless,
                timeout=timeout,
            )
            with created_lock:
                created_by_idx[idx] = sb
            return sb

        def _cleanup_created() -> None:
            with created_lock:
                to_clean = [s for s in created_by_idx if s is not None]
            for sb in to_clean:
                try:
                    sb.destroy(force=True, timeout=CLEANUP_TIMEOUT_SEC)
                except KidoError:
                    pass

        try:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [pool.submit(_one, i) for i in range(count)]
                for fut in futs:
                    try:
                        fut.result()
                    except Exception as exc:  # noqa: BLE001
                        errors.append(exc)
        except BaseException:
            if atomic:
                _cleanup_created()
            raise

        created = [s for s in created_by_idx if s is not None]
        if errors:
            if atomic:
                _cleanup_created()
                raise KidoError(
                    f"fork_many failed ({len(errors)}/{count} failed): {errors[0]}"
                ) from errors[0]
            raise PartialForkError(
                f"fork_many partially failed ({len(errors)}/{count} failed): {errors[0]}",
                batch=ForkBatch(created, client=self),
                errors=errors,
            ) from errors[0]

        return ForkBatch(created, client=self)

    def exec_many(
        self,
        branches: Sequence[Sandbox],
        cmd: Sequence[str],
        *,
        max_workers: int = DEF_WORKERS,
        env: dict[str, str] | Sequence[str] | None = None,
        workdir: str | None = None,
        user: str | None = None,
        timeout: float | None = None,
        check: bool = False,
    ) -> list[ExecResult]:
        """Execute cmd in parallel across all branches, preserving input order."""
        if not branches:
            return []
        argv = validate_argv(cmd)
        workers = max(1, min(max_workers, len(branches)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [
                pool.submit(
                    b.exec,
                    argv,
                    env=env,
                    workdir=workdir,
                    user=user,
                    timeout=timeout,
                    check=check,
                )
                for b in branches
            ]
            return [f.result() for f in futs]

    def rollback(
        self,
        sandbox_id: str,
        snapshot: Snapshot | str,
        *,
        disk_mode: str | None = None,
        disk_ram_budget: str | None = None,
        disk_quota: str | None = None,
        hugepages: bool = False,
        isolation: str | None = None,
        headless: bool = False,
        rm: bool = False,
        timeout: float | None = None,
    ) -> RollbackResult:
        """Atomically rewind sandbox_id to snapshot via kido-d RPC or kido rollback --json."""
        del rm  # atomic rollback inherits the container's existing auto-remove policy
        validate_ref("sandbox_id", sandbox_id)
        snap_name = snapshot.name if isinstance(snapshot, Snapshot) else snapshot
        validate_ref("snapshot", snap_name)
        validate_disk_mode(disk_mode)
        validate_byte_size("disk_ram_budget", disk_ram_budget)
        validate_byte_size("disk_quota", disk_quota)
        validate_isolation(isolation)

        t0 = time.monotonic()
        if self.use_daemon:
            try:
                with self._borrow_daemon() as dc:
                    rres = dc.rollback(
                        sandbox_id,
                        snap_name,
                        disk_mode=disk_mode,
                        disk_ram_budget=disk_ram_budget,
                        disk_quota=disk_quota,
                        hugepages=hugepages,
                        isolation=isolation,
                        headless=headless,
                        timeout=self.default_timeout if timeout is None else timeout,
                    )
                validate_ref("sandbox_id", rres.id)
                dur_ms = (
                    rres.duration_ns / 1_000_000.0
                    if rres.duration_ns > 0
                    else (time.monotonic() - t0) * 1000.0
                )
                return RollbackResult(
                    id=rres.id,
                    previous_id=rres.previous_id or sandbox_id,
                    name=rres.name or rres.id,
                    snapshot=rres.snapshot or snap_name,
                    duration_ms=dur_ms,
                )
            except DaemonUnavailableError:
                pass

        args = ["rollback", "--json"]
        if not self.use_daemon:
            args.append("--no-daemon")
        if disk_mode:
            args.extend(["--disk-mode", disk_mode])
        if disk_ram_budget:
            args.extend(["--disk-ram-budget", disk_ram_budget])
        if disk_quota:
            args.extend(["--disk-quota", disk_quota])
        if hugepages:
            args.append("--hugepages")
        if isolation:
            args.extend(["--isolation", isolation])
        if headless:
            args.append("--headless")
        args.extend(["--", sandbox_id, snap_name])

        _, stdout, _, dur_ms = self._run_cli(args, timeout=timeout)
        return parse_rollback_json(
            stdout,
            sandbox_id=sandbox_id,
            snap_name=snap_name,
            fallback_ms=dur_ms,
        )

    def destroy(self, sandbox_id: str, *, force: bool = True, timeout: float | None = None) -> None:
        """Stop and remove a sandbox."""
        validate_ref("sandbox_id", sandbox_id)
        args = ["rm"]
        if force:
            args.append("-f")
        args.extend(["--", sandbox_id])
        self._run_cli(args, timeout=timeout)

    def prewarm(self, snapshot: Snapshot | str) -> None:
        """Pre-warm kido-d slots for a snapshot."""
        snap_name = snapshot.name if isinstance(snapshot, Snapshot) else snapshot
        validate_ref("snapshot", snap_name)
        if self.use_daemon:
            with self._borrow_daemon() as dc:
                dc.prewarm(source=snap_name)


_DEFAULT_CLIENT_LOCK = threading.Lock()
_DEFAULT_CLIENT: KidoClient | None = None


def _default_client() -> KidoClient:
    global _DEFAULT_CLIENT
    with _DEFAULT_CLIENT_LOCK:
        if _DEFAULT_CLIENT is None:
            _DEFAULT_CLIENT = KidoClient()
        return _DEFAULT_CLIENT


class Sandbox:
    """Ergonomic handle for a running Kido microVM sandbox."""

    def __init__(
        self,
        id: str,
        *,
        name: str | None = None,
        image: str = "",
        client: KidoClient | None = None,
        fork_duration_ns: int = 0,
    ) -> None:
        self.id = id
        self.name = name or id
        self.image = image
        self.client = client or _default_client()
        self.fork_duration_ns = fork_duration_ns
        self._destroyed = False

    @classmethod
    def start(
        cls,
        image: str,
        *,
        name: str | None = None,
        cpus: int | None = None,
        memory_mb: int | None = None,
        gpu: bool = False,
        network: str | None = None,
        disk_mode: str | None = None,
        isolation: str | None = None,
        rm: bool = False,
        timeout: float | None = None,
        client: KidoClient | None = None,
    ) -> Sandbox:
        cli = client or _default_client()
        return cli.start(
            image,
            name=name,
            cpus=cpus,
            memory_mb=memory_mb,
            gpu=gpu,
            network=network,
            disk_mode=disk_mode,
            isolation=isolation,
            rm=rm,
            timeout=timeout,
        )

    def __enter__(self) -> Sandbox:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if not self._destroyed:
            try:
                self.destroy(force=True, timeout=CLEANUP_TIMEOUT_SEC)
            except KidoError:
                pass

    def exec(
        self,
        cmd: Sequence[str],
        *,
        env: dict[str, str] | Sequence[str] | None = None,
        workdir: str | None = None,
        user: str | None = None,
        stdin: bytes | str | None = None,
        timeout: float | None = None,
        check: bool = False,
    ) -> ExecResult:
        return self.client.exec(
            self.id,
            cmd,
            env=env,
            workdir=workdir,
            user=user,
            stdin=stdin,
            timeout=timeout,
            check=check,
        )

    def read_file(self, path: str, *, timeout: float | None = None) -> bytes:
        """Read a guest file safely via strict base64 over exec (no shell)."""
        validate_guest_path(path)
        res = self.exec(["python3", "-c", READ_FILE_PY, path], timeout=timeout, check=True)
        return decode_b64_strict(res.stdout)

    def write_file(self, path: str, data: bytes | str, *, timeout: float | None = None) -> None:
        """Write a guest file safely via base64 stdin over exec (no shell)."""
        validate_guest_path(path)
        raw = data.encode("utf-8") if isinstance(data, str) else data
        encoded = base64.b64encode(raw)
        self.exec(
            ["python3", "-c", WRITE_FILE_PY, path],
            stdin=encoded,
            timeout=timeout,
            check=True,
        )

    def snapshot(
        self,
        name: str | None = None,
        *,
        stop: bool = False,
        timeout: float | None = None,
    ) -> Snapshot:
        return self.client.snapshot(self.id, name, stop=stop, timeout=timeout)

    def fork(
        self,
        *,
        name: str | None = None,
        network: str | None = None,
        rm: bool = True,
        disk_mode: str | None = None,
        disk_ram_budget: str | None = None,
        disk_quota: str | None = None,
        hugepages: bool = False,
        isolation: str | None = None,
        headless: bool = False,
        timeout: float | None = None,
    ) -> Sandbox:
        return self.client.fork(
            self.id,
            name=name,
            network=network,
            rm=rm,
            disk_mode=disk_mode,
            disk_ram_budget=disk_ram_budget,
            disk_quota=disk_quota,
            hugepages=hugepages,
            isolation=isolation,
            headless=headless,
            timeout=timeout,
        )

    def fork_many(
        self,
        count: int,
        *,
        max_workers: int = DEF_WORKERS,
        max_fork_batch: int | None = None,
        name_prefix: str | None = None,
        network: str | None = None,
        rm: bool = True,
        disk_mode: str | None = None,
        disk_ram_budget: str | None = None,
        disk_quota: str | None = None,
        hugepages: bool = False,
        isolation: str | None = None,
        headless: bool = False,
        atomic: bool = True,
        timeout: float | None = None,
    ) -> ForkBatch:
        return self.client.fork_many(
            self.id,
            count,
            max_workers=max_workers,
            max_fork_batch=max_fork_batch,
            name_prefix=name_prefix,
            network=network,
            rm=rm,
            disk_mode=disk_mode,
            disk_ram_budget=disk_ram_budget,
            disk_quota=disk_quota,
            hugepages=hugepages,
            isolation=isolation,
            headless=headless,
            atomic=atomic,
            timeout=timeout,
        )

    def rollback(
        self,
        snapshot: Snapshot | str,
        *,
        disk_mode: str | None = None,
        disk_ram_budget: str | None = None,
        disk_quota: str | None = None,
        hugepages: bool = False,
        isolation: str | None = None,
        headless: bool = False,
        rm: bool = False,
        timeout: float | None = None,
    ) -> RollbackResult:
        """Atomically rewind this sandbox in place to snapshot and update self.id."""
        res = self.client.rollback(
            self.id,
            snapshot,
            disk_mode=disk_mode,
            disk_ram_budget=disk_ram_budget,
            disk_quota=disk_quota,
            hugepages=hugepages,
            isolation=isolation,
            headless=headless,
            rm=rm,
            timeout=timeout,
        )
        self.id = res.id
        self.name = res.name
        self._destroyed = False
        return res

    def destroy(self, *, force: bool = True, timeout: float | None = None) -> None:
        self.client.destroy(self.id, force=force, timeout=timeout)
        self._destroyed = True


class Snapshot:
    """Handle for a saved Kido live memory + disk snapshot."""

    def __init__(
        self,
        name: str,
        *,
        source_id: str = "",
        client: KidoClient | None = None,
    ) -> None:
        self.name = name
        self.source_id = source_id
        self.client = client or _default_client()

    def fork(
        self,
        *,
        name: str | None = None,
        network: str | None = None,
        rm: bool = True,
        disk_mode: str | None = None,
        disk_ram_budget: str | None = None,
        disk_quota: str | None = None,
        hugepages: bool = False,
        isolation: str | None = None,
        headless: bool = False,
        timeout: float | None = None,
    ) -> Sandbox:
        return self.client.fork(
            self.name,
            name=name,
            network=network,
            rm=rm,
            disk_mode=disk_mode,
            disk_ram_budget=disk_ram_budget,
            disk_quota=disk_quota,
            hugepages=hugepages,
            isolation=isolation,
            headless=headless,
            timeout=timeout,
        )

    def fork_many(
        self,
        count: int,
        *,
        max_workers: int = DEF_WORKERS,
        max_fork_batch: int | None = None,
        name_prefix: str | None = None,
        network: str | None = None,
        rm: bool = True,
        disk_mode: str | None = None,
        disk_ram_budget: str | None = None,
        disk_quota: str | None = None,
        hugepages: bool = False,
        isolation: str | None = None,
        headless: bool = False,
        atomic: bool = True,
        timeout: float | None = None,
    ) -> ForkBatch:
        return self.client.fork_many(
            self.name,
            count,
            max_workers=max_workers,
            max_fork_batch=max_fork_batch,
            name_prefix=name_prefix,
            network=network,
            rm=rm,
            disk_mode=disk_mode,
            disk_ram_budget=disk_ram_budget,
            disk_quota=disk_quota,
            hugepages=hugepages,
            isolation=isolation,
            headless=headless,
            atomic=atomic,
            timeout=timeout,
        )

    def prewarm(self) -> None:
        self.client.prewarm(self.name)

    def remove(self, *, timeout: float | None = None) -> None:
        self.client.remove_snapshot(self.name, timeout=timeout)


class ForkBatch(Sequence[Sandbox]):
    """Iterable batch of forked sandboxes that auto-destroys them on context exit."""

    def __init__(self, sandboxes: Sequence[Sandbox], *, client: KidoClient | None = None) -> None:
        self._sandboxes = list(sandboxes)
        self.client = client or (self._sandboxes[0].client if self._sandboxes else _default_client())

    def __enter__(self) -> ForkBatch:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.destroy_all(force=True)

    def __len__(self) -> int:
        return len(self._sandboxes)

    def __iter__(self) -> Iterator[Sandbox]:
        return iter(self._sandboxes)

    @overload
    def __getitem__(self, index: int) -> Sandbox: ...

    @overload
    def __getitem__(self, index: slice) -> list[Sandbox]: ...

    def __getitem__(self, index: int | slice) -> Sandbox | list[Sandbox]:
        return self._sandboxes[index]

    @property
    def ids(self) -> list[str]:
        return [s.id for s in self._sandboxes]

    def exec_many(
        self,
        cmd: Sequence[str],
        *,
        max_workers: int = DEF_WORKERS,
        env: dict[str, str] | Sequence[str] | None = None,
        workdir: str | None = None,
        user: str | None = None,
        timeout: float | None = None,
        check: bool = False,
    ) -> list[ExecResult]:
        return self.client.exec_many(
            self._sandboxes,
            cmd,
            max_workers=max_workers,
            env=env,
            workdir=workdir,
            user=user,
            timeout=timeout,
            check=check,
        )

    def destroy_all(self, *, force: bool = True, max_workers: int = DEF_WORKERS) -> None:
        alive = [s for s in self._sandboxes if not s._destroyed]
        if not alive:
            return
        workers = max(1, min(max_workers, len(alive)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(s.destroy, force=force, timeout=CLEANUP_TIMEOUT_SEC) for s in alive]
            for f in futs:
                try:
                    f.result()
                except KidoError:
                    pass
