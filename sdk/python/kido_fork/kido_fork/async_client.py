# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

"""Asyncio Kido SDK for high-concurrency fan-out across 64+ CoW microVM branches."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import shutil
import time
from typing import Any, Generator, Iterator, Sequence, overload

from .client import (
    CLEANUP_TIMEOUT_SEC,
    MAX_SAFE_CPUS,
    MAX_SAFE_MEM_MB,
    MIN_MEM_MB,
    READ_FILE_PY,
    WRITE_FILE_PY,
    ExecResult,
    RollbackResult,
    _is_strict_int,
    decode_b64_strict,
    parse_rollback_json,
    resolve_fork_batch_limit,
    validate_argv,
    validate_byte_size,
    validate_disk_mode,
    validate_env,
    validate_guest_path,
    validate_image,
    validate_isolation,
    validate_max_fork_batch,
    validate_network,
    validate_ref,
    validate_user,
)
from .daemon import (
    DEF_TIMEOUT_SEC,
    MAX_RPC_BYTES,
    PREWARM_TIMEOUT_SEC,
    STATUS_TIMEOUT_SEC,
    DaemonRollbackResult,
    DaemonStatus,
    ForkResult,
    build_fork_rpc,
    build_rollback_rpc,
    daemon_socket_path,
    default_home,
)
from .errors import (
    DaemonUnavailableError,
    ExecTimeoutError,
    KidoError,
    PartialForkError,
    ValidationError,
)

DEF_ASYNC_CONC = max(16, (os.cpu_count() or 8) * 2)


async def _kill_and_wait(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
    try:
        await asyncio.shield(proc.wait())
    except BaseException:
        try:
            await proc.wait()
        except BaseException:
            pass


class AsyncDaemonClient:
    """Non-blocking asyncio Unix-domain-socket client for kido-d."""

    def __init__(
        self,
        socket_path: str | None = None,
        *,
        home: str | None = None,
        connect_timeout: float = 0.5,
    ) -> None:
        self.socket_path = socket_path or daemon_socket_path(home)
        self.connect_timeout = connect_timeout

    async def _rpc(self, req: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(self.socket_path, limit=MAX_RPC_BYTES),
                timeout=min(self.connect_timeout, timeout),
            )
        except (OSError, asyncio.TimeoutError) as exc:
            raise DaemonUnavailableError(
                f"kido-d daemon unreachable at {self.socket_path}: {exc}"
            ) from exc

        try:
            payload = (json.dumps(req, separators=(",", ":")) + "\n").encode("utf-8")
            writer.write(payload)
            rem = max(0.001, deadline - time.monotonic())
            await asyncio.wait_for(writer.drain(), timeout=rem)
            rem = max(0.001, deadline - time.monotonic())
            raw = await asyncio.wait_for(reader.readline(), timeout=rem)
        except asyncio.TimeoutError as exc:
            raise KidoError(f"kido-d RPC timed out after {timeout}s") from exc
        except (OSError, ValueError) as exc:
            raise KidoError(f"kido-d RPC transport error: {exc}") from exc
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

        if not raw:
            raise KidoError("kido-d closed connection without response")
        if len(raw) > MAX_RPC_BYTES:
            raise KidoError(f"kido-d response exceeds {MAX_RPC_BYTES} bytes")
        try:
            resp = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise KidoError(f"invalid kido-d JSON response: {exc}") from exc
        if not isinstance(resp, dict):
            raise KidoError("invalid kido-d response: expected JSON object")
        if not resp.get("ok"):
            raise KidoError(str(resp.get("error") or "kido-d request failed"))
        return resp

    async def status(self, *, timeout: float = STATUS_TIMEOUT_SEC) -> DaemonStatus:
        resp = await self._rpc({"op": "status"}, timeout=timeout)
        st = resp.get("status")
        if not isinstance(st, dict):
            raise KidoError("kido-d status response missing payload")
        return DaemonStatus.from_wire(st)

    async def prewarm(
        self,
        *,
        source: str | None = None,
        snap_dir: str | None = None,
        cpus: int = 0,
        timeout: float = PREWARM_TIMEOUT_SEC,
    ) -> DaemonStatus | None:
        req: dict[str, Any] = {"op": "prewarm"}
        if source:
            req["source"] = source
        if snap_dir:
            req["snapDir"] = snap_dir
        if cpus > 0:
            req["cpus"] = cpus
        resp = await self._rpc(req, timeout=timeout)
        st = resp.get("status")
        return DaemonStatus.from_wire(st) if isinstance(st, dict) else None

    async def fork(
        self,
        source: str,
        *,
        name: str | None = None,
        network: str | None = None,
        rm: bool = False,
        no_daemon: bool = False,
        disk_mode: str | None = None,
        disk_ram_budget: str | None = None,
        disk_quota: str | None = None,
        hugepages: bool = False,
        isolation: str | None = None,
        headless: bool = False,
        timeout: float = DEF_TIMEOUT_SEC,
    ) -> ForkResult:
        req = build_fork_rpc(
            source,
            name=name,
            network=network,
            rm=rm,
            no_daemon=no_daemon,
            disk_mode=disk_mode,
            disk_ram_budget=disk_ram_budget,
            disk_quota=disk_quota,
            hugepages=hugepages,
            isolation=isolation,
            headless=headless,
        )
        resp = await self._rpc(req, timeout=timeout)
        fork_data = resp.get("fork")
        if not isinstance(fork_data, dict) or not fork_data.get("id"):
            raise KidoError("kido-d fork response missing container result")
        return ForkResult.from_wire(fork_data)

    async def rollback(
        self,
        container: str,
        snapshot: str,
        *,
        no_daemon: bool = False,
        disk_mode: str | None = None,
        disk_ram_budget: str | None = None,
        disk_quota: str | None = None,
        hugepages: bool = False,
        isolation: str | None = None,
        headless: bool = False,
        display: bool = False,
        display_capture: str | None = None,
        timeout: float = DEF_TIMEOUT_SEC,
    ) -> DaemonRollbackResult:
        req = build_rollback_rpc(
            container,
            snapshot,
            no_daemon=no_daemon,
            disk_mode=disk_mode,
            disk_ram_budget=disk_ram_budget,
            disk_quota=disk_quota,
            hugepages=hugepages,
            isolation=isolation,
            headless=headless,
            display=display,
            display_capture=display_capture,
        )
        resp = await self._rpc(req, timeout=timeout)
        rb_data = resp.get("rollback")
        if not isinstance(rb_data, dict) or not rb_data.get("id"):
            raise KidoError("kido-d rollback response missing result")
        return DaemonRollbackResult.from_wire(rb_data)


class AsyncKidoClient:
    """Asyncio Kido client with native Unix-socket kido-d fast path and CLI fallback."""

    def __init__(
        self,
        *,
        kido_bin: str | None = None,
        home: str | None = None,
        socket_path: str | None = None,
        use_daemon: bool = True,
        default_timeout: float = 60.0,
        max_fork_batch: int | None = None,
    ) -> None:
        self.kido_bin = kido_bin or os.environ.get("KIDO_BIN") or shutil.which("kido") or "kido"
        self.home = home or default_home()
        self.socket_path = socket_path or daemon_socket_path(self.home)
        self.use_daemon = use_daemon
        self.default_timeout = default_timeout
        self.max_fork_batch = validate_max_fork_batch(max_fork_batch)
        self.daemon = AsyncDaemonClient(self.socket_path)

    def _cli_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["KIDO_HOME"] = self.home
        return env

    async def _run_cli(
        self,
        args: list[str],
        *,
        stdin_bytes: bytes | None = None,
        timeout: float | None = None,
        allow_nonzero: bool = False,
    ) -> tuple[int, str, str, float]:
        eff_timeout = self.default_timeout if timeout is None else timeout
        t0 = time.monotonic()
        try:
            proc = await asyncio.create_subprocess_exec(
                self.kido_bin,
                *args,
                stdin=asyncio.subprocess.PIPE if stdin_bytes is not None else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=self._cli_env(),
            )
        except FileNotFoundError as exc:
            raise KidoError(f"kido binary not found: {self.kido_bin}") from exc
        except OSError as exc:
            raise KidoError(f"failed to launch {self.kido_bin}: {exc}") from exc

        try:
            out_b, err_b = await asyncio.wait_for(
                proc.communicate(input=stdin_bytes),
                timeout=eff_timeout,
            )
        except asyncio.TimeoutError as exc:
            await _kill_and_wait(proc)
            raise ExecTimeoutError(
                f"kido {args[0]} timed out after {eff_timeout}s",
                timeout=eff_timeout,
            ) from exc
        except BaseException:
            await _kill_and_wait(proc)
            raise

        dur_ms = (time.monotonic() - t0) * 1000.0
        code = proc.returncode if proc.returncode is not None else 125
        stdout = out_b.decode("utf-8", errors="replace")
        stderr = err_b.decode("utf-8", errors="replace")
        if code != 0 and not allow_nonzero:
            msg = stderr.strip() or f"kido {args[0]} failed with exit code {code}"
            raise KidoError(msg, exit_code=code, stderr=stderr)
        return code, stdout, stderr, dur_ms

    async def start(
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
    ) -> AsyncSandbox:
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

        _, stdout, _, _ = await self._run_cli(args, timeout=timeout)
        sandbox_id = stdout.strip().splitlines()[-1].strip() if stdout.strip() else ""
        if not sandbox_id:
            raise KidoError("kido run returned empty container ID")
        validate_ref("sandbox_id", sandbox_id)
        return AsyncSandbox(id=sandbox_id, name=name or sandbox_id, image=image, client=self)

    async def exec(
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

        code, stdout, stderr, dur_ms = await self._run_cli(
            args,
            stdin_bytes=stdin_bytes,
            timeout=timeout,
            allow_nonzero=True,
        )
        res = ExecResult(exit_code=code, stdout=stdout, stderr=stderr, duration_ms=dur_ms)
        if check:
            res.check()
        return res

    async def snapshot(
        self,
        sandbox_id: str,
        name: str | None = None,
        *,
        stop: bool = False,
        timeout: float | None = None,
    ) -> AsyncSnapshot:
        validate_ref("sandbox_id", sandbox_id)
        snap_name = name or f"snap-{secrets.token_hex(4)}"
        validate_ref("snapshot", snap_name)
        args = ["snapshot", "create"]
        if stop:
            args.append("--stop")
        args.extend(["--", sandbox_id, snap_name])
        await self._run_cli(args, timeout=timeout)
        return AsyncSnapshot(name=snap_name, source_id=sandbox_id, client=self)

    async def remove_snapshot(self, name: str, *, timeout: float | None = None) -> None:
        validate_ref("snapshot", name)
        await self._run_cli(["snapshot", "rm", "--", name], timeout=timeout)

    async def prewarm(self, snapshot: AsyncSnapshot | str) -> None:
        snap_name = snapshot.name if isinstance(snapshot, AsyncSnapshot) else snapshot
        validate_ref("snapshot", snap_name)
        if self.use_daemon:
            await self.daemon.prewarm(source=snap_name)

    async def fork(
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
    ) -> AsyncSandbox:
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
                fres = await self.daemon.fork(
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
                return AsyncSandbox(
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

        _, stdout, _, dur_ms = await self._run_cli(args, timeout=timeout)
        sandbox_id = stdout.strip().splitlines()[-1].strip() if stdout.strip() else ""
        if not sandbox_id:
            raise KidoError("kido fork returned empty container ID")
        validate_ref("sandbox_id", sandbox_id)
        return AsyncSandbox(
            id=sandbox_id,
            name=name or sandbox_id,
            client=self,
            fork_duration_ns=int(dur_ms * 1_000_000),
        )

    async def fork_many(
        self,
        source: str,
        count: int,
        *,
        max_concurrency: int = DEF_ASYNC_CONC,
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
    ) -> AsyncForkBatch:
        validate_ref("source", source)
        if not _is_strict_int(count) or count < 1:
            raise ValidationError("count must be a positive integer")
        eff_batch = resolve_fork_batch_limit(self.max_fork_batch, max_fork_batch)
        if eff_batch is not None and count > eff_batch:
            raise ValidationError(f"count must be between 1 and {eff_batch}")
        if not _is_strict_int(max_concurrency) or max_concurrency < 1:
            raise ValidationError("max_concurrency must be a positive integer")
        if name_prefix is not None:
            validate_ref("name_prefix", name_prefix)
            validate_ref("name_prefix", f"{name_prefix}-{count}")
        validate_network(network)
        validate_disk_mode(disk_mode)
        validate_byte_size("disk_ram_budget", disk_ram_budget)
        validate_byte_size("disk_quota", disk_quota)
        validate_isolation(isolation)
        sem = asyncio.Semaphore(max(1, min(max_concurrency, count)))

        async def _one(idx: int) -> AsyncSandbox:
            async with sem:
                child_name = f"{name_prefix}-{idx + 1}" if name_prefix else None
                return await self.fork(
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

        tasks = [asyncio.create_task(_one(i)) for i in range(count)]

        async def _destroy_all(sandboxes: list[AsyncSandbox]) -> None:
            if not sandboxes:
                return
            await asyncio.gather(
                *(s.destroy(force=True, timeout=CLEANUP_TIMEOUT_SEC) for s in sandboxes),
                return_exceptions=True,
            )

        try:
            raw = await asyncio.gather(*tasks, return_exceptions=True)
        except BaseException:
            for t in tasks:
                if not t.done():
                    t.cancel()
            settled = await asyncio.gather(*tasks, return_exceptions=True)
            created = [item for item in settled if isinstance(item, AsyncSandbox)]
            if atomic and created:
                await asyncio.shield(_destroy_all(created))
            raise

        created = [item for item in raw if isinstance(item, AsyncSandbox)]
        errors = [item for item in raw if isinstance(item, BaseException)]
        cancelled = next((e for e in errors if isinstance(e, asyncio.CancelledError)), None)
        if cancelled is not None:
            if atomic and created:
                await asyncio.shield(_destroy_all(created))
            raise cancelled

        if errors:
            if atomic:
                await _destroy_all(created)
                raise KidoError(
                    f"fork_many failed ({len(errors)}/{count} failed): {errors[0]}"
                ) from errors[0]
            raise PartialForkError(
                f"fork_many partially failed ({len(errors)}/{count} failed): {errors[0]}",
                batch=AsyncForkBatch(created, client=self),
                errors=errors,
            ) from errors[0]

        return AsyncForkBatch(created, client=self)

    async def exec_many(
        self,
        branches: Sequence[AsyncSandbox],
        cmd: Sequence[str],
        *,
        max_concurrency: int = DEF_ASYNC_CONC,
        env: dict[str, str] | Sequence[str] | None = None,
        workdir: str | None = None,
        user: str | None = None,
        timeout: float | None = None,
        check: bool = False,
    ) -> list[ExecResult]:
        if not branches:
            return []
        argv = validate_argv(cmd)
        sem = asyncio.Semaphore(max(1, min(max_concurrency, len(branches))))

        async def _one(sb: AsyncSandbox) -> ExecResult:
            async with sem:
                return await sb.exec(
                    argv,
                    env=env,
                    workdir=workdir,
                    user=user,
                    timeout=timeout,
                    check=check,
                )

        return list(await asyncio.gather(*(_one(b) for b in branches)))

    async def rollback(
        self,
        sandbox_id: str,
        snapshot: AsyncSnapshot | str,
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
        del rm  # atomic rollback inherits the container's existing auto-remove policy
        validate_ref("sandbox_id", sandbox_id)
        snap_name = snapshot.name if isinstance(snapshot, AsyncSnapshot) else snapshot
        validate_ref("snapshot", snap_name)
        validate_disk_mode(disk_mode)
        validate_byte_size("disk_ram_budget", disk_ram_budget)
        validate_byte_size("disk_quota", disk_quota)
        validate_isolation(isolation)

        t0 = time.monotonic()
        if self.use_daemon:
            try:
                rres = await self.daemon.rollback(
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

        _, stdout, _, dur_ms = await self._run_cli(args, timeout=timeout)
        return parse_rollback_json(
            stdout,
            sandbox_id=sandbox_id,
            snap_name=snap_name,
            fallback_ms=dur_ms,
        )

    async def destroy(
        self,
        sandbox_id: str,
        *,
        force: bool = True,
        timeout: float | None = None,
    ) -> None:
        validate_ref("sandbox_id", sandbox_id)
        args = ["rm"]
        if force:
            args.append("-f")
        args.extend(["--", sandbox_id])
        await self._run_cli(args, timeout=timeout)


class _AsyncSandboxStarter:
    """Supports both `await AsyncSandbox.start(...)` and `async with AsyncSandbox.start(...)`."""

    def __init__(self, coro: Any) -> None:
        self._coro = coro
        self._sandbox: AsyncSandbox | None = None

    def __await__(self) -> Generator[Any, None, AsyncSandbox]:
        return self._coro.__await__()

    async def __aenter__(self) -> AsyncSandbox:
        self._sandbox = await self._coro
        return self._sandbox

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._sandbox is not None and not self._sandbox._destroyed:
            try:
                await self._sandbox.destroy(force=True, timeout=CLEANUP_TIMEOUT_SEC)
            except KidoError:
                pass


class AsyncSandbox:
    """Async handle for a running Kido microVM sandbox."""

    def __init__(
        self,
        id: str,
        *,
        name: str | None = None,
        image: str = "",
        client: AsyncKidoClient | None = None,
        fork_duration_ns: int = 0,
    ) -> None:
        self.id = id
        self.name = name or id
        self.image = image
        self.client = client or AsyncKidoClient()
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
        client: AsyncKidoClient | None = None,
    ) -> _AsyncSandboxStarter:
        cli = client or AsyncKidoClient()
        coro = cli.start(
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
        return _AsyncSandboxStarter(coro)

    async def __aenter__(self) -> AsyncSandbox:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if not self._destroyed:
            try:
                await self.destroy(force=True, timeout=CLEANUP_TIMEOUT_SEC)
            except KidoError:
                pass

    async def exec(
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
        return await self.client.exec(
            self.id,
            cmd,
            env=env,
            workdir=workdir,
            user=user,
            stdin=stdin,
            timeout=timeout,
            check=check,
        )

    async def read_file(self, path: str, *, timeout: float | None = None) -> bytes:
        validate_guest_path(path)
        res = await self.exec(["python3", "-c", READ_FILE_PY, path], timeout=timeout, check=True)
        return decode_b64_strict(res.stdout)

    async def write_file(
        self, path: str, data: bytes | str, *, timeout: float | None = None
    ) -> None:
        validate_guest_path(path)
        raw = data.encode("utf-8") if isinstance(data, str) else data
        await self.exec(
            ["python3", "-c", WRITE_FILE_PY, path],
            stdin=base64.b64encode(raw),
            timeout=timeout,
            check=True,
        )

    async def snapshot(
        self,
        name: str | None = None,
        *,
        stop: bool = False,
        timeout: float | None = None,
    ) -> AsyncSnapshot:
        return await self.client.snapshot(self.id, name, stop=stop, timeout=timeout)

    async def fork(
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
    ) -> AsyncSandbox:
        return await self.client.fork(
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

    async def fork_many(
        self,
        count: int,
        *,
        max_concurrency: int = DEF_ASYNC_CONC,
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
    ) -> AsyncForkBatch:
        return await self.client.fork_many(
            self.id,
            count,
            max_concurrency=max_concurrency,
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

    async def rollback(
        self,
        snapshot: AsyncSnapshot | str,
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
        res = await self.client.rollback(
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

    async def destroy(self, *, force: bool = True, timeout: float | None = None) -> None:
        await self.client.destroy(self.id, force=force, timeout=timeout)
        self._destroyed = True


class AsyncSnapshot:
    """Async handle for a saved Kido live snapshot."""

    def __init__(
        self,
        name: str,
        *,
        source_id: str = "",
        client: AsyncKidoClient | None = None,
    ) -> None:
        self.name = name
        self.source_id = source_id
        self.client = client or AsyncKidoClient()

    async def fork(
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
    ) -> AsyncSandbox:
        return await self.client.fork(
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

    async def fork_many(
        self,
        count: int,
        *,
        max_concurrency: int = DEF_ASYNC_CONC,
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
    ) -> AsyncForkBatch:
        return await self.client.fork_many(
            self.name,
            count,
            max_concurrency=max_concurrency,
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

    async def prewarm(self) -> None:
        await self.client.prewarm(self.name)

    async def remove(self, *, timeout: float | None = None) -> None:
        await self.client.remove_snapshot(self.name, timeout=timeout)


class AsyncForkBatch(Sequence[AsyncSandbox]):
    """Async sequence + context manager for parallel forked microVM branches."""

    def __init__(
        self,
        sandboxes: Sequence[AsyncSandbox],
        *,
        client: AsyncKidoClient | None = None,
    ) -> None:
        self._sandboxes = list(sandboxes)
        self.client = client or (self._sandboxes[0].client if self._sandboxes else AsyncKidoClient())

    async def __aenter__(self) -> AsyncForkBatch:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.destroy_all(force=True)

    def __len__(self) -> int:
        return len(self._sandboxes)

    def __iter__(self) -> Iterator[AsyncSandbox]:
        return iter(self._sandboxes)

    @overload
    def __getitem__(self, index: int) -> AsyncSandbox: ...

    @overload
    def __getitem__(self, index: slice) -> list[AsyncSandbox]: ...

    def __getitem__(self, index: int | slice) -> AsyncSandbox | list[AsyncSandbox]:
        return self._sandboxes[index]

    @property
    def ids(self) -> list[str]:
        return [s.id for s in self._sandboxes]

    async def exec_many(
        self,
        cmd: Sequence[str],
        *,
        max_concurrency: int = DEF_ASYNC_CONC,
        env: dict[str, str] | Sequence[str] | None = None,
        workdir: str | None = None,
        user: str | None = None,
        timeout: float | None = None,
        check: bool = False,
    ) -> list[ExecResult]:
        return await self.client.exec_many(
            self._sandboxes,
            cmd,
            max_concurrency=max_concurrency,
            env=env,
            workdir=workdir,
            user=user,
            timeout=timeout,
            check=check,
        )

    async def destroy_all(
        self,
        *,
        force: bool = True,
        max_concurrency: int = DEF_ASYNC_CONC,
    ) -> None:
        alive = [s for s in self._sandboxes if not s._destroyed]
        if not alive:
            return
        sem = asyncio.Semaphore(max(1, min(max_concurrency, len(alive))))

        async def _one(sb: AsyncSandbox) -> None:
            async with sem:
                try:
                    await sb.destroy(force=force, timeout=CLEANUP_TIMEOUT_SEC)
                except KidoError:
                    pass

        await asyncio.gather(*(_one(s) for s in alive))
