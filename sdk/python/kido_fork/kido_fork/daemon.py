# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

"""Direct persistent Unix-domain-socket client for kido-d JSON-line RPC."""

from __future__ import annotations

import dataclasses
import json
import os
import posixpath
import socket
import threading
import time
from typing import Any

from .errors import DaemonUnavailableError, KidoError

MAX_RPC_BYTES = 64 * 1024
MAX_SOCK_PATH = 100
IDLE_MAX_SEC = 45.0
DEF_TIMEOUT_SEC = 45.0
STATUS_TIMEOUT_SEC = 10.0
PREWARM_TIMEOUT_SEC = 15.0
FNV64_OFFSET = 0xCBF29CE484222325
FNV64_PRIME = 0x100000001B3
FNV64_MASK = 0xFFFFFFFFFFFFFFFF


def default_home() -> str:
    """Return $KIDO_HOME or ~/.kido (matching runtime.DefaultHome)."""
    env = os.environ.get("KIDO_HOME")
    if env:
        return env
    return os.path.join(os.path.expanduser("~"), ".kido")


def clean_posix_path(path: str) -> str:
    """Clean a POSIX path matching Go filepath.Clean (no cwd or ~ expansion)."""
    if not path:
        return "."
    is_abs = path.startswith("/")
    collapsed = "/" + path.lstrip("/") if is_abs else path
    cleaned = posixpath.normpath(collapsed)
    if is_abs and cleaned.startswith("//"):
        cleaned = "/" + cleaned.lstrip("/")
    return cleaned


def _go_temp_dir() -> str:
    """Match Go os.TempDir() on Unix: $TMPDIR if non-empty, else /tmp."""
    tmp = os.environ.get("TMPDIR")
    return tmp if tmp else "/tmp"


def _fnv1a64(data: bytes) -> int:
    h = FNV64_OFFSET
    for b in data:
        h ^= b
        h = (h * FNV64_PRIME) & FNV64_MASK
    return h


def daemon_socket_path(home: str | None = None) -> str:
    """Compute kido-d Unix socket path matching runtime.SlotDaemonSocketPath byte-for-byte."""
    base = home if home else default_home()
    cleaned_base = clean_posix_path(base)
    candidate = clean_posix_path(f"{cleaned_base}/kido-d.sock")
    if len(candidate.encode("utf-8")) < MAX_SOCK_PATH:
        return candidate
    digest = _fnv1a64(cleaned_base.encode("utf-8"))
    return clean_posix_path(f"{_go_temp_dir()}/kido-d-{digest:x}.sock")


@dataclasses.dataclass(frozen=True)
class DaemonStatus:
    """Live slot pool and snapshot cache status from kido-d."""

    pid: int
    socket: str
    pool_size: int
    max_ram_mib: int
    isolation: str
    warm_slots: dict[int, int]
    cached_snapshots: int
    cache_hits: int
    cache_misses: int
    claims_served: int
    forks_served: int
    started_at: str

    @classmethod
    def from_wire(cls, data: dict[str, Any]) -> DaemonStatus:
        raw_slots = data.get("warmSlots") or {}
        warm = {int(k): int(v) for k, v in raw_slots.items()}
        return cls(
            pid=int(data.get("pid", 0)),
            socket=str(data.get("socket", "")),
            pool_size=int(data.get("poolSize", 0)),
            max_ram_mib=int(data.get("maxRamMiB", 0)),
            isolation=str(data.get("isolation", "")),
            warm_slots=warm,
            cached_snapshots=int(data.get("cachedSnapshots", 0)),
            cache_hits=int(data.get("cacheHits", 0)),
            cache_misses=int(data.get("cacheMisses", 0)),
            claims_served=int(data.get("claimsServed", 0)),
            forks_served=int(data.get("forksServed", 0)),
            started_at=str(data.get("startedAt", "")),
        )


@dataclasses.dataclass(frozen=True)
class ForkResult:
    """Running forked sandbox metadata returned by a direct kido-d FORK RPC."""

    id: str
    name: str
    state: str
    backend: str = ""
    pid: int = 0
    agent_port: int = 0
    guest_ip: str = ""
    guest_mac: str = ""
    disk_mode: str = ""
    isolation: str = ""
    fork_duration_ns: int = 0

    @classmethod
    def from_wire(cls, data: dict[str, Any]) -> ForkResult:
        return cls(
            id=str(data["id"]),
            name=str(data.get("name", "")),
            state=str(data.get("state", "running")),
            backend=str(data.get("backend", "")),
            pid=int(data.get("pid", 0)),
            agent_port=int(data.get("agentPort", 0)),
            guest_ip=str(data.get("guestIP", "")),
            guest_mac=str(data.get("guestMAC", "")),
            disk_mode=str(data.get("diskMode", "")),
            isolation=str(data.get("isolation", "")),
            fork_duration_ns=int(data.get("forkDurationNs", 0)),
        )


def _wire_str(data: dict[str, Any], key: str, default: str = "", *, required: bool = False) -> str:
    val = data.get(key)
    if val is None:
        if required:
            raise KidoError(f"kido-d response missing required field {key!r}")
        return default
    if not isinstance(val, str):
        raise KidoError(f"invalid kido-d field {key!r}: expected string")
    if required and not val:
        raise KidoError(f"kido-d response has empty {key!r}")
    return val


def _wire_int(data: dict[str, Any], key: str, default: int = 0) -> int:
    val = data.get(key)
    if val is None:
        return default
    if isinstance(val, bool) or not isinstance(val, int):
        raise KidoError(f"invalid kido-d field {key!r}: expected integer")
    return val


@dataclasses.dataclass(frozen=True)
class DaemonRollbackResult:
    """Restored sandbox metadata returned by a direct kido-d ROLLBACK RPC."""

    id: str
    previous_id: str
    name: str
    snapshot: str
    state: str
    backend: str = ""
    pid: int = 0
    agent_port: int = 0
    duration_ns: int = 0

    @classmethod
    def from_wire(cls, data: dict[str, Any]) -> DaemonRollbackResult:
        if not isinstance(data, dict):
            raise KidoError("invalid kido-d rollback payload: expected JSON object")
        return cls(
            id=_wire_str(data, "id", required=True),
            previous_id=_wire_str(data, "previousId", ""),
            name=_wire_str(data, "name", ""),
            snapshot=_wire_str(data, "snapshot", ""),
            state=_wire_str(data, "state", "running"),
            backend=_wire_str(data, "backend", ""),
            pid=_wire_int(data, "pid", 0),
            agent_port=_wire_int(data, "agentPort", 0),
            duration_ns=_wire_int(data, "durationNs", 0),
        )


def build_fork_rpc(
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
    display: bool = False,
    display_capture: str | None = None,
) -> dict[str, Any]:
    """Build a SlotClaimRPC JSON object matching internal/runtime/slotpool.go."""
    fork_obj: dict[str, Any] = {"source": source}
    if name:
        fork_obj["name"] = name
    if network:
        fork_obj["network"] = network
    if rm:
        fork_obj["autoRemove"] = True
    if no_daemon:
        fork_obj["noDaemon"] = True
    if disk_mode:
        fork_obj["diskMode"] = disk_mode
    if disk_ram_budget:
        fork_obj["diskRamBudget"] = disk_ram_budget
    if disk_quota:
        fork_obj["diskQuota"] = disk_quota
    if hugepages:
        fork_obj["hugepages"] = True
    if isolation:
        fork_obj["isolation"] = isolation
    if headless:
        fork_obj["headless"] = True
    if display:
        fork_obj["display"] = True
    if display_capture:
        fork_obj["displayCapture"] = display_capture
    return {"op": "fork", "fork": fork_obj}


def build_rollback_rpc(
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
) -> dict[str, Any]:
    """Build a SlotClaimRPC rollback JSON object matching internal/runtime/slotpool.go."""
    rb_obj: dict[str, Any] = {"container": container, "snapshot": snapshot}
    if no_daemon:
        rb_obj["noDaemon"] = True
    if disk_mode:
        rb_obj["diskMode"] = disk_mode
    if disk_ram_budget:
        rb_obj["diskRamBudget"] = disk_ram_budget
    if disk_quota:
        rb_obj["diskQuota"] = disk_quota
    if hugepages:
        rb_obj["hugepages"] = True
    if isolation:
        rb_obj["isolation"] = isolation
    if headless:
        rb_obj["headless"] = True
    if display:
        rb_obj["display"] = True
    if display_capture:
        rb_obj["displayCapture"] = display_capture
    return {"op": "rollback", "rollback": rb_obj}


class DaemonClient:
    """Thread-safe persistent Unix-domain-socket client for kido-d."""

    def __init__(
        self,
        socket_path: str | None = None,
        *,
        home: str | None = None,
        connect_timeout: float = 0.5,
    ) -> None:
        self.socket_path = socket_path or daemon_socket_path(home)
        self.connect_timeout = connect_timeout
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._rbuf = bytearray()
        self._last_used = 0.0
        self._closed = False

    def __enter__(self) -> DaemonClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._close_locked()

    def _close_locked(self) -> None:
        self._rbuf.clear()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _dial_locked(self) -> None:
        if self._closed:
            raise DaemonUnavailableError("daemon client is closed")
        if not hasattr(socket, "AF_UNIX"):
            raise DaemonUnavailableError("AF_UNIX sockets are unsupported on this platform")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.connect_timeout)
        try:
            sock.connect(self.socket_path)
        except OSError as exc:
            sock.close()
            raise DaemonUnavailableError(
                f"kido-d daemon unreachable at {self.socket_path}: {exc}"
            ) from exc
        self._sock = sock
        self._rbuf.clear()
        self._last_used = time.monotonic()

    def _read_line_locked(self, deadline: float) -> tuple[bytes, bool]:
        """Read one bounded newline-terminated line with a monotonic wall deadline."""
        assert self._sock is not None
        while True:
            nl = self._rbuf.find(b"\n")
            if nl >= 0:
                if nl + 1 > MAX_RPC_BYTES:
                    self._close_locked()
                    raise KidoError(f"kido-d response exceeds {MAX_RPC_BYTES} bytes")
                line = bytes(self._rbuf[: nl + 1])
                del self._rbuf[: nl + 1]
                return line, False
            if len(self._rbuf) > MAX_RPC_BYTES:
                self._close_locked()
                raise KidoError(f"kido-d response exceeds {MAX_RPC_BYTES} bytes")

            rem = deadline - time.monotonic()
            if rem <= 0:
                raise socket.timeout("timed out")
            self._sock.settimeout(rem)
            chunk = self._sock.recv(4096)
            if not chunk:
                line = bytes(self._rbuf)
                self._rbuf.clear()
                return line, True
            self._rbuf.extend(chunk)

    def _round_trip(
        self,
        req: dict[str, Any],
        *,
        timeout: float = DEF_TIMEOUT_SEC,
        idempotent: bool = False,
    ) -> dict[str, Any]:
        payload = (json.dumps(req, separators=(",", ":")) + "\n").encode("utf-8")
        with self._lock:
            if self._closed:
                raise DaemonUnavailableError("daemon client is closed")
            if self._sock is not None and (time.monotonic() - self._last_used) >= IDLE_MAX_SEC:
                self._close_locked()

            for attempt in range(2):
                reused = self._sock is not None
                if not reused:
                    self._dial_locked()
                assert self._sock is not None
                deadline = time.monotonic() + timeout

                try:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise socket.timeout("timed out")
                    self._sock.settimeout(rem)
                    self._sock.sendall(payload)
                except socket.timeout as exc:
                    self._close_locked()
                    raise KidoError(f"kido-d RPC timed out after {timeout}s") from exc
                except OSError as exc:
                    self._close_locked()
                    if reused and attempt == 0:
                        continue
                    raise KidoError(f"kido-d write failed: {exc}") from exc
                except BaseException:
                    self._close_locked()
                    raise

                try:
                    raw, hit_eof = self._read_line_locked(deadline)
                except socket.timeout as exc:
                    self._close_locked()
                    raise KidoError(f"kido-d RPC timed out after {timeout}s") from exc
                except OSError as exc:
                    self._close_locked()
                    if reused and idempotent and attempt == 0:
                        continue
                    raise KidoError(f"kido-d read failed: {exc}") from exc
                except BaseException:
                    self._close_locked()
                    raise

                if not raw:
                    self._close_locked()
                    if reused and idempotent and attempt == 0:
                        continue
                    raise KidoError("kido-d closed connection without response")
                if hit_eof:
                    self._close_locked()
                else:
                    self._last_used = time.monotonic()

                try:
                    resp = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    self._close_locked()
                    raise KidoError(f"invalid kido-d JSON response: {exc}") from exc
                if not isinstance(resp, dict):
                    self._close_locked()
                    raise KidoError("invalid kido-d response: expected JSON object")
                if not resp.get("ok"):
                    msg = str(resp.get("error") or "kido-d request failed")
                    raise KidoError(msg)
                return resp

        raise KidoError("kido-d RPC failed after reconnect")

    def status(self, *, timeout: float = STATUS_TIMEOUT_SEC) -> DaemonStatus:
        """Return live slot pool, snapshot cache, and fork counters."""
        resp = self._round_trip({"op": "status"}, timeout=timeout, idempotent=True)
        st = resp.get("status")
        if not isinstance(st, dict):
            raise KidoError("kido-d status response missing payload")
        return DaemonStatus.from_wire(st)

    def prewarm(
        self,
        *,
        source: str | None = None,
        snap_dir: str | None = None,
        cpus: int = 0,
        timeout: float = PREWARM_TIMEOUT_SEC,
    ) -> DaemonStatus | None:
        """Validate a snapshot into kido-d's cache and pre-warm empty slots."""
        req: dict[str, Any] = {"op": "prewarm"}
        if source:
            req["source"] = source
        if snap_dir:
            req["snapDir"] = snap_dir
        if cpus > 0:
            req["cpus"] = cpus
        resp = self._round_trip(req, timeout=timeout, idempotent=True)
        st = resp.get("status")
        return DaemonStatus.from_wire(st) if isinstance(st, dict) else None

    def fork(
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
        display: bool = False,
        display_capture: str | None = None,
        timeout: float = DEF_TIMEOUT_SEC,
    ) -> ForkResult:
        """Issue a direct FORK RPC over the persistent kido-d socket."""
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
            display=display,
            display_capture=display_capture,
        )
        resp = self._round_trip(req, timeout=timeout, idempotent=False)
        fork_data = resp.get("fork")
        if not isinstance(fork_data, dict) or not fork_data.get("id"):
            raise KidoError("kido-d fork response missing container result")
        return ForkResult.from_wire(fork_data)

    def rollback(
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
        """Issue an atomic direct ROLLBACK RPC over the persistent kido-d socket."""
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
        resp = self._round_trip(req, timeout=timeout, idempotent=False)
        rb_data = resp.get("rollback")
        if not isinstance(rb_data, dict) or not rb_data.get("id"):
            raise KidoError("kido-d rollback response missing result")
        return DaemonRollbackResult.from_wire(rb_data)
