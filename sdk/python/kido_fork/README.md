# kido-fork

Zero-dependency Python 3.10+ SDK for hardware-isolated Kido microVM sandboxes,
live snapshots, sub-10ms copy-on-write forks, and instant rollback.

## 5-Line Quickstart

```python
from kido_fork import Sandbox

with Sandbox.start("linux-alpine:latest", cpus=2, memory_mb=512) as base:
    snap = base.snapshot("warm-state")
    branches = snap.fork_many(16)
    results = [b.exec(["python3", "-c", "print(1+1)"]) for b in branches]
    base.rollback(snap)
```

For automatic branch cleanup and parallel execution:

```python
from kido_fork import Sandbox

with Sandbox.start("linux-alpine:latest", cpus=2, memory_mb=512) as base:
    snap = base.snapshot("warm-state")
    with snap.fork_many(16, max_workers=8) as branches:
        results = branches.exec_many(["python3", "-c", "print(1+1)"])
    base.rollback(snap)
```

## Async Fan-Out (64 Branches)

```python
import asyncio
from kido_fork import AsyncSandbox

async def main() -> None:
    async with AsyncSandbox.start("linux-alpine:latest", cpus=2, memory_mb=512) as base:
        snap = await base.snapshot("warm-state")
        async with await snap.fork_many(64, max_concurrency=16) as branches:
            results = await branches.exec_many(["python3", "-c", "print(1+1)"])
            assert all(r.exit_code == 0 for r in results)
        await base.rollback(snap)

asyncio.run(main())
```

## Architecture

- **Zero runtime dependencies**: Uses Python 3.10+ stdlib only (`socket`, `json`,
  `subprocess`, `asyncio`, `concurrent.futures`, `base64`).
- **Direct `kido-d` Unix socket fast path**: `DaemonClient` and `AsyncDaemonClient`
  speak `kido-d`'s exact newline-delimited JSON RPC (`fork`, `prewarm`, `status`)
  over `<KIDO_HOME>/kido-d.sock` with zero CLI spawn overhead.
- **Transparent CLI fallback**: When `kido-d` is not running (such as macOS `vz`
  hosts), `fork()` and `fork_many()` automatically fall back to `kido fork`.
- **No shell injection**: Every CLI invocation uses direct `execve` argv arrays
  (`shell=False`) with `--` option terminators. `read_file` and `write_file`
  stream Base64 payloads over `exec` argv/stdin without touching a shell.

## Running Tests

```bash
python3 -m unittest discover -s sdk/python/kido_fork/tests -v
```
