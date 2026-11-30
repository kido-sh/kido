# Real-World CoW Fork Benchmarks (`fork_compare`)

Zero-dependency Python 3.10+ reproducible benchmark harness comparing Kido's
hardware-isolated EL2 CoW microVM fork and atomic rollback against cold boots
and Docker Desktop.

## Suites

### Suite A: Bare-Metal ARM64 Linux KVM (`--suite kvm`)

1. **A1: 1-to-64 Concurrent 512 MiB Linux MicroVM CoW Fork & Memory Compression**
   - Boots one `512 MiB` (`2 vCPU`) `linux-alpine:latest` VM running a warm Python
     daemon holding `64 MiB` of unique non-zero 4 KiB pages (SHA-256 verified)
     plus a `1 MiB` warm workspace file, then snapshots it (`warm-py-64m`).
   - Measures `N=20` single warm forks over `kido-d`'s direct Unix socket via
     `sdk/python/kido_fork` (`DaemonClient`).
   - Forks **64 concurrent `512 MiB` hardware-isolated Linux microVMs**
     (`32 GiB` total logical guest RAM) simultaneously, keeps all 64 alive,
     executes live verification inside all 64 (warm daemon liveness + 64 MiB
     checksum, 64/64 unique 32-byte `/dev/urandom` values, isolated file writes),
     and records real host RAM via `/proc/meminfo` (`MemAvailable` delta) and
     `/proc/<pid>/smaps_rollup` (`Pss`, `Private_Dirty`, `Rss`).
   - Runs `10` consecutive atomic `kido rollback` iterations (mutating disk and
     killing the warm daemon with `kill -9`, then rolling back via `kido-d` and
     verifying instant daemon revival and clean disk with 0 orphan PIDs).
   - Measures `N=5` cold boot + 64 MiB warm-up baselines for exact speedup.

2. **A2: Elixir / BEAM Untrusted-Code Isolation Speedup**
   - Uses `linux-elixir:latest` (Alpine 3.21 + Erlang/OTP 26 + Elixir 1.17.3).
   - Compares cold VM + cold BEAM eval and in-VM cold BEAM eval against a warm
     snapshotted BEAM OTP worker (with 50,000 pre-loaded ETS records) forked per
     untrusted tenant over `kido-d` (`N=10`), including tenant ETS isolation
     verification.

### Suite B: Apple Silicon Head-to-Head vs Docker Desktop (`--suite macos`)

- Runs the identical `64 MiB` non-zero Python dataset checksum + isolated write
  workload across:
  - **Docker Desktop** (`kido-bench-py:local`, zero network pull during runs):
    `N=10` single containers + `16`-parallel container fan-out.
  - **Kido macOS VZ**: cold boot baseline (`N=3`), `N=5` single CoW forks from a
    live `64 MiB` warm snapshot, `kido fork --count 16 --rm` parallel fan-out,
    and `N=5` atomic `kido rollback` iterations.

## Usage

### Bare-Metal ARM64 Linux KVM

```sh
PYTHONDONTWRITEBYTECODE=1 python3 benchmarks/fork_compare/run_fork_bench.py \
  --suite kvm \
  --kido /path/to/kido \
  --kido-d /path/to/kido-d \
  --vmm /path/to/kido-vmm \
  --home /tmp/kido-bench-home \
  --json /tmp/fork-kvm-report.json \
  --markdown /tmp/fork-kvm-report.md
```

### Apple Silicon macOS vs Docker Desktop

```sh
PYTHONDONTWRITEBYTECODE=1 python3 benchmarks/fork_compare/run_fork_bench.py \
  --suite macos \
  --kido ./bin/kido \
  --vmm ./bin/kido-vmm \
  --home /tmp/kido-bench-mac \
  --json /tmp/fork-macos-report.json \
  --markdown /tmp/fork-macos-report.md
```
