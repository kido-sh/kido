# fork_bench

Sub-10ms microVM fork latency benchmark and 5-point post-fork security audit
harness for bare-metal ARM64 Linux 6.12+ KVM hosts (RK3588, Raspberry Pi 5,
AWS Graviton, NVIDIA GB10, Ampere).

## What It Measures

1. **Mode A (`no-daemon`)**: cold-process `kido fork --no-daemon --rm` latency
   (`fork-to-ready` and `fork-to-first-exec`, p50/p95/p99).
2. **Mode B (`daemon-cli`)**: `kido fork --rm` invoking `kido-d` over the Unix
   socket (`fork-to-ready` and `fork-to-first-exec`, p50/p95/p99).
3. **Mode B Direct (`daemon-direct`)**: direct persistent Unix socket `FORK`
   RPC via `runtime.DaemonClient` with zero CLI process spawn overhead
   (`fork-to-ready` and `fork-to-first-exec`, p50/p95/p99).
4. **5-Point Fork Security Audit** (executed automatically):
   - Distinct 32-byte `/dev/random` outputs across 10 concurrent forks (0 collisions)
   - Distinct rotated Ed25519 host/agent keys and rejection of old snapshot auth tokens
   - Distinct MAC addresses, monotonic timer progression, and synced UTC wall clock
   - CoW root disk write isolation between sibling forks (`MemCowDisk` / `KIDOCOW2`)
   - `--isolation=strict` + `--disk-quota` `ENOSPC` enforcement with healthy VMM recovery

## Quick Start (One Command on Bare-Metal ARM64 Linux KVM)

From the repository root after building `kido`, `kido-d`, and `kido-vmm`:

```sh
go run ./benchmarks/fork_bench -n 50 --pool-size 4 --json fork-bench-report.json
```

Or using `Makefile`:

```sh
make -C benchmarks/fork_bench run N=50 POOL_SIZE=4
```

To benchmark against an existing named snapshot without creating a temporary one:

```sh
go run ./benchmarks/fork_bench --snapshot my-base-snap -n 100 --pool-size 8
```

To run only the 5-point security audit:

```sh
make -C benchmarks/fork_bench audit
```

## Flags

| Flag | Default | Description |
|---|---|---|
| `--home` | `$KIDO_HOME` / `~/.kido` | kido state directory |
| `--image` | `darwin:latest` | image used when auto-creating a temporary snapshot |
| `--snapshot` | empty | reuse an existing named snapshot instead of creating one |
| `-n` | `20` | measured iterations per benchmark mode |
| `--warmup` | `2` | unmeasured warmup forks per mode |
| `--pool-size` | `4` | warm empty slots per vCPU shape when spawning `kido-d` |
| `--modes` | `no-daemon,daemon-cli,daemon-direct` | comma-separated modes to run |
| `--disk-mode` | `ephemeral` | root disk CoW mode (`ephemeral` or `persistent`) |
| `--isolation` | `standard` | host isolation profile (`standard` or `strict`) |
| `--audit` | `true` | run the 5-point post-fork security audit |
| `--audit-only` | `false` | run only the 5-point security audit |
| `--wait-warm` | `true` | wait for a warm slot before starting each Mode B timer |
| `--json` | empty | write structured JSON report to this path |
