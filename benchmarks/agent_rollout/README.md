# AI Agent Rollout & Concurrent MicroVM Burst Benchmarks

Reproducible, zero-dependency Python 3 benchmark suite measuring real microVM rollout
performance, memory density, deep CoW disk scaling, and zero-trust isolation using a real
`kido` binary across Linux KVM (`x86_64`, `arm64`) and macOS Apple Silicon HVF.

## Workloads

1. **Concurrent MicroVM Burst Fanout (`burst`)**:
   Forks `16 -> 64 -> 128 -> 256` (and up to `--max-burst 512` on high-RAM hosts) concurrent
   live microVMs from one warm snapshot, verifies `100%` unique `/dev/urandom` and isolated
   ephemeral writes across all live VMs simultaneously, and measures wall-clock time,
   `ms/VM`, `VMs/sec`, real physical RAM (`PSS` via `/proc/<pid>/smaps_rollup` on Linux,
   `phys_footprint` + shared snapshot `ram.bin` via `footprint` on macOS), and CoW memory
   compression (`logical RAM / physical RAM`).

2. **Coding-Agent Multi-Branch Rollout Tree (`agent`)**:
   Boots a warm repository sandbox containing a `git` repository, `python3` module with an
   intentional bug, `unittest` suite, and pre-seeded `sqlite3` ledger (falling back to a
   pure-POSIX `sh` repo if offline or `--no-apk` is set). Forks `N` parallel agent branches
   making divergent patches, mutating `sqlite3`, committing on distinct git branches, and
   executing unit tests simultaneously, verifying `0` cross-branch leaks and `100%` exact
   pass/fail verdict collection.

3. **Deep `KIDOCOW3` Rollout Chain (`cow3`)**:
   Chains nested persistent snapshots and forks up to `--chain-depth N` (`50` or `100+`),
   recording per-depth fork and snapshot latencies to verify flat `O(1)` scaling with depth,
   timing `O(1)` intermediate snapshot deletions (`s2..s(N-1)`), running live `kido disk gc`
   and `kido disk compact`, and proving cold-cache (`drop_caches`) bit-exact read-back.

4. **Standard CoW vs Zero-Trust `--isolation=strict` (`strict`)**:
   Measures warm fork latency for `--isolation=standard` vs `--isolation=strict`, inspects
   live kernel/hypervisor isolation properties (zero shared `ram.bin` VMAs / `RSS == PSS`,
   `PR_SET_DUMPABLE=0`, `PR_SCHED_CORE` distinct SMT cookies on Linux), verifies `KIDOCOW3`
   AES-256-XTS persistent arena encryption (`0` plaintext matches, `0600` 32-byte key), and
   probes RFC 1918 and Cloud IMDS SSRF endpoints for immediate TCP RST refusal.

## Quick Start

Run all 4 workloads against an isolated temporary `KIDO_HOME` and save the JSON report:

```sh
python3 benchmarks/agent_rollout/run_agent_rollout_bench.py \
  --kido ./bin/kido \
  --max-burst 64 \
  --chain-depth 30 \
  --output /tmp/rollout-report.json
```

On high-RAM Linux KVM servers (for example 64+ GiB RAM), push concurrent burst density up to
256 or 512 live microVMs and deep chains to depth 100:

```sh
python3 benchmarks/agent_rollout/run_agent_rollout_bench.py \
  --kido ./bin/kido \
  --max-burst 512 \
  --pool-size 64 \
  --agent-branches 16,32 \
  --chain-depth 100 \
  --output /tmp/rollout-high-ram.json
```

Render dark-mode and light-mode publication-ready SVG charts (zero external Python packages
required) from one or multiple platform JSON reports:

```sh
python3 benchmarks/agent_rollout/render_charts.py \
  --out-dir /tmp/rollout-charts \
  /tmp/rollout-linux-x86_64.json \
  /tmp/rollout-macos-hvf.json \
  /tmp/rollout-linux-arm64.json
```

Generated charts:
- `burst_fanout_{dark,light}.svg`
- `cow3_depth_scaling_{dark,light}.svg`
- `coding_agent_rollout_{dark,light}.svg`
- `isolation_strict_vs_standard_{dark,light}.svg`

## Unit Tests

```sh
python3 -m unittest benchmarks/agent_rollout/test_agent_rollout_bench.py
```

## Notes

- All scripts use only the Python 3 standard library (`subprocess`, `socket`, `json`,
  `concurrent.futures`, `ctypes`, `xml.sax.saxutils`).
- Every run creates an isolated `0700` `KIDO_HOME` directory and removes all containers,
  snapshots, imported test images, and its `kido-d` process on exit (pass `--keep-home` to
  retain state for inspection).
- Pass `--probe-sudo` on non-root Linux hosts with passwordless `sudo` to inspect
  `PR_SET_DUMPABLE=0` strict VM `/proc/<pid>/{smaps,status,limits}` and `PR_SCHED_CORE`
  cookies (without `--probe-sudo`, non-root runs still verify `PR_SET_DUMPABLE=0` `EACCES`).
