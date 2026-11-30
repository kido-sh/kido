# Kido + Elixir/BEAM Multi-Tenant Untrusted-Code Isolation PoC Kit

A turnkey, zero-dependency Mix/OTP kit showing how Elixir, Phoenix, Livebook,
and AI agent workflow teams execute untrusted Elixir, Python, or native C/Rust
NIF code inside hardware-virtualized **Kido** microVMs with sub-10ms CoW
forking and instant rollback.

## Why BEAM Soft Isolation Is Not Enough for Untrusted Code

The Erlang VM (BEAM) provides exceptional fault tolerance for **trusted**
concurrent code, but its process boundary is cooperative and lives inside a
single OS process. Running customer-supplied or LLM-generated code directly on
your production BEAM node exposes five critical failure modes:

1. **Shared OS memory & secret exfiltration**: Any C/Rust NIF, `:os.cmd/1`,
   `System.cmd/3`, `Port.open/2`, or `File.read/1` executes with the host BEAM
   process's UID and can read environment secrets (`DATABASE_URL`, API keys),
   `/proc/self/environ`, or peer tenant ETS tables.
2. **NIF crashes take down the entire node**: A single segfault or out-of-bounds
   write in a native library crashes the whole BEAM VM and every co-located
   tenant.
3. **Atom table exhaustion DoS**: Untrusted `String.to_atom/1` or dynamic module
   loading permanently exhausts the fixed BEAM atom table (default 1,048,576)
   and crashes the node.
4. **Noisy-neighbor CPU/RAM starvation**: Tight loops, huge binary allocations,
   or fork bombs degrade tail latency across all Phoenix LiveView connections.
5. **No deterministic rewind**: Mutated filesystem state or partial side effects
   cannot be instantaneously rolled back after a failed agent step.

## How Kido Adds EL2 Hardware Isolation at Sub-10ms Fork Latency

```text
+---------------------------------------------------------------+
| Host Elixir / Phoenix / Livebook Node (BEAM)                  |
|                                                               |
|   KidoSandbox.eval_isolated / fork_eval_many                  |
|     -> KidoSandbox.Pool (OTP GenServer semaphore + reaper)    |
|          |                                                    |
|          | Unix Domain Socket {:local, kido-d.sock}           |
|          v (sub-10ms JSON-line FORK RPC, 0 CLI spawn)         |
+----------|----------------------------------------------------+
           |
           v
+---------------------------------------------------------------+
| kido-d Pre-Warmed KVM Slot Pool Daemon                        |
|   +------------------+  CoW RAM + MemCowDisk  +-------------+ |
|   | Warm Snapshot    | =====================> | MicroVM #1  | |
|   | (Elixir/Python   | =====================> | MicroVM #2  | |
|   |  already booted) | =====================> | MicroVM #N  | |
|   +------------------+                        +-------------+ |
|   ARM64 KVM / macOS VZ (EL2 hardware isolation, network=none) |
+---------------------------------------------------------------+
```

## Five-Point Security Guarantees

1. **EL2 Hardware Virtualization**: Every evaluation runs inside its own guest
   kernel and address space (ARM64 KVM on Linux or Virtualization.framework on
   macOS). A guest kernel panic or NIF segfault cannot affect the host BEAM
   node or sibling tenants.
2. **Zero-Network Airgap by Default**: Forks default to `network: "none"`,
   blocking metadata SSRF (`169.254.169.254`), lateral LAN scanning, and
   credential exfiltration.
3. **Strict Host Isolation & Ephemeral Write Quotas**: Forks default to
   `isolation: "strict"`, `disk_mode: "ephemeral"`, `disk_ram_budget: "64M"`,
   and `disk_quota: "256M"` so disk-filling attacks fail cleanly inside the
   tenant's CoW overlay without touching host storage.
4. **No Shell Interpolation & Bounded Output**: Commands pass Base64-encoded
   payloads over direct `Port.open({:spawn_executable, ...}, args: ...)` argv
   arrays (never `/bin/sh -c`). Output is hard-capped at `max_output_bytes`
   (default 1 MiB) and wall-clock execution is enforced via `timeout_ms`.
5. **OTP Crash-Safe Zombie VM Reaping**: `KidoSandbox.Pool` monitors every
   caller PID (`Process.monitor/1`) and traps exits (`Process.flag(:trap_exit,
   true)`). If a Phoenix LiveView process crashes or the supervisor shuts down
   mid-eval, the orphaned microVM is automatically destroyed via `kido rm -f`.

## Quickstart

### 1. Prepare a Warm Snapshot (One-Time Setup)

```bash
# Start kido-d slot pool daemon (ARM64 Linux KVM)
kido daemon start --pool-size 4 --shapes 2 --isolation strict &

# Boot a base Linux image containing Elixir/Python and capture a warm snapshot
BASE=$(kido run -d --entrypoint "" --cpus 2 --memory 512 --network none linux-alpine:latest)
kido snapshot create "$BASE" warm-elixir
kido rm -f "$BASE"
```

### 2. Supervise `KidoSandbox.Pool` and Evaluate Untrusted Code

```elixir
# Add to your application supervision tree:
children = [
  {KidoSandbox.Pool,
   name: MyApp.SandboxPool,
   snapshot: "warm-elixir",
   max_concurrency: 16,
   network: "none",
   isolation: "strict",
   disk_mode: "ephemeral",
   disk_quota: "256M"}
]

# Evaluate single untrusted snippet:
{:ok, res} =
  KidoSandbox.eval_isolated("IO.puts(Enum.sum(1..100))",
    pool: MyApp.SandboxPool,
    lang: :elixir,
    timeout_ms: 5_000
  )

# Fan out 16 untrusted evaluations concurrently across 16 CoW microVMs:
results =
  KidoSandbox.fork_eval_many(
    [
      {:elixir, "IO.puts(1 + 1)"},
      {:python, "print(6 * 7)"},
      {:elixir, "IO.puts(:erlang.system_info(:logical_processors))"}
    ],
    pool: MyApp.SandboxPool,
    max_concurrency: 16
  )

# Instant atomic rollback for long-lived agent sandboxes:
{:ok, rewound} = KidoSandbox.rollback(sandbox_id, "warm-elixir")

# Inspect live latency & reaper telemetry:
KidoSandbox.stats(MyApp.SandboxPool)
# => %{
#   total_evals: 42,
#   daemon_forks: 42,
#   fork_us_p50: 7_200,
#   exec_us_p50: 14_500,
#   reaped_zombies: 0,
#   ...
# }
```

## Running Tests & Benchmarks

Run the self-contained ExUnit suite (uses an in-process Erlang `:gen_tcp` mock
`kido-d` Unix domain socket and fake `kido` executable, zero external deps):

```bash
cd examples/elixir-beam-poc
mix test
```

Run the live integration test against a real `kido` + `kido-d` host:

```bash
KIDO_LIVE_TEST=1 KIDO_LIVE_SNAPSHOT=warm-elixir mix test --include live
```

## Paid PoC Deployment Checklist

1. Import or build your tenant guest rootfs (`kido build` or Linux image import)
   with exact Elixir/Python/ML packages pre-installed.
2. Boot one warm base microVM, preload heavy modules/models into memory, and
   capture a named snapshot (`kido snapshot create`).
3. Start `kido daemon start --pool-size <N> --isolation strict` alongside your
   BEAM release systemd unit.
4. Supervise `KidoSandbox.Pool` and wire `:telemetry` handler on
   `[:kido_sandbox, :eval, :stop]` into PromEx / LiveDashboard to monitor
   `fork_us`, `exec_us`, `total_us`, and `reaped_zombies`.
