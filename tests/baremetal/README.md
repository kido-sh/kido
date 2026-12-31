# Bare-Metal Linux KVM Validation Harness

Self-contained POSIX `sh` and Python 3 stdlib checks for validating bare-metal
Linux KVM hosts before deploying `kido-vmm` and `kido-launch`.

## Scripts

- `check_host_env.sh`: Validates kernel config options, `/dev/kvm`,
  `/proc/self/pagemap`, `/dev/udmabuf` `size_limit_mb`, cgroup v2 mount and
  `favordynmods`, filesystem reflink support, stripped-environment Vulkan/Mesa
  ICD probing, and `kido-vmm --capabilities --json`.
- `bench_kvm_and_clone3.py`: Dumps per-cluster ARM64 sysfs identification
  registers (`midr_el1`/`revidr_el1` and any exposed `id_aa64*`), queries
  `/dev/kvm` capabilities (`KVM_CAP_ARM_PTRAUTH_*`, `IPA_SIZE`, `MAX_VCPUS`,
  `KVM_CAP_COUNTER_OFFSET`), verifies child `/proc/self/oom_score_adj`
  isolation, and microbenchmarks `kido-launch` `clone3(CLONE_INTO_CGROUP)`
  latency in microseconds.
- `check_cow3_durability.py`: Tests `kido-vmm cow3` initialization, concurrent
  branching, abrupt `SIGKILL` interruption recovery, deletion, `gc`, `compact`,
  and `inspect` integrity.
- `check_snapshot_oom_lifeline.py`: Verifies `kill -9` parent lifeline ->
  `cgroup.kill` -> `cgroup.events` `populated 0` with zero orphan grandchildren,
  sibling cgroup v2 OOM isolation, and (when `--kernel` is passed) live
  `kido-vmm` `CAPS`, `SNAPSHOT_FAST_TIMED`, `SNAPSHOT_STATS`, and `--restore`.
- `run_all.sh`: Runs the full suite in order.

## Usage

```sh
./run_all.sh \
  --kido-vmm /path/to/kido-vmm \
  --kido-launch /path/to/kido-launch \
  --cgroup-root /sys/fs/cgroup/kido-test \
  --work-dir /var/tmp
```
