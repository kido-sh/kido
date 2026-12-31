# kido-launch

Standalone, zero-dependency C11 supervisor launcher helper designed for
`Port.open({:spawn_executable, ...})` and process supervisors managing
`kido-vmm` instances on Linux cgroup v2 hosts.

## Capabilities

- Direct `execve` launch (never invokes a shell).
- Linux `clone3(CLONE_INTO_CGROUP)` direct placement into a verified cgroup v2
  directory (`--cgroup <dir>`), avoiding `cgroup.procs` `synchronize_rcu()`
  stalls. Fails closed unless `--allow-cgroup-procs-fallback` is explicitly
  passed.
- Child `/proc/self/oom_score_adj` reset (`--oom-score-adj <val>`) applied
  before `execve` so VM children never inherit a supervisor's `-1000` OOM
  protection.
- Internal `--ready-fd` pipe bridge emitting clean single-line `READY`, `ERR`,
  and `EXIT <code>` events on stdout (or `--event-fd <N>`) while routing child
  stdout away from the event stream (to `--child-log <path>` or stderr).
- Stdin lifeline monitoring: on EOF (for example after `kill -9` of the parent
  supervisor), writes `1` to `<cgroup>/cgroup.kill` (falling back to process
  group `SIGKILL` when `cgroup.kill` is unavailable) and waits boundedly for
  `cgroup.events` `populated 0` so zero orphan VMM or worker processes survive.

## Build and Test

```sh
make
make test
# Static musl build on Linux:
make CC=musl-gcc STATIC=1
```
