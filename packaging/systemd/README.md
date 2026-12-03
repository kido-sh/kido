# Kido Linux systemd Units

Production `systemd` service and socket units for running `kido-d` (the pre-warmed
KVM microVM slot pool daemon) on Linux hosts.

## Files

- `kido-vms.slice`: Dedicated cgroup v2 slice with CPU, memory, I/O, and tasks
  accounting enabled (`CPUAccounting=yes`, `MemoryAccounting=yes`,
  `IOAccounting=yes`, `TasksAccounting=yes`).
- `kido-d.socket`: Socket-activation unit listening on `/run/kido/kido-d.sock`
  (`0600`, owned by `kido:kvm`, directory `0700`). `kido-d` adopts FD 3 via
  `LISTEN_PID`/`LISTEN_FDS` (`sd_listen_fds(3)`), preserves the socket path on
  shutdown, and reports readiness via `sd_notify(3)` (`READY=1`, `STOPPING=1`).
- `kido-d.service`: Hardened `Type=notify` unit running `kido-d` in
  `Slice=kido-vms.slice` with `Delegate=yes` under dedicated service user `kido`
  with `Group=kvm`, `SupplementaryGroups=render`, private `0700`
  `RuntimeDirectory`, `StateDirectory`, and `CacheDirectory`, zero Linux
  capabilities, `NoNewPrivileges=yes`, `ProtectSystem=strict`, explicit
  `DevicePolicy=closed` allowlist (`/dev/kvm`, `char-drm`, `/dev/udmabuf`),
  `LimitNOFILE=1048576`, `LimitMEMLOCK=infinity`, `LimitCORE=0`, and
  `TasksMax=infinity`.
- `validate-units.sh`: Offline syntax/invariant checker that also runs
  `systemd-analyze --root=... verify` on Linux hosts without mutating
  `/etc/systemd`.

## Installation

1. Create the dedicated `kido` system user (with no login shell):

   ```sh
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin \
       --gid kvm --groups render kido
   ```

2. Install the unit files and reload `systemd`:

   ```sh
   sudo install -m 0644 packaging/systemd/kido-vms.slice /etc/systemd/system/kido-vms.slice
   sudo install -m 0644 packaging/systemd/kido-d.socket /etc/systemd/system/kido-d.socket
   sudo install -m 0644 packaging/systemd/kido-d.service /etc/systemd/system/kido-d.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now kido-d.socket kido-d.service
   ```

3. Optional tuning via `/etc/default/kido-d`:

   ```sh
   # Enforce Zero-Trust strict isolation and pre-warm 8 slots per vCPU shape:
   KIDO_D_ARGS="--isolation=strict --pool-size=8 --shapes=2,4"
   ```

4. Point `kido` CLI clients at the systemd-managed daemon:

   ```sh
   export KIDO_HOME=/var/lib/kido
   export KIDO_DAEMON_SOCKET=/run/kido/kido-d.sock
   ```

   SDK clients (Python `kido_fork` or Elixir `KidoSandbox`) connect directly by
   passing `socket_path="/run/kido/kido-d.sock"` when constructing their client.

## Security and Lifecycle Notes

- `Delegate=yes` paired with `Slice=kido-vms.slice` delegates cgroup v2 subtree
  ownership under `kido-d.service` to the `kido` service user so `kido-d` can
  create per-tenant/per-VM leaf cgroups (`t-<tenant>/vm-<id>`) and enforce
  `cpu.max`, `memory.max`, `io.max`, and `pids.max` without root privileges.
  `ProtectControlGroups=yes` is omitted because it conflicts with `Delegate=yes`.
- `KillMode=process` ensures stopping, restarting, or upgrading `kido-d.service`
  only signals `kido-d` itself and never `SIGKILL`s live running tenant microVMs
  whose `kido-vmm` workers remain in the service cgroup. Unclaimed idle warm
  slots detect the closed control socketpair EOF and exit cleanly on their own.
- `RuntimeDirectoryPreserve=yes` keeps `/run/kido` and the systemd-owned
  `/run/kido/kido-d.sock` intact when `kido-d.service` stops or restarts so
  socket activation remains functional without restarting `kido-d.socket`.
- `kido-d.socket` defaults to `SocketMode=0600` (`DirectoryMode=0700`) so only
  the `kido` service user (and `root`) can issue daemon RPCs. If an operator
  intentionally grants `kvm`-group users shared daemon access on a single-tenant
  host, override `SocketMode=0660`, `DirectoryMode=0750`, and
  `RuntimeDirectoryMode=0750` via `systemctl edit`.
- `ProtectSystem=strict`, `ProtectHome=yes`, and `PrivateTmp=yes` restrict
  daemon filesystem access to `/var/lib/kido`, `/run/kido`, and `/var/cache/kido`.
  External `--volume` or `--disk-conf` paths require explicit `ReadWritePaths=`
  or `ReadOnlyPaths=` drop-in overrides. Keep `/etc/default/kido-d` root-owned
  (`0644` or `0640`).
- `MemoryDenyWriteExecute` is intentionally omitted because optional Vulkan GPU
  workers (`kido-vk-worker`) load Mesa/LLVM shader JIT backends requiring W+X
  code emission.
- `PrivateDevices=no` is paired with `DevicePolicy=closed` and explicit
  `DeviceAllow=` entries so `kido-vmm` retains access to `/dev/kvm`, DRM render
  nodes (`char-drm`), and `/dev/udmabuf` without exposing host block or input
  devices.

## Validation

Run locally (or on any Linux host with `systemd-analyze`):

```sh
sh packaging/systemd/validate-units.sh
```
