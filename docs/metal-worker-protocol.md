# Metal Worker Plugin Protocol

This specification defines the vendor-agnostic plugin discovery contract,
process launch interface, and VirtIO-Metal wire protocol used by `kido-vmm`
on Linux to delegate guest Metal compute requests to an external GPU worker.

Any GPU backend (direct bare-metal hardware driver, Vulkan compute, remote
GPU proxy, or software emulator) can integrate with `kido run --gpu` without
modifying `kido` by shipping a drop-in JSON manifest and implementing this
contract.

## 1. Architecture Overview

On Linux ARM64 KVM hosts, `kido-vmm` exposes a VirtIO-Metal PCI device
(`KMTL_VIRTIO_DEVICE_ID = 0x0050`, PCI device ID `0x1090`, class `0x030200`)
with a 64-bit shared memory BAR backed by a `memfd` aperture.

Instead of linking GPU driver libraries directly into the VMM process,
`kido-vmm` spawns a single isolated Metal worker child process connected by:

1. A `SOCK_STREAM` Unix domain socketpair (`--sock-fd`) carrying framed
   RPC requests and responses.
2. A sealed `memfd` (`--shm-fd`, `--shm-bytes`) mapped into both guest
   physical address space and the worker's virtual address space for zero-copy
   buffer data exchange.

## 2. Worker Discovery and Selection

When `kido-vmm` starts with `--gpu`, it resolves the Metal worker binary in
strict precedence order:

1. **Explicit CLI flag** (highest precedence):
   - `--gpu-worker <path>` (primary flag, also exposed on `kido run` and `kido create`)
   - `--vk-worker <path>` (backward-compatible alias on `kido-vmm`)
   - Passing both `--gpu-worker` and `--vk-worker` to `kido-vmm` is rejected.
2. **Environment variable**:
   - `KIDO_METAL_WORKER` (checked first when non-empty)
   - `KIDO_VK_WORKER` (checked second for backward compatibility when non-empty)
3. **Drop-in JSON manifest discovery**:
   - Scanned when neither a CLI override nor an environment override is set.
   - Directories are searched in override precedence order (highest first):
     1. `$XDG_CONFIG_HOME/kido/metal-workers.d` (if `XDG_CONFIG_HOME` is an absolute path; otherwise `$HOME/.config/kido/metal-workers.d` when `HOME` is an absolute path)
     2. `/etc/kido/metal-workers.d`
     3. `/usr/local/share/kido/metal-workers.d`
     4. `/usr/share/kido/metal-workers.d`
4. **Built-in default fallback**:
   - If no drop-in manifest probes successfully, `kido-vmm` falls back to
     `kido-vk-worker` located next to `kido-vmm`, in `../libexec/kido/kido-vk-worker`,
     or on `PATH`.

When an explicit CLI flag or environment variable is set to a non-executable
or missing path, `kido-vmm` fails immediately rather than silently falling
back.

### 2.1 Drop-in Manifest Schema (`api_version: 1`)

Each drop-in file must have a `.json` filename suffix and contain a single
UTF-8 JSON object:

```json
{
  "api_version": 1,
  "name": "example-native-metal",
  "exec": "/usr/libexec/example/metal-worker",
  "priority": 100
}
```

Fields:

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `api_version` | integer | yes | Must be `1`. Manifests with other versions are skipped with a warning. |
| `name` | string | yes | Unique worker identifier. 1 to 64 ASCII characters matching `[A-Za-z0-9._-]`, excluding `.` and `..`. |
| `exec` | string | yes | Absolute path to the worker executable. |
| `priority` | integer | no | Signed 32-bit selection priority (higher runs first). Defaults to `0`. |

Unknown top-level fields are ignored for forward compatibility. Duplicate
known keys in the same JSON object are rejected.

### 2.2 Override, Deduplication, and Sorting Rules

- Non-`.json` directory entries are ignored.
- Within each search directory, `.json` files are processed in deterministic
  lexicographical filename order.
- If two valid manifests declare the same `name`, the manifest from the
  higher-precedence directory wins. This allows administrators in `/etc` or
  users in `$XDG_CONFIG_HOME` to override priority or binary path for a
  package-installed worker in `/usr/share`.
- After deduplication by `name`, valid candidates are sorted by descending
  `priority`, breaking ties in ascending lexicographical `name` order.

### 2.3 Security Hardening and Fault Isolation

A broken or unsafe drop-in file must never prevent VM boot. `kido-vmm` logs a
diagnostic warning to stderr and skips any manifest that fails validation:

- Manifest files must be regular files (following symlinks), at most 65,536
  bytes (64 KiB), valid UTF-8, and must not be world-writable (`mode & 0002 == 0`).
- `exec` must be an absolute path resolving (after symlink canonicalization)
  to a regular file with at least one execute permission bit (`mode & 0111 != 0`).
- Neither the resolved `exec` binary nor its manifest may be world-writable
  (`mode & 0002 == 0`).
- Neither the immediate parent directory of `exec` nor the parent directory of
  its canonical target may be world-writable without the sticky bit
  (`mode & 0002 != 0 && mode & 01000 == 0`).

### 2.4 Probe-and-Select Contract (`--probe`)

For each sorted candidate, `kido-vmm` runs:

```sh
<exec> --probe
```

Execution rules:

- `stdin`, `stdout`, and `stderr` are attached to `/dev/null`.
- The child runs in its own process group (`setpgid(0, 0)`) with default
  signal mask and `SIGPIPE` restored.
- A strict **2-second wall-clock timeout** is enforced. If the probe does not
  exit within 2 seconds, `kido-vmm` sends `SIGKILL` to the child's entire
  process group, reaps the child, logs a timeout warning, and moves to the
  next candidate.
- Exit status `0` means the worker's hardware and driver stack are usable on
  this host. `kido-vmm` selects that worker and logs:
  `kido-vmm: selected metal worker '<name>' (<exec>, priority <priority>)`.
- Any non-zero exit status means the backend is unavailable on this host;
  `kido-vmm` skips cleanly to the next candidate.

Implementations of `--probe` should perform only the minimum check required
to confirm usable compute hardware (for example, opening the device node or
enumerating a compute-capable queue family) and exit well under 100 ms.

## 3. Worker Process Launch Contract

Once selected, `kido-vmm` launches the worker with:

```sh
<exec> --sock-fd <FD> --shm-fd <FD> --shm-bytes <N>
```

Launch guarantees and worker responsibilities:

- `--sock-fd <FD>`: Inherited `AF_UNIX` `SOCK_STREAM` socket file descriptor
  with `FD_CLOEXEC` cleared.
- `--shm-fd <FD>`: Inherited `memfd` file descriptor (`MFD_ALLOW_SEALING`
  with `F_SEAL_SHRINK` applied) with `FD_CLOEXEC` cleared.
- `--shm-bytes <N>`: Unsigned decimal byte size of the shared memory
  aperture. Guaranteed to be at least 64 MiB (`67108864` bytes), at most
  128 GiB, and aligned to the 16 KiB guest page size (`16384` bytes).
- `kido-vmm` sets `PR_SET_PDEATHSIG` to `SIGKILL` before `exec` so the worker
  cannot outlive a crashed VMM.
- Workers should set `FD_CLOEXEC` on `--sock-fd` and `--shm-fd` before
  spawning any helper subprocesses (such as shader compilers) and verify
  `fstat(shm_fd).st_size >= shm_bytes`.
- Workers may optionally support `--selftest` for standalone diagnostics.

## 4. Socket Framing and Handshake

All multi-byte integer fields on the socket and in `vmm/kmtl_proto.h` are
**little-endian**.

### 4.1 Request Frame (VMM to Worker)

Every request sent over `--sock-fd` consists of a fixed 49-byte frame header
followed by `in_len` bytes of payload:

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | 1 | `frame_kind` | `0` (`KMTL_FRAME_GUEST_RPC`), `1` (`KMTL_FRAME_VMM_RESET`), or `2` (`KMTL_FRAME_GUEST_RPC_PREFLUSHED`) |
| `1` | 40 | `req` | `struct kmtl_req_hdr` |
| `41` | 4 | `in_len` | `uint32_t` payload byte count (`<= KMTL_MAX_IN_PAYLOAD`, 256 MiB) |
| `45` | 4 | `out_cap` | `uint32_t` maximum response extra bytes accepted by VMM |
| `49` | `in_len` | `in_payload` | Opcode-specific request payload |

Frame kinds:

- `0` (`KMTL_FRAME_GUEST_RPC`): Normal guest RPC forwarded from VirtQueue 0.
- `1` (`KMTL_FRAME_VMM_RESET`): Sent when the guest resets the VirtIO-Metal
  PCI device. The worker must release all live client objects, buffers,
  libraries, functions, pipelines, and queues, reset its shared memory
  allocator, and reply with a 32-byte `kmtl_resp_hdr` (`status = 0`,
  `extra_len = 0`).
- `2` (`KMTL_FRAME_GUEST_RPC_PREFLUSHED`): Same as `0`, used on
  `KMTL_OP_COMMIT_COMMAND_BUFFER` when `KMTL_FEAT_DMA_COHERENT` is not set
  and the VMM has already cleaned and invalidated all guest-dirtied BAR4 SHM
  pages to the ARM64 Point of Coherency.

### 4.2 Response Frame (Worker to VMM)

For every request frame, the worker sends one response frame:

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `0` | 32 | `resp` | `struct kmtl_resp_hdr` (`status`, `extra_len`, `handle`, `arg0`, `arg1`) |
| `32` | `extra_len` | `extra_payload` | Opcode-specific response payload |

Constraints:

- `extra_len` MUST satisfy `extra_len <= out_cap` and
  `extra_len <= KMTL_MAX_OUT_PAYLOAD` (8 MiB). Exceeding `out_cap` causes the
  VMM to treat the socket as corrupt and terminate the connection.
- On EOF or socket error, the worker should tear down GPU resources and exit
  cleanly with status `0`.

### 4.3 Startup Handshake (`KMTL_OP_GET_DEVICE_INFO`)

Immediately after spawning the worker, `kido-vmm` sends a
`KMTL_FRAME_GUEST_RPC` frame with `magic = KMTL_MAGIC` (`0x4B4D544C`),
`version = KMTL_PROTO_VERSION` (`1`), `opcode = KMTL_OP_GET_DEVICE_INFO`
(`1`), `in_len = 0`, and `out_cap = 256`, enforcing a 10-second timeout.

The worker must respond with `status = 0` and a 256-byte
`struct kmtl_device_info` payload. `kido-vmm` derives the 64-byte VirtIO PCI
device configuration space (`struct kmtl_device_config`) from this reply,
clamping `max_buffer_length` and `recommended_max_working_set_size` to
`shm_bytes` and clamping `host_page_size` to at least `16384`.

## 5. `kmtl_proto.h` v1 Capability Negotiation and Opcodes

`vmm/kmtl_proto.h` is the authoritative C wire specification for protocol
version `1` (`KMTL_MAGIC = 0x4B4D544C`, `KMTL_PROTO_VERSION = 1`).

### 5.1 Feature Flags (`kmtl_device_info.flags`)

Workers advertise hardware-agnostic capabilities using the `KMTL_FEAT_*`
bitmask in `kmtl_device_info.flags` (propagated into
`kmtl_device_config.flags`):

| Bit | Constant | Meaning |
| --- | --- | --- |
| `1 << 0` | `KMTL_FEAT_UNIFIED_MEMORY` | Host GPU shares unified memory with CPU (`hasUnifiedMemory = YES`). |
| `1 << 1` | `KMTL_FEAT_NATIVE_METALLIB` | Worker accepts compiled Apple AIR `.metallib` payloads via `KMTL_OP_CREATE_LIBRARY_DATA`. |
| `1 << 2` | `KMTL_FEAT_BFLOAT16` | Host GPU supports bfloat16 compute operations. |
| `1 << 3` | `KMTL_FEAT_SIMDGROUP_MATRIX` | Host GPU supports 8x8 simdgroup matrix multiply-accumulate. |
| `1 << 4` | `KMTL_FEAT_DMA_COHERENT` | Host GPU accesses BAR4 SHM cache-coherently with guest CPU; VMM skips explicit dirty-page PoC flushing. |

GPU family compatibility is reported via `kmtl_device_info.gpu_family_mask`
using `KMTL_FAM_*` bits (`APPLE1` through `APPLE10`, `COMMON1` through
`COMMON3`, `MAC2`, `METAL3`, `METAL4`).

### 5.2 Opcodes and Status Codes

Protocol v1 defines the following opcodes:

| Range | Opcodes |
| --- | --- |
| Device & client | `1` `GET_DEVICE_INFO`, `2` `CLIENT_OPEN`, `3` `CLIENT_CLOSE` |
| Buffers | `10` `CREATE_BUFFER`, `11` `DESTROY_BUFFER` |
| Shaders & pipelines | `20` `CREATE_LIBRARY_SOURCE`, `21` `CREATE_LIBRARY_DATA`, `22` `DESTROY_LIBRARY`, `23` `CREATE_FUNCTION`, `24` `DESTROY_FUNCTION`, `25` `CREATE_COMPUTE_PIPELINE`, `26` `DESTROY_PIPELINE` |
| Queues & execution | `30` `CREATE_QUEUE`, `31` `DESTROY_QUEUE`, `40` `COMMIT_COMMAND_BUFFER`, `41` `WAIT_QUEUE` |

Workers must return standard `enum kmtl_status` codes: `0` (`KMTL_OK`),
`-1` (`PERM`), `-2` (`NOENT`), `-5` (`IO`), `-12` (`NOMEM`), `-22` (`INVAL`),
`-28` (`NOSPC`), `-95` (`UNSUPP`), `-100` (`COMPILE`), `-101` (`GPU`).
Unknown or unimplemented opcodes must return `KMTL_ERR_UNSUPP` (`-95`).

### 5.3 Forward-Compatibility Guarantee

`kmtl_proto.h` version 1 follows an **append-only** compatibility contract:

1. Existing struct layouts, field offsets, header sizes (`kmtl_device_config`
   64 B, `kmtl_req_hdr` 40 B, `kmtl_resp_hdr` 32 B, `kmtl_device_info` 256 B),
   and assigned opcode numbers will never change within `KMTL_PROTO_VERSION = 1`.
2. New optional capabilities are introduced strictly via new `KMTL_FEAT_*`
   bits, zero-initialized `reserved` fields, or newly allocated opcode
   numbers that older workers reject with `KMTL_ERR_UNSUPP`.
3. Any breaking wire layout change requires incrementing `KMTL_PROTO_VERSION`
   and manifest `api_version`.
