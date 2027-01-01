# Contributing to kido

Contributions to the single-node VMM, `kido-ipsw`, Seamless Mode Wayland integration, `kido-vk-worker`, and ARM64 board support are welcome under the Apache License 2.0 (see [LICENSE](LICENSE) and [POLICY.md](POLICY.md)).

## Scope

In scope for pull requests and issues:

- Single-node `kido-vmm` boot, VirtIO devices, Vulkan GPU worker, and `kido-ipsw` improvements.
- Seamless Mode Wayland host client (`vmm-linux/seamless/`), guest window tracker (`seamless-agent/`), and `kido-vk-worker` DMA-BUF matte hooks.
- ARM64 Linux board compatibility, device quirks, and diagnostics.

Out of scope:

- Snapshot, live-fork, or multi-node fleet orchestration for `--apple-vma2` guests (proprietary / not part of this repository).
- Proprietary Apple binary blobs, extracted firmware, or incompatible third-party copyleft/proprietary source imports.

## Adding an ARM64 Linux Board Profile

Core `kido-vmm` probing (`CNTFRQ_EL0`, `ID_AA64*_EL1`, GICv2/GICv3, IPA width, and Linux sysfs CPU topology) is hardware-agnostic. To add first-class launch guidance and board identification for a new ARM64 SBC or workstation:

1. Collect host diagnostics on the board:

```sh
kido-probe --json
cat /proc/device-tree/model 2>/dev/null || cat /sys/devices/virtual/dmi/id/product_name 2>/dev/null
tr '\0' '\n' < /proc/device-tree/compatible 2>/dev/null || true
```

2. Append a `BoardQuirk` data entry to `BOARD_QUIRKS` in `vmm-linux/src/vma2/boards.rs` with:
   - Stable `id` and human-readable `label`.
   - Case-insensitive `match_tokens` from DeviceTree `compatible`/`model` or DMI `product_name`/`board_name`.
   - `typical_cntfrq_hz`, `expects_hw_pauth`, `pin_policy`, `recommended_vcpus`, and a one-line operator `note`.
3. Add a unit test in `vmm-linux/src/vma2/boards.rs` verifying your board fingerprint matches cleanly.
4. Run verification before opening a PR:

```sh
cd vmm-linux
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Include your `kido-probe --json` output (redacting any local paths or private network addresses) in your issue or pull request description.
