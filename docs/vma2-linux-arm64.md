# Single-Node macOS on ARM64 Linux KVM and Seamless Mode Guide

This guide covers building `kido-vmm`, `kido-ipsw`, `kido-vk-worker`, `kido-seamless`, and `kido-seamless-agent` from source to cold-boot a single GPU-accelerated ARM64 macOS 27 VM on Linux KVM and float macOS windows directly on a Linux Wayland desktop with VMM-native Seamless Mode.

> **Scope and Legal Notice:** Single-node cold boot and Seamless Mode windows are open source under Apache-2.0. Live GPU snapshot/fork and multi-VM orchestration are proprietary and out of scope (`--apple-vma2` supports cold single-node boot only in this build). Non-Apple ARM64 hardware support is strictly free open-source interoperability research; users supply their own official macOS UniversalMac `.ipsw` and are responsible for Apple macOS SLA compliance. See [POLICY.md](../POLICY.md).

## Supported ARM64 Linux Hosts

| Platform | SoC / CPU | Counter (`CNTFRQ`) | Hardware PAuth | Recommended vCPU Pinning | Notes |
| --- | --- | --- | --- | --- | --- |
| Orange Pi 6 Plus | CIX P1 CD8180 (8P+4E) | 1 GHz (auto-scaled to 24 MHz) | Yes (ARMv9) | `--cpus 7 --pin-cpus auto` | Preserves CPU 0 and E-cores for Linux host IRQs, Wayland compositor, and `kido-vk-worker` |
| Radxa Orion O6 | CIX P1 CD8180 (8P+4E) | 1 GHz (auto-scaled to 24 MHz) | Yes (ARMv9) | `--cpus 7 --pin-cpus auto` | Same CIX P1 heterogeneous core topology and Mali-G720 Vulkan stack |
| Apple Silicon Linux | Asahi Linux KVM | 24 MHz (native) | Yes (ARMv8.6) | `--pin-cpus auto` | 16 KiB host pages, native 24 MHz counter, no timebase scaling required |
| Raspberry Pi 5 / CM5 | Broadcom BCM2712 (4x A76) | 54 MHz (auto-scaled to 24 MHz) | No (ARMv8.2) | `--cpus 4` | Build clean-room EL1 shim from `vmm-linux/vma2-xlate/el1_shim` and pass `--vma2-el1-shim` |

To add a new ARM64 SBC profile, see [CONTRIBUTING.md](../CONTRIBUTING.md) and `vmm-linux/src/vma2/boards.rs`.

## 1. Prerequisites on the ARM64 Linux Host

Ensure `/dev/kvm`, `/dev/udmabuf`, `/dev/vhost-vsock` (for Seamless Mode), and a Vulkan 1.3 driver (for example Mali-G720 `libmali`, Mesa Turnip/V3DV/Honeykrisp) are available:

```sh
ls -l /dev/kvm /dev/udmabuf /dev/vhost-vsock
vulkaninfo --summary | head -n 30
```

For zero-copy GPU shared memory (`tier=dmabuf`) on Linux hosts with 512 MiB GPU SHM, raise the `udmabuf` module caps:

```sh
echo 1024 | sudo tee /sys/module/udmabuf/parameters/size_limit_mb
echo 65536 | sudo tee /sys/module/udmabuf/parameters/list_limit
```

## 2. Build from Source

### A. Build `kido-vmm` and `kido-ipsw` (Rust)

```sh
cd vmm-linux
cargo build --release --bin kido-vmm --bin kido-ipsw
```

To cross-compile static ARM64 Linux binaries from another machine:

```sh
cd vmm-linux
cargo build --release --target aarch64-unknown-linux-musl --bin kido-vmm --bin kido-ipsw
```

### B. Build `kido-vk-worker` with `air2` Shader Translation (C + Rust)

macOS Metal shaders use Apple AIR bitcode, which `kido-vk-worker` translates to Vulkan 1.3 SPIR-V through the standalone Apache-2.0 [`kido-sh/air2`](https://github.com/kido-sh/air2) library:

```sh
# Clone and build pure-Rust air2 alongside this checkout (sibling ../air2)
git clone https://github.com/kido-sh/air2.git ../air2
(cd ../air2 && cargo build --release --no-default-features)

# Build kido-vk-worker linked against libair2.a (includes Seamless Mode DMA-BUF matte support)
make -C vmm-linux/vk-worker ENABLE_AIR2=1
```

### C. Build `kido-seamless` Wayland Host Client (Rust, glibc)

`kido-seamless` opens `libgbm.so.1` dynamically for zero-copy `AR24` DMA-BUF Wayland surfaces, so build it with the native Linux glibc toolchain on the host (or `aarch64-unknown-linux-gnu`):

```sh
cargo build --release --manifest-path vmm-linux/seamless/Cargo.toml
```

### D. Optional: Build the ARMv8.2 EL1 Shim (Raspberry Pi 5 / Non-PAuth Hosts Only)

ARMv9 / ARMv8.6 hosts with hardware Pointer Authentication (Orange Pi 6 Plus, Radxa Orion O6, Apple Silicon Asahi Linux) do not need this step. On non-PAuth ARMv8.2 hosts (such as Raspberry Pi 5), build the clean-room EL1 shim from source:

```sh
make -C vmm-linux/vma2-xlate/el1_shim vma2-26c91
# Output: vmm-linux/vma2-xlate/el1_shim/build/vma2_26c91.kshim
```

## 3. Build a Boot Bundle from Your Own Official IPSW

`kido-ipsw` inspects and extracts a UniversalMac `.ipsw` directly from a local file or an official Apple CDN URL with zero Mac required:

```sh
# Inspect an official Apple UniversalMac IPSW
./vmm-linux/target/release/kido-ipsw inspect /path/to/UniversalMac_Restore.ipsw

# Build a cold-boot bundle (kernelcache, DeviceTree, TrustCache, and optional OS/Cryptex extract)
./vmm-linux/target/release/kido-ipsw init /path/to/UniversalMac_Restore.ipsw \
  --out ./macos-bundle \
  --extract-os \
  --extract-cryptex
```

`kido-ipsw init` writes `bundle.json`, `kernelcache.release.vma2`, `DeviceTree.vma2macosap.im4p`, the IPSW's original-basename TrustCache file (for example `<id>.dmg.aea.trustcache`, whose exact basename is reported by `kido-ipsw inspect`), and (with `--extract-os`) the raw APFS OS volume image `os-apfs.raw`. An installed writable macOS APFS root disk image (plus an optional VirtIO guest driver AuxKC passed via `--vma2-auxkc` when booting with paravirtualized VirtIO GPU/input/audio drivers) is prepared separately before cold boot.

Verify the kernelcache before booting:

```sh
./vmm-linux/target/release/kido-ipsw verify-kc ./macos-bundle/kernelcache.release.vma2
```

## 4. Cold-Boot Single-Node macOS 27 on Orange Pi 6 Plus (CIX P1)

`kido-vmm` boots your user-supplied macOS `vma2` kernelcache with VM-platform firmware conventions and in-memory Linux KVM compatibility bringup (such as 1 GHz to 24 MHz timer counter scaling on CIX P1). Pass `--vma2-sip 0x0` to keep `csr-active-config` set to `0x0` (without it, `--vma2-full-os` defaults `csr-active-config` to `0x6f` for unsigned VirtIO AuxKC development). On heterogeneous big.LITTLE boards such as Orange Pi 6 Plus (8P+4E), always pass `--cpus 7 --pin-cpus auto` so CPU 0 and the E-cores stay reserved for Linux host IRQs, Wayland compositing, and `kido-vk-worker`:

```sh
sudo ./vmm-linux/target/release/kido-vmm \
  --apple-vma2 \
  --vma2-full-os \
  --vma2-sip 0x0 \
  --kernel ./macos-bundle/kernelcache.release.vma2 \
  --devicetree ./macos-bundle/DeviceTree.vma2macosap.im4p \
  --trustcache ./macos-bundle/<trustcache-basename> \
  --vma2-auxkc /path/to/KidoVirtioDrivers.auxkc \
  --vma2-nvram ./macos-bundle/nvram.bin \
  --boot-args "rd=disk0s1" \
  --disk /path/to/macos-root.img \
  --cpus 7 \
  --pin-cpus auto \
  --memory 6144 \
  --gpu \
  --gpu-worker ./vmm-linux/vk-worker/kido-vk-worker \
  --gpu-memory 512 \
  --gpu-bar-size 1G \
  --gpu-mode graphics \
  --seamless-sock /tmp/kido-seamless.sock \
  --vsock-cid 3 \
  --forward tcp:127.0.0.1:2222:22 \
  --web-display 127.0.0.1:8090 \
  --web-display-size 1920x1080 \
  --web-display-token none
```

Notes:

- `--vma2-nvram ./macos-bundle/nvram.bin` automatically initializes a fresh 64 KiB CHRP-v2 NVRAM file on first boot if the file does not exist yet.
- Open `http://127.0.0.1:8090/` in a browser to view the full macOS desktop framebuffer and send mouse/keyboard input, or pass `--kms-display /dev/dri/card0` for direct DRM/KMS monitor scanout.
- On non-PAuth ARMv8.2 hosts (Raspberry Pi 5), add `--vma2-el1-shim vmm-linux/vma2-xlate/el1_shim/build/vma2_26c91.kshim` and `--cpus 4`.
- Snapshot, restore, warm-slot, disk promotion, delta export, and migration flags/commands (`--restore`, `--slot-wait`, `SNAPSHOT*`, `PROMOTE_DISK`, `COW3_EXPORT_DELTA`, `MIGRATE_*`, `RAID1_EPOCH_*`) are rejected on `--apple-vma2` in this build.

## 5. Run Seamless Mode Windows on Linux Wayland

VMM-native Seamless Mode crops individual macOS windows directly from the GPU worker's latest presented display scanout into transparent, anti-aliased rounded-corner `AR24` linear DMA-BUF Wayland surfaces with zero ScreenCaptureKit and zero screen-sharing badge.

1. Build `kido-seamless-agent` inside macOS (Swift 6 / Xcode or Swift toolchain):

```sh
cd seamless-agent
swift build -c release
# Binary: .build/release/kido-seamless-agent
```

2. Start `kido-seamless-agent` inside the macOS guest Aqua session:

```sh
/usr/local/bin/kido-seamless-agent --mode vmm-native -v
```

3. Start `kido-seamless` on the Linux Wayland host (matching the UID of `kido-vk-worker` for `SO_PEERCRED` on `--seamless-sock`; omit `sudo` if your user runs `kido-vmm` directly with `/dev/kvm` and `/dev/vhost-vsock` permissions):

```sh
sudo env XDG_RUNTIME_DIR="/run/user/$(id -u)" WAYLAND_DISPLAY=wayland-0 \
  ./vmm-linux/seamless/target/release/kido-seamless \
  --seamless-sock /tmp/kido-seamless.sock \
  --agent-vsock 3:5336 \
  --vmm-native \
  --vmm-input-ws 127.0.0.1:8090
```

Each macOS window (Finder, Calculator, Terminal, System Settings, Safari) now appears as an independent native Wayland `xdg_toplevel` window alongside your Linux applications with local compositor dragging, edge resizing, and hardware VirtIO-Input keyboard/pointer routing.

## 6. Reproducing GPU and CPU Benchmarks

Once macOS reaches the desktop, connect over SSH (`ssh -p 2222 user@127.0.0.1`) or open Terminal inside macOS to verify the active GPU and CPU configuration:

```sh
sw_vers
csrutil status
sysctl hw.model hw.ncpu hw.memsize
system_profiler SPDisplaysDataType
```

To benchmark CPU or Metal compute throughput (for example with your own Geekbench CLI installation), keep `--cpus 7 --pin-cpus auto` on Orange Pi 6 Plus so Linux host IRQs and `kido-vk-worker` never contend with guest vCPUs on CPU 0.

## 7. Diagnostics

Before opening an issue for a new ARM64 Linux board, collect diagnostics with:

```sh
./vmm-linux/target/release/kido-vmm --capabilities --json
kido-probe --json
```
