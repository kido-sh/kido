# macOS VMs on ARM64 Linux (KVM) and Seamless Mode

This guide covers building `kido-vmm`, `kido-ipsw`, `kido-vk-worker`, `kido-seamless`, `kido-seamless-agent`, and the macOS guest VirtIO drivers (`KidoVirtioDrivers.auxkc` and `KidoVirtioMetal.bundle`) from source to boot an ARM64 macOS 27 VM on Linux KVM (`vma2`, Apple's ARM64 virtual-machine target in UniversalMac `.ipsw` installers) and float macOS windows directly on a Linux Wayland desktop with Seamless Mode.

> Cold boot on Linux KVM and Seamless Mode are open source under Apache-2.0; snapshot/fork and multi-VM orchestration are not part of this repository. Non-Apple ARM64 hardware support is open-source interoperability research: you supply your own official Apple UniversalMac `.ipsw` and are responsible for Apple macOS SLA compliance. See [POLICY.md](../POLICY.md).

## Supported ARM64 Linux Hosts

| Platform | SoC / CPU | Counter (`CNTFRQ`) | Hardware PAuth | Recommended vCPUs / Pinning | Notes |
| --- | --- | --- | --- | --- | --- |
| Orange Pi 6 Plus | CIX P1 CD8180 (8P+4E) | 1 GHz (auto-scaled to 24 MHz) | Yes (ARMv9) | `--cpus 7 --pin-cpus auto` | Reserves CPU 0 and the 4 E-cores for Linux host IRQs, Wayland, and `kido-vk-worker` (Mali-G720 Vulkan) |
| Radxa Orion O6 | CIX P1 CD8180 (8P+4E) | 1 GHz (auto-scaled to 24 MHz) | Yes (ARMv9) | `--cpus 7 --pin-cpus auto` | Same CIX P1 topology and Mali-G720 Vulkan stack |
| Apple Silicon Linux | Apple M1/M2 series (Asahi Linux KVM) | 24 MHz (native) | Yes (ARMv8.5+) | `--pin-cpus auto` | 16 KiB host pages, native 24 MHz counter (no timebase scaling), Honeykrisp Vulkan |
| Raspberry Pi 5 / CM5 | Broadcom BCM2712 (4x Cortex-A76) | 54 MHz (auto-scaled to 24 MHz) | No (ARMv8.2) | `--cpus 3` (desktop) or `--cpus 4` (headless) | Needs `--vma2-el1-shim` (Section 2D); use an 8 GB (`--memory 4096`) or 16 GB (`--memory 6144`) board; Mesa V3DV Vulkan |

To add a new ARM64 board profile, see [CONTRIBUTING.md](../CONTRIBUTING.md) and `vmm-linux/src/vma2/boards.rs`.

## 1. Host Prerequisites

Load the `udmabuf` and `vhost_vsock` kernel modules, verify KVM initialized in EL2/Hyp mode, and confirm your Vulkan 1.3 driver (such as Mali-G720 `libmali`, Mesa Honeykrisp, Turnip, or V3DV) is visible:

```sh
sudo modprobe -a udmabuf vhost_vsock
dmesg | grep -i kvm
ls -l /dev/kvm /dev/udmabuf /dev/vhost-vsock /dev/dri/renderD*
vulkaninfo --summary | head -n 30
```

For zero-copy GPU shared memory (`tier=dmabuf`) with a 512 MiB GPU SHM budget, raise the `udmabuf` limits (these sysfs writes reset on reboot; to persist both module loading and limits across reboots, write `udmabuf` and `vhost_vsock` to `/etc/modules-load.d/kido.conf` and `options udmabuf size_limit_mb=1024 list_limit=65536` to `/etc/modprobe.d/kido-udmabuf.conf`):

```sh
echo 1024 | sudo tee /sys/module/udmabuf/parameters/size_limit_mb
echo 65536 | sudo tee /sys/module/udmabuf/parameters/list_limit
```

Grant your desktop user direct access to KVM, DRI render nodes, `udmabuf`, and `vhost-vsock` so `kido-vmm` and `kido-seamless` can both run as your normal Wayland user without `sudo` or `SO_PEERCRED` UID mismatches:

```sh
sudo usermod -aG kvm,render,video "$USER"
printf 'KERNEL=="udmabuf", GROUP="kvm", MODE="0660"\nKERNEL=="vhost-vsock", GROUP="kvm", MODE="0660"\n' \
  | sudo tee /etc/udev/rules.d/99-kido-kvm.rules
sudo udevadm control --reload-rules && sudo udevadm trigger /dev/udmabuf /dev/vhost-vsock
```

Log out and back in for the new group memberships to take effect.

Install host build dependencies on Ubuntu/Debian (plus Rust 1.80+ via `rustup` if `cargo` is not installed):

```sh
sudo apt-get update && sudo apt-get install -y \
  build-essential git curl pkg-config libvulkan-dev vulkan-tools libgbm1
```

On Fedora, install `gcc make git curl pkgconf-pkg-config vulkan-loader-devel vulkan-tools mesa-libgbm`; on Arch, install `base-devel git curl pkgconf vulkan-headers vulkan-icd-loader vulkan-tools mesa`. On non-PAuth ARMv8.2 hosts (Raspberry Pi 5), also install `clang lld llvm python3` for the EL1 shim build.

## 2. Clone and Build from Source

```sh
git clone https://github.com/kido-sh/kido.git
cd kido
```

**Run all Linux host commands below from the repository root (`kido/`).**

### A. Build `kido-vmm` and `kido-ipsw` (Rust)

```sh
cargo build --release --manifest-path vmm-linux/Cargo.toml --bin kido-vmm --bin kido-ipsw
```

Outputs: `./vmm-linux/target/release/kido-vmm` and `./vmm-linux/target/release/kido-ipsw`.

To cross-compile static ARM64 Linux binaries from another machine (uses `vmm-linux/.cargo/config.toml` self-contained `rust-lld`; outputs under `./vmm-linux/target/aarch64-unknown-linux-musl/release/`):

```sh
rustup target add aarch64-unknown-linux-musl
(cd vmm-linux && cargo build --release --target aarch64-unknown-linux-musl --bin kido-vmm --bin kido-ipsw)
```

### B. Build `kido-vk-worker` with `air2` Shader Translation (C + Rust)

macOS Metal shaders use Apple AIR bitcode, which `kido-vk-worker` translates to Vulkan 1.3 SPIR-V through the standalone Apache-2.0 [`kido-sh/air2`](https://github.com/kido-sh/air2) library. Build only `air2-capi` with `--no-default-features` for a pure-Rust static library with no LLVM dependency, then link `kido-vk-worker`:

```sh
git clone https://github.com/kido-sh/air2.git ../air2
cargo build --release --manifest-path ../air2/Cargo.toml -p air2-capi --no-default-features
make -C vmm-linux/vk-worker ENABLE_AIR2=1 AIR2_DIR="$(cd ../air2 && pwd)"
```

Output: `./vmm-linux/vk-worker/kido-vk-worker`.

### C. Build `kido-seamless` Wayland Client (Rust, glibc)

`vmm-linux/seamless` is a standalone Cargo workspace. Because `kido-seamless` opens `libgbm.so.1` dynamically at runtime for zero-copy `AR24` DMA-BUF Wayland surfaces, build it with the host Linux glibc toolchain (not musl):

```sh
cargo build --release --manifest-path vmm-linux/seamless/Cargo.toml
```

Output: `./vmm-linux/seamless/target/release/kido-seamless`.

### D. Optional: Build the ARMv8.2 EL1 Shim (Raspberry Pi 5 / Non-PAuth Hosts Only)

ARMv9 and ARMv8.5+ hosts with hardware Pointer Authentication (CIX P1, Apple Silicon) skip this section. On non-PAuth ARMv8.2 hosts, build the clean-room EL1 shim matching your IPSW build (for example `vma2-26c91` for macOS 27.3.1 `26C91`, or `vma2-26b131` for macOS 27.2.1 `26B131`):

```sh
make -C vmm-linux/vma2-xlate/el1_shim vma2-26c91
```

Output: `./vmm-linux/vma2-xlate/el1_shim/build/vma2_26c91.kshim`.

### E. Optional: Build `kido-probe` Host Diagnostics Tool (C)

```sh
make -C vmm-linux/kido-probe
```

Output: `./vmm-linux/kido-probe/kido-probe`.

## 3. Prepare the Boot Bundle, Root Disk, and Guest Drivers

### A. Build the Boot Bundle with `kido-ipsw`

`kido-ipsw` inspects and extracts a UniversalMac `.ipsw` directly from a local file or an official Apple HTTPS URL using HTTP Range requests:

```sh
# Inspect the IPSW and confirm its vma2 build version and assets
./vmm-linux/target/release/kido-ipsw inspect /path/to/UniversalMac_Restore.ipsw

# Extract the boot bundle (pass --unpack-raw so kernelcache.raw is emitted for AuxKC linking)
./vmm-linux/target/release/kido-ipsw init /path/to/UniversalMac_Restore.ipsw \
  --out ./macos-bundle \
  --unpack-raw

# Verify the extracted kernelcache resolves cleanly for KVM bringup
./vmm-linux/target/release/kido-ipsw verify-kc ./macos-bundle/kernelcache.release.vma2
```

`kido-ipsw init --unpack-raw` writes `BuildManifest.plist`, `bundle.json`, `kernelcache.release.vma2`, `kernelcache.raw`, `DeviceTree.vma2macosap.im4p`, `DeviceTree.raw`, `static.trustcache.raw`, and one top-level StaticTrustCache file under its original IPSW basename (reported by `kido-ipsw inspect`). Passing `--extract-os` additionally writes `os-apfs.raw`, and `--extract-cryptex` (or `kido-ipsw stage-cryptex`) stages sealed Cryptex1 `authapfs` assets under `./macos-bundle/cryptex1/current/`. Keep any additional TrustCaches outside `./macos-bundle/` and pass each one with its own `--trustcache` flag.

### B. Prepare a Writable macOS APFS Root Disk (`macos-root.img`)

`os-apfs.raw` (from `--extract-os`) is only the sealed, read-only APFS System volume image (`NXSB`). It does not boot on its own: macOS requires a GPT disk containing a paired APFS Volume Group (`System`, writable `Data`, `Preboot`, and `VM`) plus an `Apple_APFS_ISC` container.

Prepare a raw GPT macOS ARM64 VM disk image matching your IPSW build version before booting, for example by installing the same UniversalMac `.ipsw` into an Apple Virtualization.framework VM (such as UTM's Apple Virtualization backend) on an Apple Silicon Mac:

1. Complete macOS Setup Assistant inside that VM so a local user account exists.
2. Enable **System Settings -> General -> Sharing -> Remote Login** so SSH is reachable immediately on Linux KVM (even on a headless boot).
3. Shut the VM down cleanly and copy the raw disk image (`Disk.img`) to your Linux host using a sparse-aware transfer (`rsync --sparse`) so empty blocks are not inflated to full disk size.
4. Check the GPT partition layout on Linux before choosing `rd=` in `--boot-args`:

```sh
fdisk -l /path/to/macos-root.img
```

Set `--boot-args` to the partition holding the `Apple_APFS` system container (`rd=disk0s1` if `Apple_APFS` is partition 1, or `rd=disk0s2` if `Apple_APFS_ISC` is partition 1 as Virtualization.framework installers typically create).

### C. Build and Install Guest VirtIO GPU/Display Drivers (`KidoVirtioDrivers.auxkc` and `KidoVirtioMetal.bundle`)

- **Headless boot (no AuxKC required):** macOS 27's built-in `AppleVirtIOBlock`, `AppleVirtIONetwork` (`en0` DHCP), `AppleVirtIOEntropy`, `AppleVirtIOSound`, and `AppleVirtIOVSock` drivers work with no `--vma2-auxkc` and no `--gpu` (skip straight to Section 4A).
- **Graphical / Vulkan GPU / Seamless Mode boot (`--vma2-auxkc` required):** Stock macOS's `AppleParavirtGPU` uses Apple's AVP protocol rather than Kido's `VirtioMetal` PCI interface (`1af4:1090`), so `kido-vmm` detaches `/arm-io/gfx` and exposes `/arm-io/disp0` only when `--vma2-auxkc` is provided. Graphics scanout (`--web-display` / `--kms-display`), Vulkan GPU acceleration, Seamless Mode, persistent CHRP-v2 NVRAM writes (`--vma2-nvram`), and VirtIO keyboard HID matching use the open-source `KidoVirtioDrivers.auxkc` kext and `KidoVirtioMetal.bundle` plugin from [`kido-sh/darwin`](https://github.com/kido-sh/darwin).
- **SIP behavior:** Passing `--vma2-sip 0x0` keeps System Integrity Protection enabled (`csrutil status: enabled.`). Boot-linked AuxKCs passed via `--vma2-auxkc` load under `--vma2-sip 0x0`. If you omit `--vma2-sip` while using `--vma2-full-os`, `kido-vmm` defaults `csr-active-config` to `0x6f` for development use.

Build `KidoVirtioDrivers.auxkc` and `KidoVirtioMetal.bundle` on macOS (either on an Apple Silicon Mac or inside a headless macOS VM, with Xcode Command Line Tools, `cmake`, and `python3` installed), using the `kernelcache.raw` produced in Section 3A:

```sh
git clone https://github.com/kido-sh/darwin.git
cd darwin

# 1. Build kc-builder and link KidoVirtioDrivers.auxkc against your IPSW's kernelcache.raw
make -C darwin/src/Kernel/Extensions/VirtioMetal/auxkc auxkc \
  BOOT_KC=/path/to/macos-bundle/kernelcache.raw
# Output: ./darwin/src/Kernel/Extensions/VirtioMetal/auxkc/build/KidoVirtioDrivers.auxkc

# 2. Build universal arm64+arm64e KidoVirtioMetal.bundle and its TrustCache v2
#    (use --arm64e-mode shim instead of native for non-PAuth ARMv8.2 hosts like Raspberry Pi 5)
python3 darwin/src/Plugins/KidoVirtioMetal/packaging/build_bundle.py \
  --out ./kido-guest-drivers \
  --arm64e-mode native
# Outputs:
#   ./kido-guest-drivers/KidoVirtioMetal.bundle
#   ./kido-guest-drivers/KidoVirtioMetal.trustcache.raw
```

Install the built artifacts before graphical boot:

1. Copy `KidoVirtioDrivers.auxkc` and `KidoVirtioMetal.trustcache.raw` to `./kido-guest-drivers/` on your ARM64 Linux host (outside `./macos-bundle/`).
2. Install `KidoVirtioMetal.bundle` inside the macOS guest disk at `/Library/GPUBundles/KidoVirtioMetal.bundle` (either inside your Mac setup VM before exporting `macos-root.img`, or over SSH after a Section 4A headless boot):

```sh
# From your host, copy the bundle into the guest (or copy directly inside your setup VM)
scp -r -P 2222 ./kido-guest-drivers/KidoVirtioMetal.bundle user@127.0.0.1:~/

# Inside macOS:
sudo mkdir -p /Library/GPUBundles
sudo rm -rf /Library/GPUBundles/KidoVirtioMetal.bundle
sudo cp -R ~/KidoVirtioMetal.bundle /Library/GPUBundles/
```

## 4. Boot macOS 27 on ARM64 Linux KVM

The examples below run from the `kido/` repository root on Orange Pi 6 Plus / Radxa Orion O6 (`--cpus 7 --pin-cpus auto`). Adjust `--cpus`, `--memory`, `--boot-args`, and `--vma2-el1-shim` for your host and disk layout. Prefix `kido-vmm` with `sudo` only if you skipped the non-root udev/group setup in Section 1.

Resolve the extracted StaticTrustCache path once before launching:

```sh
TRUSTCACHE="$(find ./macos-bundle -maxdepth 1 -name '*.trustcache' | head -n 1)"
test -f "$TRUSTCACHE" || { echo "missing StaticTrustCache in ./macos-bundle" >&2; exit 1; }
```

### A. Minimal Headless Boot (Serial Console + SSH)

Boots with macOS's built-in VirtIO block and network drivers, PL011 serial output (`--vma2-verbose` appends `serial=3 -v`), and SSH forwarded to `127.0.0.1:2222`:

```sh
./vmm-linux/target/release/kido-vmm \
  --apple-vma2 \
  --vma2-full-os \
  --vma2-sip 0x0 \
  --vma2-verbose \
  --kernel ./macos-bundle/kernelcache.release.vma2 \
  --devicetree ./macos-bundle/DeviceTree.vma2macosap.im4p \
  --trustcache "$TRUSTCACHE" \
  --vma2-nvram ./macos-bundle/nvram.bin \
  --boot-args "rd=disk0s1" \
  --disk /path/to/macos-root.img \
  --cpus 7 \
  --pin-cpus auto \
  --memory 6144 \
  --forward tcp:127.0.0.1:2222:22
```

### B. Graphical Boot (Vulkan GPU, Web Display, and Seamless Mode)

`--web-display` (and `--kms-display`) require `--gpu`, and `--seamless-sock` requires `--gpu`, `--gpu-mode graphics`, and an active display path. Pass both the IPSW StaticTrustCache and `KidoVirtioMetal.trustcache.raw` (`kido-vmm` merges repeated `--trustcache` flags automatically):

```sh
./vmm-linux/target/release/kido-vmm \
  --apple-vma2 \
  --vma2-full-os \
  --vma2-sip 0x0 \
  --kernel ./macos-bundle/kernelcache.release.vma2 \
  --devicetree ./macos-bundle/DeviceTree.vma2macosap.im4p \
  --trustcache "$TRUSTCACHE" \
  --trustcache ./kido-guest-drivers/KidoVirtioMetal.trustcache.raw \
  --vma2-auxkc ./kido-guest-drivers/KidoVirtioDrivers.auxkc \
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

- Open `http://127.0.0.1:8090/` in a browser for the macOS desktop framebuffer and mouse/keyboard input, or replace `--web-display ...` with `--kms-display /dev/dri/card0` for direct monitor scanout.
- `--vma2-nvram ./macos-bundle/nvram.bin` initializes a fresh 64 KiB CHRP-v2 NVRAM file automatically on first boot if it does not exist yet.
- On Raspberry Pi 5 (non-PAuth ARMv8.2), add `--vma2-el1-shim ./vmm-linux/vma2-xlate/el1_shim/build/vma2_26c91.kshim`, use `--arm64e-mode shim` when building `KidoVirtioMetal.bundle`, and set `--cpus 3` (or `--cpus 4`) and `--memory 4096` (on 8 GB boards).

## 5. Run Seamless Mode on Linux Wayland

VMM-native Seamless Mode crops individual macOS windows directly from `kido-vk-worker`'s latest presented display scanout into transparent, anti-aliased rounded-corner `AR24` linear DMA-BUF Wayland surfaces without using `ScreenCaptureKit`.

1. Copy `seamless-agent/` into the macOS guest from the Linux host repo root (with Remote Login enabled in macOS, or clone the repo directly inside macOS):

```sh
scp -r -P 2222 ./seamless-agent user@127.0.0.1:~/
```

2. Build `kido-seamless-agent` inside macOS (requires Xcode Command Line Tools via `xcode-select --install`, Swift 5.9+):

```sh
(cd ~/seamless-agent && swift build -c release)
# Binary: ~/seamless-agent/.build/release/kido-seamless-agent
```

3. Start `kido-seamless-agent` from a **GUI Terminal inside the logged-in macOS desktop (Aqua session)**, not from a bare SSH shell, so it can connect to `WindowServer` via `NSApplication` and `CGWindowListCopyWindowInfo`:

```sh
~/seamless-agent/.build/release/kido-seamless-agent --mode vmm-native -v
```

By default, `kido-seamless-agent` listens on `AF_VSOCK` port `5336` (matching `--agent-vsock 3:5336` when `kido-vmm` uses `--vsock-cid 3`). Screen Recording permission is not required in `--mode vmm-native`, and Accessibility permission is not required for display cropping or mouse/keyboard input when `--vmm-input-ws` is enabled. Granting Accessibility permission to Terminal (or `kido-seamless-agent`) is optional and enables automatic non-overlapping window tiling and richer window titles; without it, keep macOS windows non-overlapping on the guest display.

4. Start `kido-seamless` from a terminal inside your Linux Wayland session (run from the repo root as the same user running `kido-vmm`, because `kido-vk-worker` enforces same-UID `SO_PEERCRED` on `--seamless-sock`):

```sh
./vmm-linux/seamless/target/release/kido-seamless \
  --seamless-sock /tmp/kido-seamless.sock \
  --agent-vsock 3:5336 \
  --vmm-native \
  --vmm-input-ws 127.0.0.1:8090
```

`--vmm-input-ws` connects to `kido-vmm`'s loopback `--web-display` WebSocket in input-only mode so clicks, typing, scrolling, and edge resizing route directly through hardware VirtIO-Input. If you launched `kido-vmm` with `sudo`, prefix the command above with `sudo env XDG_RUNTIME_DIR="/run/user/$(id -u)" WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-0}"`.

macOS windows (Finder, Calculator, Terminal, System Settings, Safari) now appear as native Wayland `xdg_toplevel` windows alongside your Linux applications with local compositor dragging, edge resizing, and hardware VirtIO-Input routing.

## 6. Known Limitations and Trade-Offs

- **Integrated SBC GPU quirks:** Small ARM64 SBCs with integrated or mobile GPUs (such as Mali-G720 `libmali` and Raspberry Pi V3D) have real driver limitations around DMA-BUF modifiers and formats, shared memory bandwidth, and occasional Vulkan edge cases compared to discrete GPUs. Expect driver-specific behavior to keep evolving as we iterate across host Vulkan stacks.
- **Seamless Mode trade-offs:** There are several ways to build seamless macOS windows, such as guest-side per-window capture versus our current VMM-native scanout cropping over DMA-BUF. VMM-native avoids guest capture overhead, with the trade-off that macOS windows must stay non-overlapping on the virtual guest scanout to crop cleanly, and we are continuing to explore complementary approaches.

## 7. Verify the guest

Once macOS reaches the desktop (or SSH is up in headless mode), connect via `ssh -p 2222 user@127.0.0.1` or open Terminal inside macOS:

```sh
sw_vers
csrutil status
sysctl hw.model hw.ncpu hw.memsize
system_profiler SPDisplaysDataType
```

With `--vma2-sip 0x0`, `csrutil status` reports `enabled.`, `hw.model` reports `VirtualMac2,1`, and `SPDisplaysDataType` reports `Metal: Supported` when booted with `--gpu` and `--vma2-auxkc`.

## 8. Diagnostics

Before opening an issue for a new ARM64 Linux board, collect host diagnostics from the repo root (build `kido-probe` with `make -C vmm-linux/kido-probe` if you skipped Section 2E, and redact any local paths or private addresses):

```sh
./vmm-linux/target/release/kido-vmm --capabilities --json
./vmm-linux/kido-probe/kido-probe --json
```
