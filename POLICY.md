# Project Policy and Scope

## Open-Source Scope

This repository is licensed under the Apache License 2.0 (see [LICENSE](LICENSE)) and provides:

- Standalone single-node `kido-vmm` virtual machine execution on ARM64 Linux KVM, x86_64 Linux KVM, and Apple Silicon macOS Hypervisor.framework.
- Open-source `KidoDarwin` container tooling (`kido` CLI, OCI image build/push/pull, `kl` package manager).
- Single-node ARM64 `vma2` cold-boot support and pure-Rust `kido-ipsw` bundle tooling for interoperability research.
- VMM-native Seamless Mode Wayland window integration (`kido-seamless`, `kido-seamless-agent`, and `kido-vk-worker --seamless-sock`).

Live GPU snapshot/fork for macOS guests, multi-VM fleet orchestration, and managed cloud control planes are proprietary and out of scope for this repository. On `--apple-vma2`, this build intentionally supports cold single-node boot only.

## Non-Apple Hardware Interoperability Research

Support for booting macOS `vma2` guests on non-Apple ARM64 Linux boards (such as CIX P1, Raspberry Pi 5, and other ARM64 SBCs) is strictly free, open-source interoperability research with zero commercial monetization:

- No paid builds, paid support, prebuilt macOS disk images, or commercial hosting are offered for macOS on non-Apple hardware.
- This repository ships zero Apple binary blobs, firmware images, encryption keys, or macOS installer payloads.
- Users supply their own macOS UniversalMac `.ipsw` directly from Apple's official distribution endpoints and are solely responsible for complying with the Apple macOS Software License Agreement (SLA) and applicable local laws.
- `kido-vmm` boots a user-supplied macOS `vma2` kernelcache using VM-platform firmware conventions. `--vma2-sip` controls the `csr-active-config` bitmask (`0x0` keeps SIP enabled in `csr-active-config`, while `--vma2-full-os` defaults to `0x6f` unless `--vma2-sip 0x0` is passed). In-memory kernelcache compatibility hooks are applied at boot for non-Apple KVM hosts (for example 24 MHz timer counter scaling on 1 GHz / 54 MHz SoCs, VirtIO full-OS bringup, and optional ARMv8.2 non-PAuth ISA translation via `--vma2-el1-shim`).
