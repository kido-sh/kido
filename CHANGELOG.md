# Changelog

## v0.9.0

### Features
- ARM64 Linux KVM single-node macOS boot stack (`vma2`) and pure-Rust `kido-ipsw` bundle builder.
- Seamless Mode for Linux Wayland hosts (`kido-wl-sink` matte compositing, DMA-BUF hook, and macOS guest window agent).
- Outbound TCP/DNS Unix socket networking (`--network unix:PATH` on KVM and HVF, `--net-unix` in `kido-vmm`). Thanks to @lukeed (#2).
- Repeatable Linux KVM host USB passthrough (`--usb VID:PID`, `VID:PID:SERIAL`, `BUS:ADDR`) with xHCI guest exposure and clean-exit driver reattach. Thanks to @zacky1972 (#3).

### Fixes
- Fix half-closed TCP FIN drain in `kido-vmm` (`smoltcp` `State::LastAck` handling). Thanks to @lukeed (#2).
- Fix Rust 1.100 clippy lints in `vmm-linux` and `wl-sink`.

### Docs
- Add ARM64 Linux KVM, Seamless Mode, and USB passthrough usage guides.
