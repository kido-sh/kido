#![allow(unknown_lints, clippy::chunks_exact_to_as_chunks)]
#![cfg_attr(
    not(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64"))),
    allow(dead_code)
)]

mod affinity;
#[cfg_attr(not(all(target_os = "macos", target_arch = "aarch64")), allow(dead_code))]
mod arm64_decode;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
mod boot;
mod cli;
use kido_vmm::capabilities;
use kido_vmm::cpu_topology;
use kido_vmm::power_profile;
mod hardening;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod hvf;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod hvf_qos;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod hvf_sys;
mod irq;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod kvm;
mod kvm_migration;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
mod lzfse;
mod memory;
mod metrics;
mod migration;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
mod mmio;
mod net;
mod notify;
mod pci;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
mod pci_msi;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
mod pl011;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
mod pl031;
mod raid1;
mod seccomp;
mod slot;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
mod snapshot;
mod snapshot_ctl;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
mod usb;
mod virtio;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
mod vmgenid;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
mod vma2;
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
mod web_display;
#[cfg_attr(not(all(target_os = "linux", target_arch = "x86_64")), allow(dead_code))]
mod x86_64;


#[cfg(any(
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64"),
))]
use std::os::unix::io::RawFd;
#[cfg(any(
    all(target_os = "linux", target_arch = "aarch64"),
    all(target_os = "macos", target_arch = "aarch64"),
))]
use std::path::PathBuf;

#[allow(unused_imports)]
pub(crate) use cli::*;
#[allow(unused_imports)]
pub(crate) use snapshot_ctl::*;

#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub(crate) const PCI_SLOT_VIRTIO_SOUND: u8 = 23;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
pub(crate) const PCI_SLOT_XHCI: u8 = 24;
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub(crate) const PCI_SLOT_VIRTIO_INPUT_KBD: u8 = 26;
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub(crate) const PCI_SLOT_VIRTIO_INPUT_TABLET: u8 = 27;
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub(crate) const PCI_SLOT_VIRTIO_INPUT_MOUSE: u8 = 28;
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
pub(crate) const PCI_SLOT_VIRTIO_NPU: u8 = 29;
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
const KVM_SLOT_VIRTIO_NPU: u32 = 128;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const PCI_SLOT_VIRTIO_VSOCK: u8 = 30;
pub(crate) const PCI_SLOT_VIRTIO_RNG: u8 = 31;


#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn run_slot_wait(mut cfg: CliConfig, ctrl_raw_fd: RawFd) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    use std::sync::Arc;

    use crate::boot::{decode_pa_bits, ecam_layout_for_ram, GicVersion};
    use crate::hardening::{
        apply_baseline_process_hardening, apply_early_slot_strict_hardening,
        apply_isolation_hardening,
    };
    use crate::kvm::{setup_control_signalfd, KvmVm};
    use crate::memory::{file_identity_of_file, MemoryMappingOptions, ReservedMemory, RAM_BASE};
    use crate::slot::{format_slot_ready, recv_slot_claim, write_fd_line};
    use crate::snapshot::{current_host_page_size, ParsedSnapshot, ARCH_AARCH64};

    raise_nofile_limit();
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::prctl(libc::PR_SET_NAME, c"kido-vmm-slot".as_ptr(), 0, 0, 0);
    }
    let mut ctrl_fd = Some(take_passed_fd(ctrl_raw_fd));
    apply_early_slot_strict_hardening()
        .map_err(|e| report_startup_err(&mut ctrl_fd, None, e))?;

    let max_ram_bytes = cfg.max_ram_mib * 1024 * 1024;
    let reserved = ReservedMemory::reserve(RAM_BASE, max_ram_bytes).map_err(|e| {
        report_startup_err(
            &mut ctrl_fd,
            None,
            format!("reserve slot VA hole ({} MiB): {e}", cfg.max_ram_mib),
        )
    })?;
    let mut vm = KvmVm::create_empty_slot(cfg.cpus)
        .map_err(|e| report_startup_err(&mut ctrl_fd, None, e))?;
    let gic_str = match vm.gic_version() {
        GicVersion::V3 => "v3",
        GicVersion::V2 => "v2",
    };
    let page_size = current_host_page_size();
    let ready_line = format_slot_ready(
        cfg.cpus,
        gic_str,
        vm.ipa_bits(),
        page_size,
        cfg.max_ram_mib,
    );
    write_fd_line(ctrl_fd.as_ref().unwrap().as_raw_fd(), &ready_line)?;

    // Leave SIGTERM/SIGINT unblocked while idle so an external signal terminates an
    // unclaimed slot immediately instead of queuing a stale shutdown into signalfd.
    let received = match recv_slot_claim(ctrl_fd.as_ref().unwrap().as_raw_fd(), cfg.console_max) {
        Ok(Some(c)) => c,
        Ok(None) => return Ok(()),
        Err(e) => return Err(report_startup_err(&mut ctrl_fd, None, e)),
    };

    let claim = received.claim;
    let (claim_work_dir, claim_parent_ram, eff_isolation) =
        match apply_slot_claim(&mut cfg, claim) {
            Ok(v) => v,
            Err(e) => return Err(report_startup_err(&mut ctrl_fd, None, e)),
        };

    let mut chdir_done = claim_work_dir.is_none();
    let setup = (|| -> Result<_, String> {
        let sig_fd = setup_control_signalfd()?;
        if let Some(ref work_dir) = claim_work_dir {
            std::env::set_current_dir(work_dir)
                .map_err(|e| format!("chdir '{}': {e}", work_dir.display()))?;
            chdir_done = true;
        }
        unsafe {
            libc::prctl(libc::PR_SET_NAME, c"kido-vmm".as_ptr(), 0, 0, 0);
        }
        if eff_isolation.is_hardened() {
            apply_isolation_hardening(eff_isolation, cfg.core_sched_share_pid)?;
        } else {
            apply_baseline_process_hardening()?;
        }

        let parsed = ParsedSnapshot::load_from_fds(received.state_file, received.hotset_file)?;
        if parsed.state.meta.arch_id != ARCH_AARCH64 {
            return Err(format!(
                "snapshot arch {} is not Linux KVM ARM64 ({ARCH_AARCH64})",
                parsed.state.meta.arch_id
            ));
        }
        if parsed.state.meta.host_page_size != page_size {
            return Err(format!(
                "snapshot host page size {} does not match current host page size {page_size}",
                parsed.state.meta.host_page_size
            ));
        }
        if parsed.state.meta.num_cpus as usize != cfg.cpus {
            return Err(format!(
                "slot has {} vCPUs, snapshot requires {}",
                cfg.cpus, parsed.state.meta.num_cpus
            ));
        }
        if parsed.state.meta.gic_version != vm.gic_version() {
            return Err(format!(
                "slot GIC {:?} does not match snapshot {:?}",
                vm.gic_version(),
                parsed.state.meta.gic_version
            ));
        }
        if parsed.state.meta.ipa_bits > vm.ipa_bits() {
            return Err(format!(
                "snapshot requires {}-bit IPA, slot has {}-bit IPA",
                parsed.state.meta.ipa_bits,
                vm.ipa_bits()
            ));
        }

        let ram_size = usize::try_from(parsed.state.meta.ram_size)
            .map_err(|_| "snapshot RAM size overflows usize".to_string())?;
        let ram_meta = received
            .ram_file
            .metadata()
            .map_err(|e| format!("stat claimed ram_fd: {e}"))?;
        if !ram_meta.is_file() || ram_meta.len() != ram_size as u64 {
            return Err(format!(
                "claimed ram_fd invalid length {} (expected {ram_size})",
                ram_meta.len()
            ));
        }

        let parent_ram = claim_parent_ram
            .clone()
            .map(|p| (p, file_identity_of_file(&received.ram_file)));
        let map_opts =
            MemoryMappingOptions::fork_restore(cfg.hugepages, eff_isolation).with_thp(cfg.thp);
        let mem = Arc::new(reserved.map_private_fixed(
            received.ram_file.as_raw_fd(),
            ram_size,
            map_opts,
        )?);
        if let Some(ref p) = claim_parent_ram {
            if !map_opts.isolation.is_hardened() {
                let _ = mem.apply_ram_weave_for_ram_path(p, map_opts)?;
            } else if !map_opts.isolation.forces_anonymous_ram() {
                if let Some(snap_dir) = p.parent() {
                    let _ = mem.apply_ram_weave_for_ram_path_in_root(p, snap_dir, map_opts)?;
                }
            }
        }
        drop(received.ram_file);


        vm.finalize_slot_vgic(parsed.vgic_its.is_some())?;
        vm.attach_memory(Arc::clone(&mem))?;

        let pa_bits = decode_pa_bits(vm.id_aa64mmfr0_el1()).min(vm.ipa_bits());
        let ecam = ecam_layout_for_ram(pa_bits, mem.end())?;
        if ecam.base != parsed.state.meta.ecam_base || ecam.size != parsed.state.meta.ecam_size {
            return Err(format!(
                "snapshot ECAM {:#x}+{:#x} does not match host ECAM {:#x}+{:#x}",
                parsed.state.meta.ecam_base, parsed.state.meta.ecam_size, ecam.base, ecam.size
            ));
        }
        Ok((sig_fd, mem, ecam, pa_bits, parsed, parent_ram))
    })();

    let (sig_fd, mem, ecam, pa_bits, parsed, parent_ram) = match setup {
        Ok(v) => v,
        Err(e) => {
            let state_path = if chdir_done {
                cfg.state_file.as_deref()
            } else {
                None
            };
            return Err(report_startup_err(&mut ctrl_fd, state_path, e));
        }
    };

    // One-shot invariant: process ALWAYS exits after running one claimed VM; never recycled.
    run_prepared_vm(
        cfg,
        None,
        None,
        None,
        sig_fd,
        mem,
        vm,
        ecam,
        pa_bits,
        Some(parsed),
        parent_ram,
        None,
        None,
        ctrl_fd,
        "CLAIMED ok\n",
    )
}


#[cfg(target_arch = "aarch64")]
fn resolve_restore_macs(
    parsed_snap: Option<&crate::snapshot::ParsedSnapshot>,
    cfg_mac: [u8; 6],
    mac_explicit: bool,
) -> Result<([u8; 6], [u8; 6]), String> {
    // Keep frozen guest MAC for initial NetEngine RX delivery (NetEngine auto-learns any
    // subsequent guest TX MAC). Advertise explicit --mac (always passed by kido-d) or derive
    // a unique locally-administered MAC for standalone VMGenID restores.
    let net_mac = parsed_snap
        .as_ref()
        .map(|p| p.state.meta.guest_mac)
        .unwrap_or(cfg_mac);
    let device_mac = if mac_explicit {
        cfg_mac
    } else if parsed_snap.is_some_and(|p| p.state.devices.vmgenid.is_some()) {
        crate::vmgenid::derive_unique_fork_mac(net_mac)?
    } else {
        net_mac
    };
    Ok((net_mac, device_mac))
}

#[cfg(target_arch = "aarch64")]
fn prepare_vmgenid(
    parsed_snap: Option<&crate::snapshot::ParsedSnapshot>,
    cold_vmgenid: Option<std::sync::Arc<crate::vmgenid::VmGenId>>,
    mem: &crate::memory::GuestMemory,
    device_mac: [u8; 6],
    vsock_cid: Option<u64>,
    mmio_only_required: bool,
) -> Result<Option<std::sync::Arc<crate::vmgenid::VmGenId>>, String> {
    let Some(parsed) = parsed_snap else {
        return Ok(cold_vmgenid);
    };
    match parsed.state.devices.vmgenid {
        Some(ref vg_snap) => Ok(Some(std::sync::Arc::new(
            crate::vmgenid::VmGenId::from_snapshot_and_rotate(
                vg_snap,
                mem,
                crate::snapshot::current_host_page_size(),
                device_mac,
                vsock_cid,
                mmio_only_required,
            )?,
        ))),
        None => Ok(None),
    }
}


#[cfg(target_arch = "aarch64")]
fn restore_virtio_inputs(
    inputs: &[(u8, std::sync::Arc<crate::virtio::input::VirtioInput>)],
    snaps: &[crate::virtio::input::VirtioInputSnapshot],
) -> Result<(), String> {
    for snap in snaps {
        let Some((_, dev)) = inputs.iter().find(|(slot, _)| *slot == snap.dev_num) else {
            return Err(format!(
                "virtio_input snapshot TLV references unattached PCI slot {}",
                snap.dev_num
            ));
        };
        dev.restore_state(snap);
    }
    Ok(())
}

#[cfg(target_arch = "aarch64")]
fn restore_virtio_sound(
    sound: Option<&(u8, std::sync::Arc<crate::virtio::sound::VirtioSound>)>,
    snap: Option<&crate::virtio::sound::VirtioSoundSnapshot>,
) -> Result<(), String> {
    match (sound, snap) {
        (None, None) => Ok(()),
        (Some((slot, _)), None) => Err(format!(
            "virtio_sound PCI slot {slot} is present in snapshot but SNAP_EXT_TAG_VIRTIO_SOUND TLV is missing"
        )),
        (None, Some(snap)) => Err(format!(
            "virtio_sound snapshot TLV references unattached PCI slot {}",
            snap.dev_num
        )),
        (Some((slot, dev)), Some(snap)) => {
            if *slot != snap.dev_num {
                return Err(format!(
                    "virtio_sound snapshot TLV slot {} does not match attached slot {slot}",
                    snap.dev_num
                ));
            }
            dev.restore_state(snap)
        }
    }
}


#[cfg(target_arch = "aarch64")]
struct AttachedUsbXhci {
    controller: std::sync::Arc<crate::usb::xhci::XhciController>,
    hid_handle: Option<crate::usb::hid::VirtualHidHandle>,
    gamepad_handle: Option<crate::usb::gamepad::VirtualGamepadHandle>,
}

#[cfg(target_arch = "aarch64")]
fn attach_usb_xhci_if_enabled(
    cfg: &CliConfig,
    mem: &std::sync::Arc<crate::memory::GuestMemory>,
    spi_mux: &std::sync::Arc<crate::irq::SpiMux>,
    pci_bus: &mut crate::pci::PciBus,
    tag: &str,
) -> Result<Option<AttachedUsbXhci>, String> {
    if !cfg.wants_usb_xhci() {
        return Ok(None);
    }
    let xhci_spi = crate::pci::pci_intx_spi(PCI_SLOT_XHCI, 1);
    let xhci = std::sync::Arc::new(crate::usb::xhci::XhciController::new(
        std::sync::Arc::clone(mem),
        spi_mux.line(xhci_spi, PCI_SLOT_XHCI as u32),
    ));
    let mut claimed_bus_addrs = std::collections::HashSet::new();
    let mut attached_count = 0usize;
    for spec in &cfg.usb_passthrough {
        let host_dev =
            crate::usb::linux_usbdevfs::open_host_usb_device(spec, &mut claimed_bus_addrs)?;
        let info = host_dev.info();
        let port = xhci.attach_device(host_dev)?;
        eprintln!(
            "[{tag}] usb xhci: attached host device '{}' ({:04x}:{:04x}) on port {port}",
            info.name, info.vendor_id, info.product_id
        );
        attached_count += 1;
    }
    let mut hid_handle = None;
    if cfg.usb_xhci && attached_count == 0 {
        let (hid_dev, handle) = crate::usb::hid::VirtualHidDevice::new_multitouch();
        handle.set_on_push(xhci.wake_callback());
        let port = xhci.attach_device(Box::new(hid_dev))?;
        eprintln!(
            "[{tag}] usb xhci: attached virtual USB HID Multi-Touch digitizer on port {port}"
        );
        hid_handle = Some(handle);
    }
    let mut gamepad_handle = None;
    if cfg.usb_gamepad {
        let (gp_dev, handle) = crate::usb::gamepad::VirtualUsbGamepad::new();
        handle.set_on_push(xhci.wake_callback());
        let port = xhci.attach_device(Box::new(gp_dev))?;
        eprintln!("[{tag}] usb xhci: attached virtual USB HID Gamepad on port {port}");
        gamepad_handle = Some(handle);
    }
    pci_bus.add_pci_device(
        PCI_SLOT_XHCI,
        std::sync::Arc::clone(&xhci) as std::sync::Arc<dyn crate::pci::PciMmioDevice>,
    )?;
    Ok(Some(AttachedUsbXhci {
        controller: xhci,
        hid_handle,
        gamepad_handle,
    }))
}

#[cfg(target_arch = "aarch64")]
fn bind_web_display_gamepad(
    srv: &crate::web_display::WebDisplayServer,
    gp: &crate::usb::gamepad::VirtualGamepadHandle,
) {
    let gp_for_web = gp.clone();
    srv.set_on_gamepad(std::sync::Arc::new(move |wg| {
        gp_for_web.push_state(crate::usb::gamepad::GamepadState {
            lx: wg.lx,
            ly: wg.ly,
            rx: wg.rx,
            ry: wg.ry,
            l2: wg.l2,
            r2: wg.r2,
            hat: crate::usb::gamepad::GamepadHat::from_raw(wg.hat),
            buttons: wg.buttons,
        });
    }));
}

#[cfg(target_arch = "aarch64")]
fn forward_web_event_to_usb_hid(
    hid: &crate::usb::hid::VirtualHidHandle,
    tip_down: &std::sync::atomic::AtomicBool,
    scan_time: &std::sync::atomic::AtomicU16,
    ev: crate::web_display::KmtlInputEvent,
    surface_w: u32,
    surface_h: u32,
) {
    use crate::usb::hid::TouchContact;
    use crate::virtio::input::q16_to_abs;
    use crate::web_display::{KMTL_IN_EV_BTN_DOWN, KMTL_IN_EV_BTN_UP, KMTL_IN_EV_PTR_MOVE};
    use std::sync::atomic::Ordering;

    match ev.ev_type {
        KMTL_IN_EV_BTN_DOWN if ev.code == 0 => {
            tip_down.store(true, Ordering::Release);
            let (ax, ay) = q16_to_abs(ev.x_q16, ev.y_q16, surface_w, surface_h);
            let st = scan_time.fetch_add(10, Ordering::Relaxed);
            hid.push_touch_frame(
                &[TouchContact {
                    id: 0,
                    tip_down: true,
                    in_range: true,
                    x: ax as u16,
                    y: ay as u16,
                }],
                st,
            );
        }
        KMTL_IN_EV_BTN_UP if ev.code == 0 => {
            tip_down.store(false, Ordering::Release);
            let (ax, ay) = q16_to_abs(ev.x_q16, ev.y_q16, surface_w, surface_h);
            let st = scan_time.fetch_add(10, Ordering::Relaxed);
            hid.push_touch_frame(
                &[TouchContact {
                    id: 0,
                    tip_down: false,
                    in_range: false,
                    x: ax as u16,
                    y: ay as u16,
                }],
                st,
            );
        }
        KMTL_IN_EV_PTR_MOVE if tip_down.load(Ordering::Acquire) => {
            let (ax, ay) = q16_to_abs(ev.x_q16, ev.y_q16, surface_w, surface_h);
            let st = scan_time.fetch_add(10, Ordering::Relaxed);
            hid.push_touch_frame(
                &[TouchContact {
                    id: 0,
                    tip_down: true,
                    in_range: true,
                    x: ax as u16,
                    y: ay as u16,
                }],
                st,
            );
        }
        _ => {}
    }
}

#[cfg(target_arch = "aarch64")]
fn new_pci_bus_for_platform(
    use_gicv2m: bool,
    ecam: crate::boot::EcamLayout,
    msi_backend: std::sync::Arc<dyn crate::pci_msi::MsiBackend>,
    tag: &str,
) -> (
    Option<std::sync::Arc<crate::pci_msi::Gicv2mFrame>>,
    crate::pci::PciBus,
) {
    if use_gicv2m {
        let frame = std::sync::Arc::new(crate::pci_msi::Gicv2mFrame::new(msi_backend));
        eprintln!(
            "[{tag}] msix pcie: ecam={:#x}+{:#x} mmio32={:#x}+{:#x} mmio64={:#x}+{:#x} gicv2m={:#x}+{:#x}",
            ecam.base,
            ecam.size,
            crate::boot::PCIE_MMIO32_BASE,
            crate::boot::PCIE_MMIO32_SIZE,
            ecam.mmio64_base,
            ecam.mmio64_size,
            crate::pci_msi::GICV2M_BASE,
            crate::pci_msi::GICV2M_SIZE,
        );
        let bus = crate::pci::PciBus::new_with_msix(
            crate::boot::PCIE_MMIO32_BASE,
            crate::boot::PCIE_MMIO32_SIZE,
            std::sync::Arc::clone(&frame) as std::sync::Arc<dyn crate::pci_msi::MsiMessageSink>,
        );
        (Some(frame), bus)
    } else {
        (None, crate::pci::PciBus::new())
    }
}

#[cfg(target_arch = "aarch64")]
fn spawn_pl011_stdin_rx(
    enable_stdin_rx: bool,
    cfg: &CliConfig,
    pl011: &std::sync::Arc<crate::pl011::Pl011>,
    stop: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    if !enable_stdin_rx || cfg.console_log.is_some() {
        return None;
    }
    let pl011_rx = std::sync::Arc::clone(pl011);
    let rx_stop = std::sync::Arc::clone(stop);
    std::thread::Builder::new()
        .name("pl011-stdin-rx".to_string())
        .spawn(move || {
            let mut pfd = libc::pollfd {
                fd: libc::STDIN_FILENO,
                events: libc::POLLIN,
                revents: 0,
            };
            let mut buf = [0u8; 64];
            while !rx_stop.load(std::sync::atomic::Ordering::Acquire) {
                let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
                if rc < 0 {
                    if std::io::Error::last_os_error().kind()
                        == std::io::ErrorKind::Interrupted
                    {
                        continue;
                    }
                    break;
                }
                if rc == 0 {
                    continue;
                }
                if (pfd.revents & libc::POLLIN) != 0 {
                    let n = unsafe {
                        libc::read(
                            libc::STDIN_FILENO,
                            buf.as_mut_ptr() as *mut libc::c_void,
                            buf.len(),
                        )
                    };
                    if n <= 0 {
                        break;
                    }
                    pl011_rx.push_rx(&buf[..n as usize]);
                } else if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                    break;
                }
            }
        })
        .ok()
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn udmabuf_device_accessible() -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/udmabuf")
        .is_ok()
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn should_use_shared_memfd(cfg: &CliConfig) -> bool {
    let needs_shared = cfg.gpu;
    needs_shared
        && !cfg.no_guest_dmabuf
        && std::env::var_os("KIDO_NO_GUEST_DMABUF").is_none()
        && udmabuf_device_accessible()
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn run_vm(cfg: CliConfig) -> Result<(), String> {
    use std::sync::Arc;

    use crate::boot::{
        build_fdt_with_msi, decode_pa_bits, ecam_layout_for_ram, load_kernel_and_initrd,
        read_urandom_seed, write_fdt_to_ram, zeroize_bytes, FdtConfig,
    };
    use crate::hardening::{apply_baseline_process_hardening, apply_isolation_hardening};
    use crate::kvm::{setup_control_signalfd, KvmVm};
    use crate::memory::{file_identity_of_file, GuestMemory, MemoryMappingOptions, RAM_BASE};
    use crate::snapshot::{
        current_host_page_size, ParsedSnapshot, SnapshotDir, ARCH_AARCH64, RAM_FILE_NAME,
    };

    if cfg.tso {
        let mut ready_fd = cfg.ready_fd.map(take_passed_fd);
        return Err(report_startup_err(
            &mut ready_fd,
            cfg.state_file.as_deref(),
            "--tso (hardware TSO via HV_SYS_REG_ACTLR_EL1.EnTSO) is currently supported only on macOS HVF"
                .to_string(),
        ));
    }
    if cfg.ipa_granule != IpaGranule::Auto {
        let mut ready_fd = cfg.ready_fd.map(take_passed_fd);
        return Err(report_startup_err(
            &mut ready_fd,
            cfg.state_file.as_deref(),
            "--ipa-granule is only supported on macOS HVF (Linux KVM uses host page granule)"
                .to_string(),
        ));
    }
    if let Some(ctrl_fd) = cfg.slot_wait_fd {
        return run_slot_wait(cfg, ctrl_fd);
    }

    raise_nofile_limit();
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::prctl(libc::PR_SET_NAME, c"kido-vmm".as_ptr(), 0, 0, 0);
    }

    let mut ready_fd = cfg.ready_fd.map(take_passed_fd);

    write_state(cfg.state_file.as_deref(), "starting");
    let mut cold_vma2_nvram: Option<std::sync::Arc<crate::vma2::nvram::Vma2Nvram>> = None;
    let setup = (|| -> Result<_, String> {
        if cfg.isolation.is_hardened() {
            apply_isolation_hardening(cfg.isolation, cfg.core_sched_share_pid)?;
        } else {
            apply_baseline_process_hardening()?;
        }
        let sig_fd = setup_control_signalfd()?;
        // Activate host power profile strictly after signalfd masks SIGINT/SIGTERM and
        // before guest RAM allocation so shmem THP (`shmem_enabled=advise`) and DVFS knobs
        // take effect prior to Stage-2 faults while guaranteeing RAII Drop on early exit.
        let power_guard = crate::power_profile::PowerProfileGuard::activate(cfg.power_profile);
        let initial_allowed_cpus = crate::affinity::read_allowed_cpus();
        let cpu_topo = crate::cpu_topology::probe_host_cpu_topology();
        if should_pin_restore_setup_to_perf_cores(
            cfg.restore.is_some(),
            cfg.isolation.is_hardened(),
            cpu_topo.is_heterogeneous(),
            cfg.pin_cpus.as_deref(),
        ) {
            let perf_cpus = cpu_topo.performance_cpus_ranked();
            if !perf_cpus.is_empty() {
                let _ = crate::affinity::pin_current_thread(&perf_cpus);
            }
        }

        let (mem, vm, ecam, pa_bits, parsed_snap, parent_ram, cold_vmgenid) = 'boot: {
            if let Some(ref snap_dir_path) = cfg.restore {
                // Mandatory baseline: open snapshot directory strictly read-only with O_NOFOLLOW | O_CLOEXEC.
                let snap_dir = SnapshotDir::open_readonly(snap_dir_path)?;
                let parsed = ParsedSnapshot::load_from_dir(&snap_dir)?;
                if parsed.state.meta.arch_id != ARCH_AARCH64 {
                    return Err(format!(
                        "snapshot arch {} is not Linux KVM ARM64 ({ARCH_AARCH64})",
                        parsed.state.meta.arch_id
                    ));
                }
                let cur_page = current_host_page_size();
                if parsed.state.meta.host_page_size != cur_page {
                    return Err(format!(
                        "snapshot host page size {} does not match current host page size {cur_page}",
                        parsed.state.meta.host_page_size
                    ));
                }
                let ram_size = usize::try_from(parsed.state.meta.ram_size)
                    .map_err(|_| "snapshot RAM size overflows usize".to_string())?;
                let ram_file = snap_dir
                    .open_file_ro(RAM_FILE_NAME)
                    .map_err(|e| format!("open snapshot '{RAM_FILE_NAME}': {e}"))?;
                let ram_path = snap_dir_path.join(RAM_FILE_NAME);
                let parent_ram = Some((ram_path.clone(), file_identity_of_file(&ram_file)));
                let map_opts = MemoryMappingOptions::fork_restore(cfg.hugepages, cfg.isolation)
                    .with_thp(cfg.thp);
                let mem = Arc::new(GuestMemory::map_private_opened_file(
                    parsed.state.meta.ram_base,
                    &ram_file,
                    ram_size,
                    map_opts,
                )?);
                if !map_opts.isolation.is_hardened() {
                    let _ = mem.apply_ram_weave_for_ram_path(&ram_path, map_opts)?;
                } else if !map_opts.isolation.forces_anonymous_ram() {
                    let _ = mem.apply_ram_weave_for_ram_path_in_root(
                        &ram_path,
                        snap_dir_path,
                        map_opts,
                    )?;
                }
                drop(ram_file);
                drop(snap_dir);

                let (cap_psci_v1_1, enable_ptrauth) = (false, false);
                let snap_has_its = parsed.vgic_its.is_some();
                let snap_has_demux =
                    crate::snapshot::arm64_kvm_restore::snapshot_has_complete_demux_coverage(
                        &parsed.state.vcpus,
                    );
                let vm = KvmVm::create_for_restore(
                    Arc::clone(&mem),
                    parsed.state.meta.num_cpus as usize,
                    parsed.state.meta.gic_version,
                    parsed.state.meta.ipa_bits,
                    cap_psci_v1_1,
                    enable_ptrauth,
                    snap_has_its,
                    snap_has_demux,
                )?;
                let pa_bits = decode_pa_bits(vm.id_aa64mmfr0_el1()).min(vm.ipa_bits());
                let ecam = ecam_layout_for_ram(pa_bits, mem.end())?;
                if ecam.base != parsed.state.meta.ecam_base
                    || ecam.size != parsed.state.meta.ecam_size
                {
                    return Err(format!(
                        "snapshot ECAM {:#x}+{:#x} does not match host ECAM {:#x}+{:#x}",
                        parsed.state.meta.ecam_base,
                        parsed.state.meta.ecam_size,
                        ecam.base,
                        ecam.size
                    ));
                }
                break 'boot (mem, vm, ecam, pa_bits, Some(parsed), parent_ram, None);
            }
            if cfg.vma2.enabled {
                let requested_ram = cfg.memory_mib * 1024 * 1024;
                let ram_size = requested_ram
                    .checked_add(crate::vma2::VMA2_RAM_HEADROOM_BYTES)
                    .ok_or_else(|| "guest RAM size + vma2 headroom overflow".to_string())?;
                let use_shared_memfd = should_use_shared_memfd(&cfg);
                let map_opts = MemoryMappingOptions::cold_boot(cfg.isolation)
                    .with_shared_memfd(use_shared_memfd)
                    .with_thp(cfg.thp);
                let mem = Arc::new(
                    GuestMemory::allocate_cold_boot(RAM_BASE, ram_size, map_opts)
                        .map_err(|e| format!("allocate {ram_size} bytes guest RAM: {e}"))?,
                );
                let vm = KvmVm::create_for_vma2_with_options(
                    Arc::clone(&mem),
                    cfg.cpus,
                    crate::kvm::Vma2KvmOptions {
                        request_ptrauth: cfg.vma2.isa_compat != Some(true),
                        isa_compat: cfg.vma2.isa_compat,
                        timebase_patch_eligible: cfg.vma2.patch && cfg.vma2.full_os,
                    },
                )?;
                let pa_bits = decode_pa_bits(vm.id_aa64mmfr0_el1()).min(vm.ipa_bits());
                let (ecam, loaded, vma2_nvram) = crate::vma2::launch::load_vma2_guest(
                    &cfg,
                    &mem,
                    requested_ram,
                    &crate::vma2::launch::Vma2GuestHw {
                        mpidrs: vm.mpidrs(),
                        gic_version: vm.gic_version(),
                        gicr_base: vm.gicr_base(),
                        gicr_size: vm.gicr_size(),
                        pa_bits,
                        cntfrq_hz: vm.cntfrq_el0(),
                        ptrauth_enabled: vm.ptrauth_enabled(),
                    },
                    "kido-vmm",
                )?;
                cold_vma2_nvram = vma2_nvram;
                let vma2_vmgenid = Arc::new(crate::vmgenid::VmGenId::new_cold_boot(
                    None,
                    cfg.mac,
                    cfg.vsock_cid,
                )?);
                vm.configure_vcpu0_vma2_boot(loaded.entry_pa, loaded.boot_args_pa)?;
                break 'boot (mem, vm, ecam, pa_bits, None, None, Some(vma2_vmgenid));
            }
            let mut boot_args = resolve_boot_args(&cfg)?;
            let ram_size = cfg.memory_mib * 1024 * 1024;
            let use_shared_memfd = should_use_shared_memfd(&cfg);
            let map_opts = MemoryMappingOptions::cold_boot(cfg.isolation)
                .with_shared_memfd(use_shared_memfd)
                .with_thp(cfg.thp);
            let mem = Arc::new(
                GuestMemory::allocate_cold_boot(RAM_BASE, ram_size, map_opts)
                    .map_err(|e| format!("allocate {ram_size} bytes guest RAM: {e}"))?,
            );
            let kernel = cfg
                .kernel
                .as_ref()
                .ok_or_else(|| "--kernel is required".to_string())?;
            let loaded = load_kernel_and_initrd(&mem, kernel, cfg.initrd.as_deref())?;

            let vm = KvmVm::create(Arc::clone(&mem), cfg.cpus)?;
            let pa_bits = decode_pa_bits(vm.id_aa64mmfr0_el1()).min(vm.ipa_bits());
            let ecam = ecam_layout_for_ram(pa_bits, mem.end())?;
            let ecam_end = ecam
                .base
                .checked_add(ecam.size)
                .ok_or_else(|| "ECAM address overflow".to_string())?;
            if mem.base() < ecam_end && mem.end() > ecam.base {
                return Err(format!(
                    "guest RAM {:#x}..{:#x} overlaps PCIe ECAM {:#x}..{:#x}",
                    mem.base(),
                    mem.end(),
                    ecam.base,
                    ecam_end
                ));
            }

            let vmgenid_region = crate::vmgenid::plan_vmgenid_ram_region(
                RAM_BASE,
                ram_size as u64,
                loaded.initrd_end,
                u64::from(current_host_page_size()),
            )?;
            let cold_vmgenid = Arc::new(crate::vmgenid::VmGenId::new_cold_boot(
                Some(vmgenid_region),
                cfg.mac,
                cfg.vsock_cid,
            )?);
            cold_vmgenid.write_to_guest_ram(&mem)?;

            let rng_seed = read_urandom_seed()?;
            let msi_mode =
                resolve_arm64_msi_mode(false, vm.gic_version(), vm.has_gicv3_its(), None)?;
            let mut dtb = build_fdt_with_msi(
                &FdtConfig {
                    ram_base: RAM_BASE,
                    ram_size: ram_size as u64,
                    cpu_mpidrs: vm.mpidrs(),
                    gic_version: vm.gic_version(),
                    gicr_base: vm.gicr_base(),
                    gicr_size: vm.gicr_size(),
                    ecam,
                    boot_args: &boot_args,
                    initrd_start: loaded.initrd_gpa,
                    initrd_end: loaded.initrd_end,
                    rng_seed,
                    vmgenid: cold_vmgenid.fdt_info(),
                },
                msi_mode,
            )?;
            let fdt_res = write_fdt_to_ram(&mem, &dtb);
            unsafe {
                zeroize_bytes(boot_args.as_bytes_mut());
            }
            drop(boot_args);
            zeroize_bytes(&mut dtb);
            drop(dtb);
            fdt_res?;

            vm.configure_vcpu0_boot(loaded.kernel_gpa)?;
            (mem, vm, ecam, pa_bits, None, None, Some(cold_vmgenid))
        };
        Ok((
            power_guard,
            initial_allowed_cpus,
            cpu_topo,
            sig_fd,
            mem,
            vm,
            ecam,
            pa_bits,
            parsed_snap,
            parent_ram,
            cold_vmgenid,
        ))
    })();

    let (
        power_guard,
        initial_allowed_cpus,
        cpu_topo,
        sig_fd,
        mem,
        vm,
        ecam,
        pa_bits,
        parsed_snap,
        parent_ram,
        cold_vmgenid,
    ) = match setup {
        Ok(v) => v,
        Err(e) => return Err(report_startup_err(&mut ready_fd, cfg.state_file.as_deref(), e)),
    };

    run_prepared_vm(
        cfg,
        Some(power_guard),
        Some(initial_allowed_cpus),
        Some(cpu_topo),
        sig_fd,
        mem,
        vm,
        ecam,
        pa_bits,
        parsed_snap,
        parent_ram,
        cold_vma2_nvram,
        cold_vmgenid,
        ready_fd,
        "READY\n",
    )
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[allow(clippy::too_many_arguments)]
fn run_prepared_vm(
    cfg: CliConfig,
    preactivated_power_guard: Option<crate::power_profile::PowerProfileGuard>,
    preprobed_initial_allowed_cpus: Option<Vec<usize>>,
    preprobed_cpu_topo: Option<crate::cpu_topology::HostCpuTopology>,
    sig_fd: std::os::unix::io::OwnedFd,
    mem: std::sync::Arc<crate::memory::GuestMemory>,
    vm: crate::kvm::KvmVm,
    ecam: crate::boot::EcamLayout,
    pa_bits: u32,
    parsed_snap: Option<crate::snapshot::ParsedSnapshot>,
    parent_ram: Option<(PathBuf, Option<crate::memory::FileIdentity>)>,
    vma2_nvram: Option<std::sync::Arc<crate::vma2::nvram::Vma2Nvram>>,
    cold_vmgenid: Option<std::sync::Arc<crate::vmgenid::VmGenId>>,
    mut ready_fd: Option<std::os::unix::io::OwnedFd>,
    ready_msg: &'static str,
) -> Result<(), String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use crate::boot::{default_gpu_bar_size_for_pa_bits, PL011_SPI};
    use crate::hardening::apply_landlock_filesystem_confinement_for_profile;
    use crate::irq::SpiMux;
    use crate::kvm::{bind_control_socket, SnapshotContext};
    use crate::mmio::MmioBus;
    use crate::net::NetEngine;
    use crate::notify::{close_raw_fd, NotifyHandle, PreparedNotify};
    use crate::pci::{
        pci_intx_spi, ShmBarConfig, PCI_DEVICE_VIRTIO_INPUT, PCI_DEVICE_VIRTIO_METAL,
        PCI_DEVICE_VIRTIO_RNG, PCI_DEVICE_VIRTIO_SOUND, PCI_DEVICE_VIRTIO_VSOCK,
    };
    use crate::pl011::{ConsoleSink, Pl011};
    use crate::pl031::Pl031;
    use crate::seccomp::{
        apply_seccomp_filter_for_profile, should_apply_linux_confinement, SeccompConfig,
    };
    use crate::virtio::blk::{VirtioBlk, VirtioBlkAdapter};
    use crate::virtio::fs::{VirtioFs, VirtioFsAdapter, DEFAULT_FS_TAG};
    use crate::virtio::input::evdev::{prepare_evdev_devices, spawn_evdev_readers, EvdevHostPool};
    use crate::virtio::input::{VirtioInput, VirtioInputAdapter, WebToVirtioBridge};
    use crate::virtio::metal::{
        peek_kmst_bar_size, AttachRequest, Bar4SliceMapper, ShmBacking, ShmDirtySync, VirtioMetal,
        VirtioMetalAdapter,
    };
    use crate::virtio::net::{NetChannel, VirtioNet};
    use crate::virtio::npu::{VirtioNpu, VirtioNpuAdapter};
    use crate::virtio::pci::VirtioPciDevice;
    use crate::virtio::rng::VirtioRng;
    use crate::virtio::sound::{create_audio_backend_with_ipc, VirtioSound, VirtioSoundAdapter};
    use crate::virtio::vsock::{VirtioVsock, VirtioVsockAdapter, VSOCK_EVENT_QUEUE};

    // Open watch roots and inotify/eventfd handles before Landlock, but defer spawning the
    // `kido-notify` thread until after Landlock and seccomp-bpf confinement are active.
    let mut pending_notify: Option<PreparedNotify> = match cfg.notify_fd {
        Some(fd) if cfg.watch_paths.is_empty() => {
            close_raw_fd(fd);
            None
        }
        Some(fd) => match NotifyHandle::prepare(fd, cfg.watch_paths.clone()) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("kido-vmm: notifications off: {e}");
                None
            }
        },
        None => None,
    };
    let mut notify_handle: Option<NotifyHandle> = None;

    // Activate host power profile BEFORE Landlock/seccomp confinement so sysfs write FDs
    // and multi-VM flock handles are pre-opened and restore cleanly on Drop.
    let _power_guard = preactivated_power_guard
        .unwrap_or_else(|| crate::power_profile::PowerProfileGuard::activate(cfg.power_profile));

    let mut metal_dev: Option<Arc<VirtioMetal>> = None;
    let mut web_display_srv: Option<Arc<web_display::WebDisplayServer>> = None;
    let mut ipc_display_sink: Option<Arc<crate::virtio::metal::IpcDisplaySink>> = None;
    let mut sound_dev: Option<Arc<VirtioSound>> = None;
    let mut evdev_pool: Option<EvdevHostPool> = None;
    let mut npu_dev: Option<Arc<VirtioNpu>> = None;
    let mut vsock_dev: Option<Arc<VirtioVsock>> = None;
    let mut blk_dev = BlkShutdownGuard::new();
    let mut fs_dev = FsShutdownGuard(None);
    let pre_run = (|| -> Result<_, String> {
        let initial_allowed_cpus =
            preprobed_initial_allowed_cpus.unwrap_or_else(crate::affinity::read_allowed_cpus);
        let had_preprobed_cpu_topo = preprobed_cpu_topo.is_some();
        let cpu_topo = preprobed_cpu_topo
            .unwrap_or_else(crate::cpu_topology::probe_host_cpu_topology);
        let restore_pinned_to_perf = should_pin_restore_setup_to_perf_cores(
            parsed_snap.is_some() && had_preprobed_cpu_topo,
            cfg.isolation.is_hardened(),
            cpu_topo.is_heterogeneous(),
            cfg.pin_cpus.as_deref(),
        );
        let num_vcpus = vm.mpidrs().len();
        let prefer_auto_het_pin = cfg.vma2.enabled && cpu_topo.is_heterogeneous();
        let pin_plan = match cfg.pin_cpus.as_deref() {
            Some(spec) => {
                let policy = crate::cpu_topology::PinPolicy::parse(spec)?;
                crate::cpu_topology::plan_vcpu_pinning(&cpu_topo, num_vcpus, &policy)
            }
            None if prefer_auto_het_pin => crate::cpu_topology::plan_vcpu_pinning(
                &cpu_topo,
                num_vcpus,
                &crate::cpu_topology::PinPolicy::Auto,
            ),
            None => crate::cpu_topology::plan_vcpu_pinning_default_pool(&cpu_topo, num_vcpus),
        };
        if matches!(pin_plan.policy, crate::cpu_topology::PinPolicy::Explicit(_))
            && !pin_plan.guest_vcpu_cpus.is_empty()
        {
            crate::affinity::pin_current_thread(&pin_plan.guest_vcpu_cpus)?;
        }
        let gpu_pin_cpus = match cfg.gpu_pin_cpus.as_deref() {
            Some(spec) => crate::affinity::parse_cpu_list(spec)?,
            None => pin_plan.worker_cpus.clone(),
        };
        let io_pin_cpus = if cfg.gpu_pin_cpus.is_some() {
            crate::affinity::host_io_affinity_cpus(
                &initial_allowed_cpus,
                &pin_plan.guest_vcpu_cpus,
                &gpu_pin_cpus,
            )
        } else {
            pin_plan.host_io_cpus.clone()
        };
        let spare_pcore_excluded: &[usize] =
            if cfg.gpu_pin_cpus.is_some() || cfg.gpu || cfg.gpu_worker.is_some() {
                &gpu_pin_cpus
            } else {
                &[]
            };
        let main_io_pin_cpus = resolve_main_io_pin_cpus(
            cfg.isolation.is_hardened(),
            &cpu_topo,
            &io_pin_cpus,
            &pin_plan.guest_vcpu_cpus,
            spare_pcore_excluded,
        );
        let final_io_mask: Vec<usize> = if !main_io_pin_cpus.is_empty() {
            main_io_pin_cpus.clone()
        } else if !pin_plan.guest_vcpu_cpus.is_empty() {
            pin_plan.guest_vcpu_cpus.clone()
        } else {
            initial_allowed_cpus.clone()
        };
        // Move the VMM host I/O process off the guest vCPU cores when spare/reserved host cores
        // exist; during snapshot restore on heterogeneous hosts whose runtime I/O pool contains
        // only efficiency cores, defer switching off performance cores until after restore_state
        // completes (while still switching to final_io_mask around VHOST_SET_OWNER and before
        // spawning worker threads).
        let defer_io_pin_after_restore = parsed_snap.is_some()
            && !cfg.isolation.is_hardened()
            && cpu_topo.is_heterogeneous()
            && !main_io_pin_cpus.is_empty()
            && cpu_topo.count_classes(&main_io_pin_cpus).0 == 0
            && !matches!(
                pin_plan.policy,
                crate::cpu_topology::PinPolicy::Explicit(_)
                    | crate::cpu_topology::PinPolicy::None
            );
        if !defer_io_pin_after_restore {
            if !main_io_pin_cpus.is_empty() {
                let _ = crate::affinity::pin_current_thread(&main_io_pin_cpus);
            } else if !pin_plan.guest_vcpu_cpus.is_empty() {
                let _ = crate::affinity::pin_current_thread(&pin_plan.guest_vcpu_cpus);
            } else if restore_pinned_to_perf && !initial_allowed_cpus.is_empty() {
                let _ = crate::affinity::pin_current_thread(&initial_allowed_cpus);
            }
        }
        if cpu_topo.has_multiple_perf_levels() || cfg.pin_cpus.is_some() {
            eprintln!(
                "[kido-vmm] {}",
                pin_plan.format_summary(&cpu_topo, &gpu_pin_cpus, &main_io_pin_cpus)
            );
        }
        if pin_plan.mixed_tiers {
            eprintln!(
                "[kido-vmm] warning: explicit --pin-cpus mixes performance and efficiency cores"
            );
        }
        let vcpu_pin_masks = pin_plan.per_vcpu_masks;

        // Bounded top-1 MiB synchronous hotset prefault + second-level page table pre-populate
        // before vCPU entry (async MADV_WILLNEED handles any remaining hotset tail).
        if let Some(ref parsed) = parsed_snap {
            if let Some(ref hotset) = parsed.hotset {
                let _ = mem.prefault_hotset_sync_bounded(
                    &hotset.extents,
                    crate::memory::SYNC_HOTSET_PREFAULT_MAX_BYTES,
                );
                let _ = vm.prefault_hotset_bounded(
                    hotset,
                    crate::memory::SYNC_HOTSET_PREFAULT_MAX_BYTES,
                );
            }
        }

        let (net_mac, device_mac) =
            resolve_restore_macs(parsed_snap.as_ref(), cfg.mac, cfg.mac_explicit)?;

        let egress_policy = resolve_egress_policy(&cfg)?;
        let net_channel = NetChannel::new();
        let mut net_engine = NetEngine::bind_with_policy_and_unix(
            Arc::clone(&net_channel),
            net_mac,
            &cfg.forwards,
            crate::net::NetQuotaConfig::default(),
            egress_policy,
            cfg.net_unix.clone(),
        )?;
        if let Some(ref ps) = parsed_snap {
            let _ = net_engine.restore_domain_ip_cache(&ps.state.devices.domain_ip_cache);
        }

        let spi_mux = SpiMux::new(vm.spi_backend());

        let sink = match cfg.console_log {
            Some(ref path) => ConsoleSink::rotating_file(path.clone(), cfg.console_max)
                .map_err(|e| format!("open console log '{}': {e}", path.display()))?,
            None => ConsoleSink::stdout(),
        };
        let pl011 = Arc::new(Pl011::new(sink, spi_mux.line(PL011_SPI, 0)));
        let pl031 = Arc::new(Pl031::new());

        let (guest_is_apple_pv, use_gicv2m) = (cfg.vma2.enabled, cfg.vma2.enabled);

        let snap_msi_state = parsed_snap.as_ref().map(|p| {
            (
                p.state.devices.pci.slots.iter().any(|s| s.msix.is_some()),
                p.vgic_its.is_some(),
            )
        });
        let arm64_msi_mode = resolve_arm64_msi_mode(
            guest_is_apple_pv,
            vm.gic_version(),
            vm.has_gicv3_its(),
            snap_msi_state,
        )?;
        let (gicv2m_frame, mut pci_bus) = if guest_is_apple_pv {
            new_pci_bus_for_platform(use_gicv2m, ecam, vm.msi_backend(), "kido-vmm")
        } else {
            match arm64_msi_mode {
                crate::boot::Arm64MsiMode::Gicv2m => {
                    let frame = Arc::new(crate::pci_msi::Gicv2mFrame::new(vm.msi_backend()));
                    let bus = crate::pci::PciBus::new_with_msix_and_host_bridge(
                        crate::boot::PCIE_MMIO32_BASE,
                        crate::boot::PCIE_MMIO32_SIZE,
                        Arc::clone(&frame) as Arc<dyn crate::pci_msi::MsiMessageSink>,
                    );
                    (Some(frame), bus)
                }
                crate::boot::Arm64MsiMode::Gicv3Its => {
                    let its_sink = vm.gicv3_its_sink().ok_or_else(|| {
                        "GICv3 ITS MSI-X sink unavailable on KVM VM".to_string()
                    })?;
                    let bus = crate::pci::PciBus::new_with_msix_and_host_bridge(
                        crate::boot::PCIE_MMIO32_BASE,
                        crate::boot::PCIE_MMIO32_SIZE,
                        its_sink,
                    );
                    (None, bus)
                }
                crate::boot::Arm64MsiMode::None => (None, crate::pci::PciBus::new()),
            }
        };
        let mut disk_sizes: Vec<u64> = Vec::new();
        let mut root_blk_arc: Option<Arc<VirtioBlk>> = None;
        let mut pending_blk_workers: Vec<(
            Arc<VirtioBlk>,
            Arc<VirtioPciDevice>,
            crate::virtio::blk::BlkWorkerConfig,
        )> = Vec::new();

        let attach_kvm_blk = |dev_num: u8,
                              blk: Arc<VirtioBlk>,
                              pci_bus: &mut crate::pci::PciBus,
                              blk_dev: &mut BlkShutdownGuard,
                              pending: &mut Vec<(
                                  Arc<VirtioBlk>,
                                  Arc<VirtioPciDevice>,
                                  crate::virtio::blk::BlkWorkerConfig,
                              )>|
         -> Result<(), String> {
            blk_dev.push(Arc::clone(&blk));
            let spi = pci_intx_spi(dev_num, 1);
            let vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioBlkAdapter(Arc::clone(&blk))),
                Arc::clone(&mem),
                spi_mux.line(spi, dev_num as u32),
            ));
            let slot_ioevent = if cfg.blk_workers.effective_count() > 0 {
                match blk.prepare_ioevent() {
                    Ok(efd) => Some(crate::pci::SlotNotifyIoevent {
                        queue_index: 0,
                        event_fd: efd,
                        backend: vm.ioevent_backend(),
                    }),
                    Err(e) => {
                        eprintln!(
                            "kido-vmm: slot {dev_num} virtio-blk ioeventfd init failed ({e}); using MMIO + condvar"
                        );
                        None
                    }
                }
            } else {
                None
            };
            let blk_io_pool = if blk.is_encrypted() || cfg.isolation.is_hardened() {
                &io_pin_cpus
            } else {
                &main_io_pin_cpus
            };
            let (blk_worker_cfg, blk_io_pin_cpus) = resolve_blk_worker_config_and_pin(
                cfg.blk_workers,
                slot_ioevent.is_some(),
                cfg.isolation.is_hardened(),
                blk.is_encrypted(),
                &cpu_topo,
                blk_io_pool,
            );
            if !blk_io_pin_cpus.is_empty() {
                blk.set_worker_pin_cpus(blk_io_pin_cpus);
            }
            pending.push((blk, Arc::clone(&vpci), blk_worker_cfg));
            pci_bus.add_virtio_device_with_ioevent(dev_num, vpci, slot_ioevent)
        };

        let mut disk_idx = 0usize;
        if let Some(blk) = open_root_disk(&cfg, disk_idx)? {
            disk_sizes.push(blk.disk_bytes());
            root_blk_arc = Some(Arc::clone(&blk));
            disk_idx += 1;
            attach_kvm_blk(
                1,
                blk,
                &mut pci_bus,
                &mut blk_dev,
                &mut pending_blk_workers,
            )?;
        }

        let vnet = VirtioNet::new(device_mac, Arc::clone(&net_channel));
        let net_spi = pci_intx_spi(2, 1);
        let net_vpci = Arc::new(VirtioPciDevice::new(
            Box::new(vnet),
            Arc::clone(&mem),
            spi_mux.line(net_spi, 2),
        ));
        let net_vpci_rx = Arc::clone(&net_vpci);
        net_channel.set_wake_guest_rx(Arc::new(move || {
            net_vpci_rx.inject_queue(0);
        }));
        let net_tx_ioevent = crate::virtio::blk::create_nonblock_eventfd()
            .ok()
            .and_then(|tx_efd| {
                use std::os::unix::io::AsRawFd;
                let net_efd = kido_vmm::cow_io::dup_fd_cloexec(tx_efd.as_raw_fd()).ok()?;
                let net_vpci_tx = Arc::clone(&net_vpci);
                net_engine
                    .attach_tx_ioevent(
                        net_efd,
                        Arc::new(move || net_vpci_tx.inject_queue_bounded(1, 1)),
                    )
                    .ok()?;
                Some(crate::pci::SlotNotifyIoevent {
                    queue_index: 1,
                    event_fd: Arc::new(tx_efd),
                    backend: vm.ioevent_backend(),
                })
            });
        if net_tx_ioevent.is_none() {
            let net_vpci_tx = Arc::clone(&net_vpci);
            let net_ch_tx = Arc::clone(&net_channel);
            net_channel.set_wake_guest_tx(Arc::new(move || {
                if net_vpci_tx.inject_queue_bounded(1, 1) {
                    net_ch_tx.set_tx_budget_paused();
                }
            }));
        }
        let net_tx_ioevent_fd = net_tx_ioevent
            .as_ref()
            .map(|ioev| Arc::clone(&ioev.event_fd));
        pci_bus.add_virtio_device_with_ioevent(2, Arc::clone(&net_vpci), net_tx_ioevent)?;

        let snap_has_metal = parsed_snap.as_ref().map(|parsed| {
            parsed
                .state
                .devices
                .pci
                .slots
                .iter()
                .any(|s| s.dev_num == 3 && s.pci_device_id == PCI_DEVICE_VIRTIO_METAL)
        });
        let attach_metal_slot = should_attach_metal_slot(
            snap_has_metal,
            cfg.gpu,
            cfg.gpu_worker.is_some(),
            pa_bits,
        )?;
        // Fail closed before creating accelerator devices or spawning external worker subprocesses.
        let has_aux_accel = cfg.npu || cfg.npu_worker.is_some();
        let _ = should_apply_linux_confinement(
            cfg.isolation,
            attach_metal_slot,
            cfg.gpu,
            cfg.gpu_worker.is_some(),
            has_aux_accel,
        )?;

        let extra_disk_slot_base: usize = if attach_metal_slot {
            validate_warm_slot_gpu_restore(
                snap_has_metal == Some(true),
                cfg.restore.as_deref(),
                parent_ram.as_ref().and_then(|(p, _)| p.parent()),
                cfg.gpu,
            )?;
            let kmst_bar_size = cfg.restore.as_deref().and_then(peek_kmst_bar_size);
            let mut bar_size = resolve_gpu_bar_size(
                cfg.gpu_bar_size,
                kmst_bar_size,
                default_gpu_bar_size_for_pa_bits(pa_bits),
            )?;
            if guest_is_apple_pv && bar_size > crate::vma2::pci::VMA2_MAX_BAR4_SIZE {
                if cfg.gpu_bar_size.is_some() {
                    return Err(format!(
                        "--gpu-bar-size {bar_size:#x} exceeds Apple vma2 IOPCIFamily 64-bit BAR limit ({:#x})",
                        crate::vma2::pci::VMA2_MAX_BAR4_SIZE
                    ));
                }
                bar_size = crate::vma2::pci::VMA2_MAX_BAR4_SIZE;
            }
            if bar_size > ecam.mmio64_size {
                if cfg.gpu_bar_size.is_some() {
                    return Err(format!(
                        "--gpu-bar-size {bar_size:#x} exceeds host {pa_bits}-bit IPA 64-bit PCI MMIO window ({:#x})",
                        ecam.mmio64_size
                    ));
                }
                bar_size = ecam.mmio64_size;
            }
            let bar4_mapper = vm.bar4_mapper();
            let policy = build_hotplug_policy(&cfg);
            let metal = VirtioMetal::new_dormant(
                bar_size,
                policy,
                Some(Arc::clone(&bar4_mapper) as Arc<dyn Bar4SliceMapper>),
                cfg.gpu_worker.clone(),
                cfg.gpu_trace.clone(),
            )?;
            metal.set_gpu_backend(cfg.gpu_backend.clone());
            metal.set_guest_memory(Arc::clone(&mem));
            if cfg.no_guest_dmabuf {
                metal.set_disable_guest_dmabuf(true);
            }
            if let Some(bind_addr) = cfg.web_display {
                let (dw, dh) = cfg.web_display_size;
                // Apply final host I/O affinity around WebDisplayServer::start() so its
                // accept/client threads do not inherit temporary P-core restore affinity.
                if defer_io_pin_after_restore && !final_io_mask.is_empty() {
                    let _ = crate::affinity::pin_current_thread(&final_io_mask);
                }
                let srv = web_display::WebDisplayServer::start(web_display::WebDisplayConfig {
                    bind_addr,
                    token: cfg.web_display_token.clone(),
                    width: dw,
                    height: dh,
                    max_viewers: web_display::DEFAULT_MAX_VIEWERS,
                    default_input_only: cfg.web_display_input_only,
                })?;
                if defer_io_pin_after_restore {
                    let perf_cpus = cpu_topo.performance_cpus_ranked();
                    if !perf_cpus.is_empty() {
                        let _ = crate::affinity::pin_current_thread(&perf_cpus);
                    }
                }
                let actual = srv.local_addr();
                let mode_suffix = if cfg.web_display_input_only {
                    "&mode=input"
                } else {
                    ""
                };
                if let Some(tok) = srv.token() {
                    eprintln!(
                        "kido-vmm: headless web display listening on http://{actual}/?token={tok}{mode_suffix} ({dw}x{dh}, auth=enabled, input_only={})",
                        cfg.web_display_input_only
                    );
                } else {
                    let q = if cfg.web_display_input_only { "?mode=input" } else { "" };
                    eprintln!(
                        "kido-vmm: headless web display listening on http://{actual}/{q} ({dw}x{dh}, auth=disabled, input_only={})",
                        cfg.web_display_input_only
                    );
                }
                metal.set_web_display(Arc::clone(&srv));
                web_display_srv = Some(srv);
            }
            if let Some(ref kms_spec) = cfg.kms_display {
                metal.set_kms_display(kms_spec.clone());
            }
            if let Some(ref coh_sock) = cfg.seamless_sock {
                metal.set_seamless_sock(coh_sock.clone());
            }
            if cfg.wayland_display || cfg.display_ipc.is_some() {
                use crate::virtio::metal::{
                    generate_display_vm_id, DisplayMode, DisplaySink, IpcDisplaySink,
                    WaylandSinkLaunchConfig, KDSP_HELLO_FLAG_FULLSCREEN,
                };
                let (dw, dh) = cfg.wayland_size;
                let scale = cfg.display_scale.map(|s| s as f32).unwrap_or(1.0);
                let refresh = cfg.display_refresh.unwrap_or(60);
                let mode = DisplayMode::new(dw, dh, scale, refresh)?;
                let vm_id = generate_display_vm_id();
                let generation = if parsed_snap.is_some() { 2 } else { 1 };
                let sink = if let Some(ref sock_path) = cfg.display_ipc {
                    let hflags = if cfg.wayland_fullscreen {
                        KDSP_HELLO_FLAG_FULLSCREEN
                    } else {
                        0
                    };
                    IpcDisplaySink::connect_unix(sock_path, vm_id, generation, mode, hflags)?
                } else {
                    let launch_cfg = WaylandSinkLaunchConfig {
                        sink_binary: cfg.wayland_sink.clone(),
                        output_name: cfg.wayland_output.clone(),
                        fullscreen: cfg.wayland_fullscreen,
                        title: "Kido macOS".to_string(),
                        mode,
                        seamless_alpha: false,
                        escape_chord: None,
                    };
                    IpcDisplaySink::spawn_wayland_sink(&launch_cfg, vm_id, generation)?
                };
                sink.set_resize_callback(Arc::new(|next_mode| {
                    eprintln!(
                        "kido-vmm: Wayland viewport resize requested ({}x{}@{}Hz, scale={:.2}x)",
                        next_mode.width,
                        next_mode.height,
                        next_mode.refresh_hz,
                        next_mode.scale_factor
                    );
                }));
                eprintln!(
                    "kido-vmm: Wayland IPC display active ({dw}x{dh}@{refresh}Hz, scale={scale}x, output={}, fullscreen={})",
                    cfg.wayland_output.as_deref().unwrap_or("auto"),
                    cfg.wayland_fullscreen,
                );
                metal.set_display_sink(Arc::clone(&sink) as Arc<dyn DisplaySink>);
                ipc_display_sink = Some(sink);
            }
            if !gpu_pin_cpus.is_empty() {
                metal.set_gpu_pin_cpus(gpu_pin_cpus.clone());
            }
            let metal_spi = pci_intx_spi(3, 1);
            let metal_vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioMetalAdapter(Arc::clone(&metal))),
                Arc::clone(&mem),
                spi_mux.line(metal_spi, 3),
            ));
            metal.set_vpci(&metal_vpci);
            let shm_cfg = ShmBarConfig::new_in_window(
                bar_size,
                ecam.mmio64_base,
                ecam.mmio64_size,
                bar4_mapper as Arc<dyn crate::pci::ShmRegionMapper>,
            )?;
            pci_bus.add_virtio_device_with_shm(3, metal_vpci, Some(shm_cfg))?;
            if parsed_snap.is_some() {
                if let Some(ref rdir) = cfg.restore {
                    let restored_gpu = metal.restore_from_snapshot_dir(rdir)?;
                    if cfg.gpu && !restored_gpu {
                        return Err(
                            "--restore with --gpu requires metal-state.kmst in snapshot directory"
                                .to_string(),
                        );
                    }
                }
            } else if cfg.gpu {
                let effective_gpu_mib = if cfg.gpu_memory_explicit {
                    cfg.gpu_memory_mib
                } else {
                    let host_ram_mib = crate::memory::probe_host_ram_bytes()
                        .map(|b| usize::try_from(b >> 20).unwrap_or(usize::MAX));
                    default_linux_gpu_mib_for(cfg.memory_mib, host_ram_mib, Some(bar_size))
                };
                let shm_bytes = (effective_gpu_mib as u64) << 20;
                let req = AttachRequest {
                    spec: cfg.gpu_backend.clone(),
                    slot_id: Some(0),
                    memory_bytes: shm_bytes,
                    profile: cfg.gpu_profile.clone(),
                    ..Default::default()
                };
                if guest_is_apple_pv {
                    metal.start_initial_slot_async(req)?;
                } else {
                    metal.attach_initial_slot(req)?;
                }
            }
            metal_dev = Some(metal);
            4
        } else {
            3
        };

        let mut next_slot = extra_disk_slot_base;
        let mut pending_fs_workers: Option<(Arc<VirtioFs>, Arc<VirtioPciDevice>)> = None;
        if !cfg.shares.is_empty() {
            let fs = VirtioFs::new(DEFAULT_FS_TAG, &cfg.shares)?;
            let fs_slot = next_slot as u8;
            let fs_spi = pci_intx_spi(fs_slot, 1);
            let fs_vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioFsAdapter(Arc::clone(&fs))),
                Arc::clone(&mem),
                spi_mux.line(fs_spi, fs_slot as u32),
            ));
            pending_fs_workers = Some((Arc::clone(&fs), Arc::clone(&fs_vpci)));
            fs_dev.0 = Some(fs);
            pci_bus.add_virtio_device(fs_slot, fs_vpci)?;
            next_slot += 1;
        }

        for (i, spec) in cfg.extra_disks.iter().enumerate() {
            let dev_num = (next_slot + i) as u8;
            let blk = Arc::new(VirtioBlk::open(
                &spec.path,
                spec.read_only,
                cfg.disk_sync,
                disk_idx,
            )?);
            disk_sizes.push(blk.disk_bytes());
            disk_idx += 1;
            attach_kvm_blk(
                dev_num,
                blk,
                &mut pci_bus,
                &mut blk_dev,
                &mut pending_blk_workers,
            )?;
        }


        // Attach VirtIO 1.2 Sound (PCI 1af4:1059) on slot 23 when configured or in snapshot.
        let snap_has_sound = parsed_snap.as_ref().is_some_and(|p| {
            p.state.devices.pci.slots.iter().any(|s| {
                s.dev_num == PCI_SLOT_VIRTIO_SOUND && s.pci_device_id == PCI_DEVICE_VIRTIO_SOUND
            })
        });
        if let Some(audio_mode) = resolve_sound_slot_plan(
            parsed_snap.is_some(),
            cfg.audio,
            guest_is_apple_pv,
            web_display_srv.is_some() || ipc_display_sink.is_some(),
            cfg.kms_display.is_some(),
            snap_has_sound,
            cfg.isolation.is_hardened(),
        ) {
            let backend =
                create_audio_backend_with_ipc(audio_mode, cfg.audio_ipc_config().as_ref());
            let snd = VirtioSound::new(backend);
            let snd_spi = pci_intx_spi(PCI_SLOT_VIRTIO_SOUND, 1);
            let snd_vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioSoundAdapter(Arc::clone(&snd))),
                Arc::clone(&mem),
                spi_mux.line(snd_spi, PCI_SLOT_VIRTIO_SOUND as u32),
            ));
            snd.set_vpci(&snd_vpci);
            pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_SOUND, snd_vpci)?;
            sound_dev = Some(snd);
        }

        // Attach VirtIO 1.1 Input devices (keyboard + absolute tablet, plus relative mouse
        // when host evdev passthrough is configured) on slots 26..=28.
        let snap_has_input_slot = |slot: u8| -> bool {
            parsed_snap.as_ref().is_some_and(|p| {
                p.state.devices.pci.slots.iter().any(|s| {
                    s.dev_num == slot && s.pci_device_id == PCI_DEVICE_VIRTIO_INPUT
                })
            })
        };
        let prepared_evdev = if !cfg.input_evdev.is_empty() {
            prepare_evdev_devices(&cfg.input_evdev, cfg.input_evdev_grab)?
        } else {
            Vec::new()
        };
        let (attach_input_kbd, attach_input_tablet, attach_input_mouse) = resolve_input_slot_plan(
            parsed_snap.is_some(),
            web_display_srv.is_some() || ipc_display_sink.is_some(),
            cfg.kms_display.is_some(),
            !cfg.input_evdev.is_empty() || ipc_display_sink.is_some(),
            snap_has_input_slot(PCI_SLOT_VIRTIO_INPUT_KBD),
            snap_has_input_slot(PCI_SLOT_VIRTIO_INPUT_TABLET),
            snap_has_input_slot(PCI_SLOT_VIRTIO_INPUT_MOUSE),
        );

        let mut input_kbd_dev: Option<Arc<VirtioInput>> = None;
        let mut input_tablet_dev: Option<Arc<VirtioInput>> = None;
        let mut input_mouse_dev: Option<Arc<VirtioInput>> = None;
        if attach_input_kbd {
            let kbd = VirtioInput::keyboard();
            let kbd_spi = pci_intx_spi(PCI_SLOT_VIRTIO_INPUT_KBD, 1);
            let kbd_vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioInputAdapter(Arc::clone(&kbd))),
                Arc::clone(&mem),
                spi_mux.line(kbd_spi, PCI_SLOT_VIRTIO_INPUT_KBD as u32),
            ));
            kbd.set_vpci(&kbd_vpci);
            pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_INPUT_KBD, kbd_vpci)?;
            input_kbd_dev = Some(kbd);
        }
        if attach_input_tablet {
            let tablet = VirtioInput::tablet();
            let tab_spi = pci_intx_spi(PCI_SLOT_VIRTIO_INPUT_TABLET, 1);
            let tab_vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioInputAdapter(Arc::clone(&tablet))),
                Arc::clone(&mem),
                spi_mux.line(tab_spi, PCI_SLOT_VIRTIO_INPUT_TABLET as u32),
            ));
            tablet.set_vpci(&tab_vpci);
            pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_INPUT_TABLET, tab_vpci)?;
            input_tablet_dev = Some(tablet);
        }
        // Attach optional standard xHCI 1.1 USB controller at slot 24 when USB features are enabled.
        let usb_xhci_attached =
            attach_usb_xhci_if_enabled(&cfg, &mem, &spi_mux, &mut pci_bus, "kido-vmm")?;
        let (usb_xhci_dev, usb_hid_handle, usb_gamepad_handle) = match usb_xhci_attached {
            Some(a) => (Some(a.controller), a.hid_handle, a.gamepad_handle),
            None => (None, None, None),
        };

        if let Some(ref srv) = web_display_srv {
            if let Some(ref gp) = usb_gamepad_handle {
                bind_web_display_gamepad(srv, gp);
            }
            if let (Some(ref kbd), Some(ref tablet)) = (&input_kbd_dev, &input_tablet_dev) {
                let bridge = WebToVirtioBridge::new(Arc::clone(kbd), Arc::clone(tablet));
                let hid_for_web = usb_hid_handle.clone();
                let touch_down = Arc::new(AtomicBool::new(false));
                let scan_time = Arc::new(std::sync::atomic::AtomicU16::new(0));
                srv.input_queue().set_on_event(Arc::new(move |ev, w, h| {
                    bridge.handle_web_event(ev, w, h);
                    if let Some(ref hid) = hid_for_web {
                        forward_web_event_to_usb_hid(hid, &touch_down, &scan_time, ev, w, h);
                    }
                }));
            } else if parsed_snap.is_some() {
                eprintln!(
                    "kido-vmm: --web-display running display-only because restored snapshot has no VirtioInput PCI slots"
                );
            }
        }
        if attach_input_mouse {
            let mouse = VirtioInput::mouse();
            let mouse_spi = pci_intx_spi(PCI_SLOT_VIRTIO_INPUT_MOUSE, 1);
            let mouse_vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioInputAdapter(Arc::clone(&mouse))),
                Arc::clone(&mem),
                spi_mux.line(mouse_spi, PCI_SLOT_VIRTIO_INPUT_MOUSE as u32),
            ));
            mouse.set_vpci(&mouse_vpci);
            pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_INPUT_MOUSE, mouse_vpci)?;
            input_mouse_dev = Some(mouse);
        }
        if let Some(ref sink) = ipc_display_sink {
            sink.bind_virtio_inputs(
                input_kbd_dev.clone(),
                input_tablet_dev.clone(),
                input_mouse_dev.clone(),
            );
        }

        // Attach optional VirtioNPU at slot 29 when --npu is enabled.
        if cfg.npu {
            if pa_bits < 40 {
                return Err(format!(
                    "--npu requires at least 40-bit KVM IPA for 64-bit NPU shared memory BAR (got {pa_bits}-bit)"
                ));
            }
            let shm_bytes = (cfg.npu_memory_mib as u64) << 20;
            if shm_bytes > ecam.mmio64_size {
                return Err(format!(
                    "--npu-memory {} MiB exceeds 64-bit PCI MMIO window ({} MiB)",
                    cfg.npu_memory_mib,
                    ecam.mmio64_size >> 20
                ));
            }
            let shm = ShmBacking::new_memfd(shm_bytes)?;
            let shm_mapper = vm.shm_mapper(KVM_SLOT_VIRTIO_NPU, Arc::clone(&shm), false);
            let dirty_sync: Arc<dyn ShmDirtySync> = Arc::clone(&shm_mapper) as Arc<dyn ShmDirtySync>;
            let npu = VirtioNpu::spawn_linux(shm, cfg.npu_worker.as_deref(), Some(dirty_sync))?;
            let npu_spi = pci_intx_spi(PCI_SLOT_VIRTIO_NPU, 1);
            let npu_vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioNpuAdapter(Arc::clone(&npu))),
                Arc::clone(&mem),
                spi_mux.line(npu_spi, PCI_SLOT_VIRTIO_NPU as u32),
            ));
            npu.set_vpci(&npu_vpci);
            let shm_cfg = ShmBarConfig::new_in_window(
                shm_bytes,
                ecam.mmio64_base,
                ecam.mmio64_size,
                shm_mapper as Arc<dyn crate::pci::ShmRegionMapper>,
            )?;
            pci_bus.add_virtio_device_with_shm(PCI_SLOT_VIRTIO_NPU, npu_vpci, Some(shm_cfg))?;
            npu_dev = Some(npu);
        }


        // Attach optional Linux vhost-vsock at slot 30 only when requested (or present in snapshot).
        let snap_has_vsock = parsed_snap.as_ref().is_some_and(|p| {
            p.state.devices.pci.slots.iter().any(|s| {
                s.dev_num == PCI_SLOT_VIRTIO_VSOCK && s.pci_device_id == PCI_DEVICE_VIRTIO_VSOCK
            })
        });
        if parsed_snap.is_some() && !snap_has_vsock && cfg.vsock_cid.is_some() {
            return Err(
                "--vsock-cid cannot be added when restoring a snapshot created without virtio-vsock"
                    .to_string(),
            );
        }
        if snap_has_vsock && cfg.vsock_cid.is_none() {
            return Err(
                "snapshot includes virtio-vsock; pass --vsock-cid <CID> to restore".to_string(),
            );
        }
        let mut vsock_vpci: Option<Arc<VirtioPciDevice>> = None;
        if let Some(cid) = cfg.vsock_cid {
            // Apply final host I/O affinity around VHOST_SET_OWNER so the kernel `vhost-$pid`
            // worker never inherits temporary P-core restore affinity onto guest vCPU cores.
            if defer_io_pin_after_restore && !final_io_mask.is_empty() {
                let _ = crate::affinity::pin_current_thread(&final_io_mask);
            }
            let vsock = VirtioVsock::open_linux(cid, &mem)?;
            if defer_io_pin_after_restore {
                let perf_cpus = cpu_topo.performance_cpus_ranked();
                if !perf_cpus.is_empty() {
                    let _ = crate::affinity::pin_current_thread(&perf_cpus);
                }
            }
            let vsock_spi = pci_intx_spi(PCI_SLOT_VIRTIO_VSOCK, 1);
            let vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioVsockAdapter(Arc::clone(&vsock))),
                Arc::clone(&mem),
                spi_mux.line(vsock_spi, PCI_SLOT_VIRTIO_VSOCK as u32),
            ));
            let vsock_ioevents = if let Some([rx_efd, tx_efd]) = vsock.kick_eventfds() {
                let backend = vm.ioevent_backend();
                vec![
                    crate::pci::SlotNotifyIoevent {
                        queue_index: 0,
                        event_fd: rx_efd,
                        backend: Arc::clone(&backend),
                    },
                    crate::pci::SlotNotifyIoevent {
                        queue_index: 1,
                        event_fd: tx_efd,
                        backend,
                    },
                ]
            } else {
                Vec::new()
            };
            pci_bus.add_virtio_device_with_ioevents(
                PCI_SLOT_VIRTIO_VSOCK,
                Arc::clone(&vpci),
                vsock_ioevents,
            )?;
            vsock_vpci = Some(vpci);
            vsock_dev = Some(vsock);
        }

        // Attach virtio-rng at slot 31 on cold boot, and on restore whenever the snapshot includes it.
        let attach_rng = match parsed_snap {
            None => true,
            Some(ref p) => p
                .state
                .devices
                .pci
                .slots
                .iter()
                .any(|s| s.dev_num == PCI_SLOT_VIRTIO_RNG && s.pci_device_id == PCI_DEVICE_VIRTIO_RNG),
        };
        let rng_vpci = if attach_rng {
            let rng = VirtioRng::new()?;
            if parsed_snap.is_some() {
                rng.reseed_for_fork()?;
            }
            let rng_spi = pci_intx_spi(PCI_SLOT_VIRTIO_RNG, 1);
            let vpci = Arc::new(VirtioPciDevice::new(
                Box::new(rng),
                Arc::clone(&mem),
                spi_mux.line(rng_spi, PCI_SLOT_VIRTIO_RNG as u32),
            ));
            pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_RNG, Arc::clone(&vpci))?;
            Some(vpci)
        } else {
            None
        };

        let mut virtio_inputs: Vec<(u8, Arc<VirtioInput>)> = Vec::new();
        if let Some(ref kbd) = input_kbd_dev {
            virtio_inputs.push((PCI_SLOT_VIRTIO_INPUT_KBD, Arc::clone(kbd)));
        }
        if let Some(ref tab) = input_tablet_dev {
            virtio_inputs.push((PCI_SLOT_VIRTIO_INPUT_TABLET, Arc::clone(tab)));
        }
        if let Some(ref mouse) = input_mouse_dev {
            virtio_inputs.push((PCI_SLOT_VIRTIO_INPUT_MOUSE, Arc::clone(mouse)));
        }

        let virtio_sound = sound_dev
            .as_ref()
            .map(|snd| (PCI_SLOT_VIRTIO_SOUND, Arc::clone(snd)));

        let pci_bus = Arc::new(pci_bus);

        let vmgenid = prepare_vmgenid(
            parsed_snap.as_ref(),
            cold_vmgenid,
            &mem,
            device_mac,
            cfg.vsock_cid,
            guest_is_apple_pv,
        )?;

        if let Some(ref parsed) = parsed_snap {
            let snap = &parsed.state;
            if disk_sizes != snap.meta.disk_sizes {
                return Err(format!(
                    "restored disk layout mismatch: snapshot {:?}, attached {:?}",
                    snap.meta.disk_sizes, disk_sizes
                ));
            }
            spi_mux.restore(snap.devices.spi_sources);
            pl011.restore(&snap.devices.pl011)?;
            pl031.restore(&snap.devices.pl031);
            pci_bus.restore(&snap.devices.pci)?;
            restore_virtio_inputs(&virtio_inputs, &snap.devices.virtio_inputs)?;
            restore_virtio_sound(virtio_sound.as_ref(), snap.devices.virtio_sound.as_ref())?;
            vm.restore_state_with_its(snap, parsed.vgic_its.as_ref())?;
            // Reconcile SpiMux asserted sources with KVM vGIC line levels unconditionally
            // so SpiMux never stays out of sync with vGIC on GICv3 or GICv2 restores.
            spi_mux.sync_active_levels();
            // Assert edge-triggered VMGenID SPI strictly after vGIC restore so the guest
            // kernel's vmgenid driver runs add_vmfork_randomness() immediately on resume.
            if let Some(ref vg) = vmgenid {
                vg.notify_guest(&vm)?;
            }
            // Kick VirtioNet TX queue 1 on restore so any pre-snapshot avail descriptors
            // behind EVENT_IDX are drained in bounded slices once NetEngine starts.
            if let Some(ref efd) = net_tx_ioevent_fd {
                use std::os::unix::io::AsRawFd;
                let one: u64 = 1;
                let _ = unsafe {
                    libc::write(
                        efd.as_raw_fd(),
                        (&one as *const u64).cast::<libc::c_void>(),
                        std::mem::size_of::<u64>(),
                    )
                };
            } else if net_vpci.inject_queue_bounded(1, 1) {
                net_channel.set_tx_budget_paused();
            }
            // Push fresh 64-byte CSPRNG entropy into any queued virtio-rng descriptor immediately.
            if let Some(ref vpci) = rng_vpci {
                vpci.inject_queue(0);
            }
            // Inject VIRTIO_VSOCK_EVENT_TRANSPORT_RESET into event queue 2 after vGIC restore
            // so the guest reloads guest_cid and resets stale pre-snapshot sockets.
            if let (Some(ref vsock), Some(ref vpci)) = (&vsock_dev, &vsock_vpci) {
                vpci.inject_queue(VSOCK_EVENT_QUEUE);
                if vsock.has_pending_transport_reset() {
                    eprintln!(
                        "kido-vmm: virtio-vsock event queue has no available buffers at restore; deferring TRANSPORT_RESET"
                    );
                }
            }
        }

        let mut mmio_bus = MmioBus::new(
            Arc::clone(&pl011),
            Arc::clone(&pl031),
            Arc::clone(&pci_bus),
            ecam,
        );
        if let Some(ref frame) = gicv2m_frame {
            mmio_bus = mmio_bus.with_gicv2m(Arc::clone(frame));
        }
        if let Some(ref nvram) = vma2_nvram {
            mmio_bus = mmio_bus.with_vma2_nvram(Arc::clone(nvram));
        }
        if let Some(ref vg) = vmgenid {
            mmio_bus = mmio_bus.with_vmgenid(Arc::clone(vg));
        }
        let mmio = Arc::new(mmio_bus);

        // Bind control.sock (or adopt pre-connected --control-fd, skipping filesystem socket
        // completely) BEFORE Landlock/seccomp and BEFORE spawning worker threads so all worker
        // threads inherit both Landlock and seccomp-bpf confinement.
        let control_peer_pid = resolve_control_peer_pid(
            cfg.control_peer_pid,
            cfg.isolation.is_hardened(),
            cfg.control_fd.is_none() && cfg.control_sock.is_some(),
        )?;
        let (ctrl_listener, ctrl_stream, active_control_sock) = match cfg.control_fd {
            Some(fd) => (None, Some(take_control_fd_stream(fd)?), None),
            None => match cfg.control_sock {
                Some(ref p) => (Some(bind_control_socket(p)?), None, Some(p.clone())),
                None => (None, None, None),
            },
        };
        let has_aux_workers = npu_dev.is_some() || cfg.npu || cfg.npu_worker.is_some();
        if should_apply_linux_confinement(
            cfg.isolation,
            metal_dev.is_some(),
            cfg.gpu,
            cfg.gpu_worker.is_some(),
            has_aux_workers,
        )? {
            let mut landlock_policy = collect_vmm_landlock_policy(&cfg);
            let sound_uses_host_dev = sound_dev
                .as_ref()
                .is_some_and(|s| s.uses_host_device_nodes());
            apply_host_audio_landlock_policy(
                &mut landlock_policy,
                sound_uses_host_dev,
                cfg.isolation.is_hardened(),
            );
            prepare_audio_ipc_landlock_policy(
                &mut landlock_policy,
                cfg.audio_ipc.as_deref(),
                cfg.isolation.is_hardened(),
            )?;
            apply_landlock_filesystem_confinement_for_profile(cfg.isolation, &landlock_policy)?;
            apply_seccomp_filter_for_profile(
                cfg.isolation,
                SeccompConfig {
                    allow_virtio_fs: !cfg.shares.is_empty(),
                    allow_notify: pending_notify.is_some(),
                    allow_host_net: !cfg.no_host_net,
                    self_pid: 0,
                },
            )?;
        }

        // Switch main/I/O thread onto the final host I/O mask before spawning worker threads
        // when snapshot restore ran on performance cores above.
        if defer_io_pin_after_restore && !final_io_mask.is_empty() {
            let _ = crate::affinity::pin_current_thread(&final_io_mask);
        }

        // Spawn all worker threads strictly after Landlock and seccomp-bpf confinement so
        // every thread inherits the full ruleset (Landlock has no TSYNC flag).
        if let Some(prepared) = pending_notify.take() {
            match prepared.spawn() {
                Ok(h) => notify_handle = Some(h),
                Err(e) => eprintln!("kido-vmm: notifications off: {e}"),
            }
        }
        if let (Some(ref vsock), Some(ref vpci)) = (&vsock_dev, &vsock_vpci) {
            if let Some([rx_call, tx_call]) = vsock.call_eventfds() {
                let vsock_rx = Arc::clone(vsock);
                vpci.attach_queue_irqfd(
                    0,
                    rx_call,
                    Arc::new(move |bound| vsock_rx.set_irqfd_bound(0, bound)),
                );
                let vsock_tx = Arc::clone(vsock);
                vpci.attach_queue_irqfd(
                    1,
                    tx_call,
                    Arc::new(move |bound| vsock_tx.set_irqfd_bound(1, bound)),
                );
            }
            vsock.attach_vpci(vpci);
        }
        for (blk, blk_vpci, blk_worker_cfg) in &pending_blk_workers {
            blk.start_workers_with_config(
                Arc::clone(blk_vpci),
                Arc::clone(&mem),
                *blk_worker_cfg,
            )?;
        }
        if let Some((ref fs, ref fs_vpci)) = pending_fs_workers {
            fs.start_workers(Arc::clone(fs_vpci), Arc::clone(&mem))?;
        }
        if let Some(ref snd) = sound_dev {
            snd.start_worker()?;
        }
        if !prepared_evdev.is_empty() {
            if let (Some(kbd), Some(tab), Some(mouse)) =
                (input_kbd_dev, input_tablet_dev, input_mouse_dev)
            {
                evdev_pool = Some(spawn_evdev_readers(prepared_evdev, kbd, tab, mouse)?);
            }
        }
        let usb_xhci_poller = match usb_xhci_dev {
            Some(ref xhci) => Some(xhci.spawn_async_poller()?),
            None => None,
        };
        let net_shutdown = Arc::new(AtomicBool::new(false));
        let (net_pause, net_handle) = net_engine.spawn(Arc::clone(&net_shutdown))?;

        Ok((
            vcpu_pin_masks,
            disk_sizes,
            root_blk_arc,
            spi_mux,
            pl011,
            pl031,
            pci_bus,
            mmio,
            ctrl_listener,
            ctrl_stream,
            active_control_sock,
            control_peer_pid,
            net_shutdown,
            net_pause,
            net_handle,
            guest_is_apple_pv,
            virtio_inputs,
            virtio_sound,
            usb_xhci_poller,
            usb_hid_handle,
            usb_gamepad_handle,
            vmgenid,
        ))
    })();
    drop(parsed_snap);

    let (
        vcpu_pin_masks,
        disk_sizes,
        root_blk_arc,
        spi_mux,
        pl011,
        pl031,
        pci_bus,
        mmio,
        ctrl_listener,
        ctrl_stream,
        active_control_sock,
        control_peer_pid,
        net_shutdown,
        net_pause,
        net_handle,
        guest_is_apple_pv,
        virtio_inputs,
        virtio_sound,
        mut usb_xhci_poller,
        _usb_hid_handle,
        _usb_gamepad_handle,
        vmgenid,
    ) = match pre_run {
        Ok(v) => v,
        Err(e) => {
            if cfg.control_fd.is_none() {
                if let Some(ref p) = cfg.control_sock {
                    let _ = std::fs::remove_file(p);
                }
            }
            blk_dev.shutdown_all();
            if let Some(fs) = fs_dev.0.take() {
                fs.shutdown();
            }
            if let Some(nh) = notify_handle.take() {
                nh.shutdown();
            }
            if let Some(metal) = metal_dev.take() {
                metal.shutdown();
            }
            if let Some(wd) = web_display_srv.take() {
                wd.shutdown();
            }
            if let Some(ipc_disp) = ipc_display_sink.take() {
                ipc_disp.shutdown();
            }
            if let Some(snd) = sound_dev.take() {
                snd.shutdown();
            }
            if let Some(mut ep) = evdev_pool.take() {
                ep.shutdown();
            }
            drop(npu_dev.take());
            if let Some(vsock) = vsock_dev.take() {
                vsock.shutdown();
            }
            drop(sig_fd);
            return Err(report_startup_err(
                &mut ready_fd,
                cfg.state_file.as_deref(),
                e,
            ));
        }
    };

    write_state(cfg.state_file.as_deref(), "running");
    let state_pause = cfg.state_file.clone();
    let state_resume = cfg.state_file.clone();
    let pci_pause = Arc::clone(&pci_bus);
    let pci_resume = Arc::clone(&pci_bus);
    let pl011_pause = Arc::clone(&pl011);
    let net_on_pause = Arc::clone(&net_pause);
    let net_on_resume = Arc::clone(&net_pause);
    let vsock_on_pause = vsock_dev.clone();
    let vsock_on_resume = vsock_dev.clone();
    let metal_on_resume = metal_dev.clone();

    let cold_only_reason = cfg
        .vma2
        .enabled
        .then_some("--apple-vma2 supports cold single-node boot only in this build");
    let snapshot_block_reason: Option<&'static str> = if let Some(reason) = cold_only_reason {
        Some(reason)
    } else if !cfg.shares.is_empty() {
        Some("cannot snapshot VM with live virtio-fs shares")
    } else if cfg.wants_usb_xhci() {
        Some("cannot snapshot VM with live xHCI USB controller")
    } else {
        None
    };

    let snap_ctx = SnapshotContext {
        control_sock: active_control_sock,
        ctrl_listener,
        ctrl_stream,
        control_peer_pid,
        allow_snapshot: snapshot_block_reason.is_none(),
        snapshot_block_reason,
        cold_only_reason,
        mem: Arc::clone(&mem),
        parent_ram,
        ecam,
        net_pause: Arc::clone(&net_pause),
        disk_sizes,
        root_blk: root_blk_arc,
        spi_mux: Arc::clone(&spi_mux),
        pl011: Arc::clone(&pl011),
        pl031: Arc::clone(&pl031),
        pci_bus: Arc::clone(&pci_bus),
        ready_msg,
        metal: metal_dev.clone(),
        vsock: vsock_dev.clone(),
        virtio_inputs,
        virtio_sound,
        vmgenid,
    };

    let pl011_stdin_thread = spawn_pl011_stdin_rx(guest_is_apple_pv, &cfg, &pl011, &net_shutdown);

    let res = vm.run(
        mmio,
        &vcpu_pin_masks,
        &sig_fd,
        snap_ctx,
        &mut ready_fd,
        move || {
            if let Some(ref v) = vsock_on_pause {
                let _ = v.stop_running();
            }
            pci_pause.pause_msix_irqfds();
            if let Some(ref v) = vsock_on_pause {
                v.quiesce_irq_thread();
            }
            net_on_pause.pause();
            pci_pause.flush_all();
            pl011_pause.flush();
            write_state(state_pause.as_deref(), "paused");
        },
        move || {
            pci_resume.resume_msix_irqfds();
            net_on_resume.resume();
            if let Some(ref v) = vsock_on_resume {
                v.resume();
            }
            if let Some(ref m) = metal_on_resume {
                m.resume_display_after_snapshot();
            }
            write_state(state_resume.as_deref(), "running");
        },
    );

    net_shutdown.store(true, Ordering::Release);
    if let Some(p) = usb_xhci_poller.take() {
        p.shutdown();
    }
    if let Some(h) = pl011_stdin_thread {
        let _ = h.join();
    }
    net_pause.wake_shutdown();
    let _ = net_handle.join();
    blk_dev.shutdown_all();
    if let Some(fs) = fs_dev.0.take() {
        fs.shutdown();
    }
    if let Some(nh) = notify_handle.take() {
        nh.shutdown();
    }
    if let Some(metal) = metal_dev.take() {
        metal.shutdown();
    }
    if let Some(wd) = web_display_srv.take() {
        wd.shutdown();
    }
    if let Some(ipc_disp) = ipc_display_sink.take() {
        ipc_disp.shutdown();
    }
    if let Some(snd) = sound_dev.take() {
        snd.shutdown();
    }
    if let Some(mut ep) = evdev_pool.take() {
        ep.shutdown();
    }
    drop(npu_dev.take());
    if let Some(vsock) = vsock_dev.take() {
        vsock.shutdown();
    }
    drop(sig_fd);

    pci_bus.flush_all();
    if let Some(ref nvram) = vma2_nvram {
        if let Err(e) = nvram.flush_if_dirty() {
            eprintln!("kido-vmm: final vma2 nvram flush failed: {e}");
        }
    }
    if guest_is_apple_pv {
        if let Some(summary) = pci_bus.msix_bus_summary() {
            eprintln!("[kido-vmm] pcie summary: {summary}");
            let nm = net_pause.metrics().snapshot();
            let gmac = net_pause.guest_mac();
            eprintln!(
                "[kido-vmm] net summary: tx_pkts={} rx_pkts={} tx_pub={} rx_pub={} in_tx={} in_rx={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                nm.tx_packets,
                nm.rx_packets,
                nm.tx_bytes_public,
                nm.rx_bytes_public,
                nm.inbound_tx_bytes,
                nm.inbound_rx_bytes,
                gmac[0], gmac[1], gmac[2], gmac[3], gmac[4], gmac[5],
            );
        }
    }
    pl011.flush();

    match res {
        Ok(()) => {
            write_state(cfg.state_file.as_deref(), "stopped");
            Ok(())
        }
        Err(e) => Err(report_startup_err(
            &mut ready_fd,
            cfg.state_file.as_deref(),
            e,
        )),
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn run_hvf_slot_wait(mut cfg: CliConfig, ctrl_raw_fd: RawFd) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    use std::sync::Arc;

    use crate::boot::{decode_pa_bits, ecam_layout_for_ram};
    use crate::hardening::{
        apply_baseline_process_hardening, apply_early_slot_strict_hardening,
        apply_isolation_hardening,
    };
    use crate::hvf::{
        setup_control_signal_pipe, validate_slot_hvf_ipa_granule, wait_hvf_slot_ctrl_or_signal,
        HvfVm, HvfVmOptions, SlotWaitEvent,
    };
    use crate::memory::{file_identity_of_file, MemoryMappingOptions, ReservedMemory, RAM_BASE};
    use crate::slot::{format_slot_ready_with_ipa_granule, recv_slot_claim, write_fd_line};
    use crate::snapshot::{current_host_page_size, ParsedSnapshot, ARCH_HVF_AARCH64};

    raise_nofile_limit();
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    let mut ctrl_fd = Some(take_passed_fd(ctrl_raw_fd));
    apply_early_slot_strict_hardening()
        .map_err(|e| report_startup_err(&mut ctrl_fd, None, e))?;
    let sig_pipe = setup_control_signal_pipe()
        .map_err(|e| report_startup_err(&mut ctrl_fd, None, e))?;

    let max_ram_bytes = cfg.max_ram_mib * 1024 * 1024;
    let reserved = ReservedMemory::reserve(RAM_BASE, max_ram_bytes).map_err(|e| {
        report_startup_err(
            &mut ctrl_fd,
            None,
            format!("reserve slot VA hole ({} MiB): {e}", cfg.max_ram_mib),
        )
    })?;
    let hvf_opts = HvfVmOptions {
        tso: cfg.tso,
        ipa_granule: cfg.ipa_granule,
    };
    let mut vm = HvfVm::create_empty_slot_with_options(cfg.cpus, hvf_opts)
        .map_err(|e| report_startup_err(&mut ctrl_fd, None, e))?;
    let page_size = current_host_page_size();
    let ready_line = format_slot_ready_with_ipa_granule(
        cfg.cpus,
        "v3",
        vm.ipa_bits(),
        page_size,
        cfg.max_ram_mib,
        vm.ipa_granule().as_str(),
    );
    write_fd_line(ctrl_fd.as_ref().unwrap().as_raw_fd(), &ready_line)?;

    // Poll ctrl_fd alongside sig_pipe so SIGTERM/SIGINT cleanly wakes idle warm slots.
    match wait_hvf_slot_ctrl_or_signal(ctrl_fd.as_ref().unwrap().as_raw_fd(), &sig_pipe)
        .map_err(|e| report_startup_err(&mut ctrl_fd, None, e))?
    {
        SlotWaitEvent::Shutdown => return Ok(()),
        SlotWaitEvent::CtrlReady => {}
    }

    // Wait for exactly ONE Claim over ctrl_fd; on EOF (daemon shutdown) exit cleanly.
    let received = match recv_slot_claim(ctrl_fd.as_ref().unwrap().as_raw_fd(), cfg.console_max) {
        Ok(Some(c)) => c,
        Ok(None) => return Ok(()),
        Err(e) => return Err(report_startup_err(&mut ctrl_fd, None, e)),
    };

    let claim = received.claim;
    let (claim_work_dir, claim_parent_ram, eff_isolation) =
        match apply_slot_claim(&mut cfg, claim) {
            Ok(v) => v,
            Err(e) => return Err(report_startup_err(&mut ctrl_fd, None, e)),
        };

    let mut chdir_done = claim_work_dir.is_none();
    let setup = (|| -> Result<_, String> {
        if cfg.vsock_cid.is_some() {
            return Err("--vsock-cid (vhost-vsock) is only supported on Linux KVM".to_string());
        }
        if let Some(ref work_dir) = claim_work_dir {
            std::env::set_current_dir(work_dir)
                .map_err(|e| format!("chdir '{}': {e}", work_dir.display()))?;
            chdir_done = true;
        }
        if eff_isolation.is_hardened() {
            apply_isolation_hardening(eff_isolation, cfg.core_sched_share_pid)?;
        } else {
            apply_baseline_process_hardening()?;
        }

        let parsed = ParsedSnapshot::load_from_fds(received.state_file, received.hotset_file)?;
        if parsed.state.meta.arch_id != ARCH_HVF_AARCH64 {
            return Err(format!(
                "snapshot arch {} is not macOS HVF ARM64 ({ARCH_HVF_AARCH64})",
                parsed.state.meta.arch_id
            ));
        }
        if parsed.state.meta.host_page_size != page_size {
            return Err(format!(
                "snapshot host page size {} does not match current host page size {page_size}",
                parsed.state.meta.host_page_size
            ));
        }
        if parsed.state.meta.num_cpus as usize != cfg.cpus {
            return Err(format!(
                "slot has {} vCPUs, snapshot requires {}",
                cfg.cpus, parsed.state.meta.num_cpus
            ));
        }
        if parsed.state.meta.gic_version != vm.gic_version() {
            return Err(format!(
                "slot GIC {:?} does not match snapshot {:?}",
                vm.gic_version(),
                parsed.state.meta.gic_version
            ));
        }
        if parsed.state.meta.ipa_bits > vm.ipa_bits() {
            return Err(format!(
                "snapshot requires {}-bit IPA, slot has {}-bit IPA",
                parsed.state.meta.ipa_bits,
                vm.ipa_bits()
            ));
        }
        validate_slot_hvf_ipa_granule(vm.ipa_granule(), parsed.state.devices.hvf_meta)?;

        let ram_size = usize::try_from(parsed.state.meta.ram_size)
            .map_err(|_| "snapshot RAM size overflows usize".to_string())?;
        let ram_meta = received
            .ram_file
            .metadata()
            .map_err(|e| format!("stat claimed ram_fd: {e}"))?;
        if !ram_meta.is_file() || ram_meta.len() != ram_size as u64 {
            return Err(format!(
                "claimed ram_fd invalid length {} (expected {ram_size})",
                ram_meta.len()
            ));
        }

        let parent_ram = claim_parent_ram
            .clone()
            .map(|p| (p, file_identity_of_file(&received.ram_file)));
        let map_opts =
            MemoryMappingOptions::fork_restore(cfg.hugepages, eff_isolation).with_thp(cfg.thp);
        let mem = Arc::new(reserved.map_private_fixed(
            received.ram_file.as_raw_fd(),
            ram_size,
            map_opts,
        )?);
        if let Some(ref p) = claim_parent_ram {
            if !map_opts.isolation.is_hardened() {
                let _ = mem.apply_ram_weave_for_ram_path(p, map_opts)?;
            } else if !map_opts.isolation.forces_anonymous_ram() {
                if let Some(snap_dir) = p.parent() {
                    let _ = mem.apply_ram_weave_for_ram_path_in_root(p, snap_dir, map_opts)?;
                }
            }
        }
        if let Some(ref hotset) = parsed.hotset {
            mem.advise_hot_extents_fd(received.ram_file.as_raw_fd(), &hotset.extents);
            let _ = mem.prefault_hotset_sync_bounded(
                &hotset.extents,
                crate::memory::SYNC_HOTSET_PREFAULT_MAX_BYTES,
            );
        }
        drop(received.ram_file);

        let pa_bits = decode_pa_bits(vm.id_aa64mmfr0_el1()).min(vm.ipa_bits());
        let ecam = ecam_layout_for_ram(pa_bits, mem.end())?;
        if ecam.base != parsed.state.meta.ecam_base || ecam.size != parsed.state.meta.ecam_size {
            return Err(format!(
                "snapshot ECAM {:#x}+{:#x} does not match host ECAM {:#x}+{:#x}",
                parsed.state.meta.ecam_base, parsed.state.meta.ecam_size, ecam.base, ecam.size
            ));
        }
        let ecam_end = ecam
            .base
            .checked_add(ecam.size)
            .ok_or_else(|| "ECAM address overflow".to_string())?;
        if mem.base() < ecam_end && mem.end() > ecam.base {
            return Err(format!(
                "guest RAM {:#x}..{:#x} overlaps PCIe ECAM {:#x}..{:#x}",
                mem.base(),
                mem.end(),
                ecam.base,
                ecam_end
            ));
        }

        vm.attach_memory(Arc::clone(&mem))?;
        Ok((mem, ecam, parsed, parent_ram))
    })();

    let (mem, ecam, parsed, parent_ram) = match setup {
        Ok(v) => v,
        Err(e) => {
            let state_path = if chdir_done {
                cfg.state_file.as_deref()
            } else {
                None
            };
            return Err(report_startup_err(&mut ctrl_fd, state_path, e));
        }
    };

    let state_file = cfg.state_file.clone();
    match run_prepared_hvf_vm(
        cfg,
        sig_pipe,
        mem,
        vm,
        ecam,
        Some(parsed),
        parent_ram,
        None,
        None,
        &mut ctrl_fd,
        "CLAIMED ok\n",
    ) {
        Ok(()) => Ok(()),
        Err(e) => Err(report_startup_err(&mut ctrl_fd, state_file.as_deref(), e)),
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn run_vm(cfg: CliConfig) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    use std::sync::Arc;

    use crate::boot::{
        build_fdt, decode_pa_bits, ecam_layout_for_ram, load_kernel_and_initrd,
        read_urandom_seed, write_fdt_to_ram, zeroize_bytes, FdtConfig,
    };
    use crate::hardening::{apply_baseline_process_hardening, apply_isolation_hardening};
    use crate::hvf::{setup_control_signal_pipe, HvfVm, HvfVmOptions};
    use crate::memory::{file_identity_of_file, GuestMemory, MemoryMappingOptions, RAM_BASE};
    use crate::snapshot::{
        current_host_page_size, ParsedSnapshot, SnapshotDir, ARCH_HVF_AARCH64, RAM_FILE_NAME,
    };

    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    crate::hvf_qos::init_process();
    crate::hvf_qos::apply_role(crate::hvf_qos::QosRole::PrimaryCompute);
    if cfg.kms_display.is_some() {
        let mut ready_fd = cfg.ready_fd.map(take_passed_fd);
        return Err(report_startup_err(
            &mut ready_fd,
            cfg.state_file.as_deref(),
            "--kms-display is only supported on Linux KVM".to_string(),
        ));
    }
    if cfg.wayland_display || cfg.display_ipc.is_some() {
        let mut ready_fd = cfg.ready_fd.map(take_passed_fd);
        return Err(report_startup_err(
            &mut ready_fd,
            cfg.state_file.as_deref(),
            "--wayland-display/--display-ipc is only supported on Linux KVM".to_string(),
        ));
    }
    if cfg.npu {
        let mut ready_fd = cfg.ready_fd.map(take_passed_fd);
        return Err(report_startup_err(
            &mut ready_fd,
            cfg.state_file.as_deref(),
            "--npu (VirtioNPU) is only supported on Linux KVM".to_string(),
        ));
    }
    if cfg.vsock_cid.is_some() {
        let mut ready_fd = cfg.ready_fd.map(take_passed_fd);
        return Err(report_startup_err(
            &mut ready_fd,
            cfg.state_file.as_deref(),
            "--vsock-cid (vhost-vsock) is only supported on Linux KVM".to_string(),
        ));
    }
    if let Some(ctrl_fd) = cfg.slot_wait_fd {
        return run_hvf_slot_wait(cfg, ctrl_fd);
    }

    raise_nofile_limit();

    let mut ready_fd = cfg.ready_fd.map(take_passed_fd);
    let state_file = cfg.state_file.clone();

    write_state(state_file.as_deref(), "starting");
    let res = (|| -> Result<(), String> {
        if cfg.isolation.is_hardened() {
            apply_isolation_hardening(cfg.isolation, cfg.core_sched_share_pid)?;
        } else {
            apply_baseline_process_hardening()?;
        }
        let sig_pipe = setup_control_signal_pipe()?;
        let mut cold_vma2_nvram: Option<std::sync::Arc<crate::vma2::nvram::Vma2Nvram>> = None;
        let (mem, vm, ecam, parsed_snap, parent_ram, cold_vmgenid) = 'boot: {
            if let Some(ref snap_dir_path) = cfg.restore {
                let snap_dir = SnapshotDir::open_readonly(snap_dir_path)?;
                let parsed = ParsedSnapshot::load_from_dir(&snap_dir)?;
                if parsed.state.meta.arch_id != ARCH_HVF_AARCH64 {
                    return Err(format!(
                        "snapshot arch {} is not macOS HVF ARM64 ({ARCH_HVF_AARCH64})",
                        parsed.state.meta.arch_id
                    ));
                }
                let cur_page = current_host_page_size();
                if parsed.state.meta.host_page_size != cur_page {
                    return Err(format!(
                        "snapshot host page size {} does not match current host page size {cur_page}",
                        parsed.state.meta.host_page_size
                    ));
                }
                let restore_granule = crate::hvf::resolve_restore_hvf_ipa_granule(
                    cfg.ipa_granule,
                    parsed.state.devices.hvf_meta,
                )?;
                let ram_size = usize::try_from(parsed.state.meta.ram_size)
                    .map_err(|_| "snapshot RAM size overflows usize".to_string())?;
                let ram_file = snap_dir
                    .open_file_ro(RAM_FILE_NAME)
                    .map_err(|e| format!("open snapshot '{RAM_FILE_NAME}': {e}"))?;
                let ram_path = snap_dir_path.join(RAM_FILE_NAME);
                let parent_ram = Some((ram_path.clone(), file_identity_of_file(&ram_file)));
                let map_opts = MemoryMappingOptions::fork_restore(cfg.hugepages, cfg.isolation)
                    .with_thp(cfg.thp);
                let mem = Arc::new(GuestMemory::map_private_opened_file(
                    parsed.state.meta.ram_base,
                    &ram_file,
                    ram_size,
                    map_opts,
                )?);
                if !map_opts.isolation.is_hardened() {
                    let _ = mem.apply_ram_weave_for_ram_path(&ram_path, map_opts)?;
                } else if !map_opts.isolation.forces_anonymous_ram() {
                    let _ = mem.apply_ram_weave_for_ram_path_in_root(
                        &ram_path,
                        snap_dir_path,
                        map_opts,
                    )?;
                }
                if let Some(ref hotset) = parsed.hotset {
                    mem.advise_hot_extents_fd(ram_file.as_raw_fd(), &hotset.extents);
                    let _ = mem.prefault_hotset_sync_bounded(
                        &hotset.extents,
                        crate::memory::SYNC_HOTSET_PREFAULT_MAX_BYTES,
                    );
                }
                drop(ram_file);
                drop(snap_dir);

                let hvf_opts = HvfVmOptions {
                    tso: cfg.tso,
                    ipa_granule: restore_granule,
                };
                let mut vm = HvfVm::create_empty_for_restore_with_options(
                    parsed.state.meta.num_cpus as usize,
                    parsed.state.meta.ipa_bits,
                    hvf_opts,
                )?;
                let pa_bits = decode_pa_bits(vm.id_aa64mmfr0_el1()).min(vm.ipa_bits());
                let ecam = ecam_layout_for_ram(pa_bits, mem.end())?;
                if ecam.base != parsed.state.meta.ecam_base
                    || ecam.size != parsed.state.meta.ecam_size
                {
                    return Err(format!(
                        "snapshot ECAM {:#x}+{:#x} does not match host ECAM {:#x}+{:#x}",
                        parsed.state.meta.ecam_base,
                        parsed.state.meta.ecam_size,
                        ecam.base,
                        ecam.size
                    ));
                }
                let ecam_end = ecam
                    .base
                    .checked_add(ecam.size)
                    .ok_or_else(|| "ECAM address overflow".to_string())?;
                if mem.base() < ecam_end && mem.end() > ecam.base {
                    return Err(format!(
                        "guest RAM {:#x}..{:#x} overlaps PCIe ECAM {:#x}..{:#x}",
                        mem.base(),
                        mem.end(),
                        ecam.base,
                        ecam_end
                    ));
                }
                vm.attach_memory(Arc::clone(&mem))?;
                break 'boot (mem, vm, ecam, Some(parsed), parent_ram, None);
            }
            if cfg.vma2.enabled {
                let requested_ram = cfg.memory_mib * 1024 * 1024;
                let ram_size = requested_ram
                    .checked_add(crate::vma2::VMA2_RAM_HEADROOM_BYTES)
                    .ok_or_else(|| "guest RAM size + vma2 headroom overflow".to_string())?;
                let map_opts = MemoryMappingOptions::cold_boot(cfg.isolation).with_thp(cfg.thp);
                let mem = Arc::new(
                    GuestMemory::allocate_cold_boot(RAM_BASE, ram_size, map_opts)
                        .map_err(|e| format!("allocate {ram_size} bytes guest RAM: {e}"))?,
                );
                let hvf_opts = HvfVmOptions {
                    tso: cfg.tso,
                    ipa_granule: cfg.ipa_granule,
                };
                let vm = HvfVm::create_with_options(Arc::clone(&mem), cfg.cpus, hvf_opts)?;
                let pa_bits = decode_pa_bits(vm.id_aa64mmfr0_el1()).min(vm.ipa_bits());
                let (ecam, loaded, vma2_nvram) = crate::vma2::launch::load_vma2_guest(
                    &cfg,
                    &mem,
                    requested_ram,
                    &crate::vma2::launch::Vma2GuestHw {
                        mpidrs: vm.mpidrs(),
                        gic_version: vm.gic_version(),
                        gicr_base: vm.gicr_base(),
                        gicr_size: vm.gicr_size(),
                        pa_bits,
                        cntfrq_hz: vm.cntfrq_el0(),
                        ptrauth_enabled: vm.ptrauth_enabled(),
                    },
                    "kido-vmm-hvf",
                )?;
                cold_vma2_nvram = vma2_nvram;
                let vma2_vmgenid = Arc::new(crate::vmgenid::VmGenId::new_cold_boot(
                    None,
                    cfg.mac,
                    cfg.vsock_cid,
                )?);
                vm.configure_vcpu0_vma2_boot(loaded.entry_pa, loaded.boot_args_pa)?;
                break 'boot (mem, vm, ecam, None, None, Some(vma2_vmgenid));
            }
            let mut boot_args = resolve_boot_args(&cfg)?;
            let ram_size = cfg.memory_mib * 1024 * 1024;
            let map_opts = MemoryMappingOptions::cold_boot(cfg.isolation).with_thp(cfg.thp);
            let mem = Arc::new(
                GuestMemory::allocate_cold_boot(RAM_BASE, ram_size, map_opts)
                    .map_err(|e| format!("allocate {ram_size} bytes guest RAM: {e}"))?,
            );
            let kernel = cfg
                .kernel
                .as_ref()
                .ok_or_else(|| "--kernel is required".to_string())?;
            let loaded = load_kernel_and_initrd(&mem, kernel, cfg.initrd.as_deref())?;

            let hvf_opts = HvfVmOptions {
                tso: cfg.tso,
                ipa_granule: cfg.ipa_granule,
            };
            let vm = HvfVm::create_with_options(Arc::clone(&mem), cfg.cpus, hvf_opts)?;
            let pa_bits = decode_pa_bits(vm.id_aa64mmfr0_el1()).min(vm.ipa_bits());
            let ecam = ecam_layout_for_ram(pa_bits, mem.end())?;
            let ecam_end = ecam
                .base
                .checked_add(ecam.size)
                .ok_or_else(|| "ECAM address overflow".to_string())?;
            if mem.base() < ecam_end && mem.end() > ecam.base {
                return Err(format!(
                    "guest RAM {:#x}..{:#x} overlaps PCIe ECAM {:#x}..{:#x}",
                    mem.base(),
                    mem.end(),
                    ecam.base,
                    ecam_end
                ));
            }

            let vmgenid_region = crate::vmgenid::plan_vmgenid_ram_region(
                RAM_BASE,
                ram_size as u64,
                loaded.initrd_end,
                u64::from(current_host_page_size()),
            )?;
            let cold_vmgenid = Arc::new(crate::vmgenid::VmGenId::new_cold_boot(
                Some(vmgenid_region),
                cfg.mac,
                cfg.vsock_cid,
            )?);
            cold_vmgenid.write_to_guest_ram(&mem)?;

            let rng_seed = read_urandom_seed()?;
            let mut dtb = build_fdt(&FdtConfig {
                ram_base: RAM_BASE,
                ram_size: ram_size as u64,
                cpu_mpidrs: vm.mpidrs(),
                gic_version: vm.gic_version(),
                gicr_base: vm.gicr_base(),
                gicr_size: vm.gicr_size(),
                ecam,
                boot_args: &boot_args,
                initrd_start: loaded.initrd_gpa,
                initrd_end: loaded.initrd_end,
                rng_seed,
                vmgenid: cold_vmgenid.fdt_info(),
            })?;
            let fdt_res = write_fdt_to_ram(&mem, &dtb);
            unsafe {
                zeroize_bytes(boot_args.as_bytes_mut());
            }
            drop(boot_args);
            zeroize_bytes(&mut dtb);
            drop(dtb);
            fdt_res?;

            vm.configure_vcpu0_boot(loaded.kernel_gpa)?;
            (mem, vm, ecam, None, None, Some(cold_vmgenid))
        };

        run_prepared_hvf_vm(
            cfg,
            sig_pipe,
            mem,
            vm,
            ecam,
            parsed_snap,
            parent_ram,
            cold_vma2_nvram,
            cold_vmgenid,
            &mut ready_fd,
            "READY\n",
        )
    })();
    match res {
        Ok(()) => Ok(()),
        Err(e) => Err(report_startup_err(&mut ready_fd, state_file.as_deref(), e)),
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[allow(clippy::too_many_arguments)]
fn run_prepared_hvf_vm(
    cfg: CliConfig,
    sig_pipe: crate::hvf::SignalPipe,
    mem: std::sync::Arc<crate::memory::GuestMemory>,
    vm: crate::hvf::HvfVm,
    ecam: crate::boot::EcamLayout,
    parsed_snap: Option<crate::snapshot::ParsedSnapshot>,
    parent_ram: Option<(PathBuf, Option<crate::memory::FileIdentity>)>,
    vma2_nvram: Option<std::sync::Arc<crate::vma2::nvram::Vma2Nvram>>,
    cold_vmgenid: Option<std::sync::Arc<crate::vmgenid::VmGenId>>,
    ready_fd: &mut Option<std::os::unix::io::OwnedFd>,
    ready_msg: &'static str,
) -> Result<(), String> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use crate::boot::{decode_pa_bits, default_gpu_bar_size_for_pa_bits, PL011_SPI};
    use crate::hvf::{bind_control_socket, HvfSnapshotContext};
    use crate::irq::SpiMux;
    use crate::mmio::MmioBus;
    use crate::net::NetEngine;
    use crate::notify::close_raw_fd;
    use crate::pci::{
        pci_intx_spi, ShmBarConfig, PCI_DEVICE_VIRTIO_INPUT, PCI_DEVICE_VIRTIO_METAL,
        PCI_DEVICE_VIRTIO_RNG, PCI_DEVICE_VIRTIO_SOUND,
    };
    use crate::pl011::{ConsoleSink, Pl011};
    use crate::pl031::Pl031;
    use crate::virtio::blk::{VirtioBlk, VirtioBlkAdapter};
    use crate::virtio::fs::{VirtioFs, VirtioFsAdapter, DEFAULT_FS_TAG};
    use crate::virtio::input::{VirtioInput, VirtioInputAdapter, WebToVirtioBridge};
    use crate::virtio::metal::{
        peek_kmst_bar_size, AttachRequest, Bar4SliceMapper, VirtioMetal, VirtioMetalAdapter,
    };
    use crate::virtio::net::{NetChannel, VirtioNet};
    use crate::virtio::pci::VirtioPciDevice;
    use crate::virtio::rng::VirtioRng;
    use crate::virtio::sound::{create_audio_backend_with_ipc, VirtioSound, VirtioSoundAdapter};

    if let Some(fd) = cfg.notify_fd {
        close_raw_fd(fd);
    }

    let _power_guard = crate::power_profile::PowerProfileGuard::activate(cfg.power_profile);

    // Adopt pre-connected --control-fd (skipping filesystem socket) or bind control.sock
    // BEFORE spawning multi-threaded VirtioFs/NetEngine workers.
    let control_peer_pid = resolve_control_peer_pid(
        cfg.control_peer_pid,
        cfg.isolation.is_hardened(),
        cfg.control_fd.is_none() && cfg.control_sock.is_some(),
    )?;
    let (control_listener, control_stream, bound_sock_path) = match cfg.control_fd {
        Some(fd) => (None, Some(take_control_fd_stream(fd)?), None),
        None => match cfg.control_sock {
            Some(ref p) => (Some(bind_control_socket(p)?), None, Some(p.clone())),
            None => (None, None, None),
        },
    };
    struct SockCleanup(Option<PathBuf>);
    impl Drop for SockCleanup {
        fn drop(&mut self) {
            if let Some(ref p) = self.0 {
                let _ = std::fs::remove_file(p);
            }
        }
    }
    let _sock_cleanup = SockCleanup(bound_sock_path);

    let (net_mac, device_mac) =
        resolve_restore_macs(parsed_snap.as_ref(), cfg.mac, cfg.mac_explicit)?;

    let egress_policy = resolve_egress_policy(&cfg)?;
    let net_channel = NetChannel::new();
    let mut net_engine = NetEngine::bind_with_policy_and_unix(
        Arc::clone(&net_channel),
        net_mac,
        &cfg.forwards,
        crate::net::NetQuotaConfig::default(),
        egress_policy,
        cfg.net_unix.clone(),
    )?;
    if let Some(ref ps) = parsed_snap {
        let _ = net_engine.restore_domain_ip_cache(&ps.state.devices.domain_ip_cache);
    }

    let spi_mux = SpiMux::new(vm.spi_backend());

    let sink = match cfg.console_log {
        Some(ref path) => ConsoleSink::rotating_file(path.clone(), cfg.console_max)
            .map_err(|e| format!("open console log '{}': {e}", path.display()))?,
        None => ConsoleSink::stdout(),
    };
    let pl011 = Arc::new(Pl011::new(sink, spi_mux.line(PL011_SPI, 0)));
    let pl031 = Arc::new(Pl031::new());

    let (guest_is_apple_pv, use_gicv2m) = (cfg.vma2.enabled, cfg.vma2.enabled);

    let (gicv2m_frame, mut pci_bus) =
        new_pci_bus_for_platform(use_gicv2m, ecam, vm.msi_backend(), "kido-vmm-hvf");
    let mut disk_sizes: Vec<u64> = Vec::new();
    let mut root_blk_arc: Option<Arc<VirtioBlk>> = None;
    let mut blk_dev = BlkShutdownGuard::new();

    let mut disk_idx = 0usize;
    if let Some(blk) = open_root_disk(&cfg, disk_idx)? {
        disk_sizes.push(blk.disk_bytes());
        root_blk_arc = Some(Arc::clone(&blk));
        disk_idx += 1;
        let spi = pci_intx_spi(1, 1);
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioBlkAdapter(Arc::clone(&blk))),
            Arc::clone(&mem),
            spi_mux.line(spi, 1),
        ));
        blk.start_workers_with_config(Arc::clone(&vpci), Arc::clone(&mem), cfg.blk_workers)?;
        blk_dev.push(blk);
        pci_bus.add_virtio_device(1, vpci)?;
    }

    let vnet = VirtioNet::new(device_mac, Arc::clone(&net_channel));
    let net_spi = pci_intx_spi(2, 1);
    let net_vpci = Arc::new(VirtioPciDevice::new(
        Box::new(vnet),
        Arc::clone(&mem),
        spi_mux.line(net_spi, 2),
    ));
    let net_vpci_rx = Arc::clone(&net_vpci);
    net_channel.set_wake_guest_rx(Arc::new(move || {
        net_vpci_rx.inject_queue(0);
    }));
    let net_vpci_tx = Arc::clone(&net_vpci);
    let net_ch_tx = Arc::clone(&net_channel);
    net_channel.set_wake_guest_tx(Arc::new(move || {
        if net_vpci_tx.inject_queue_bounded(1, 1) {
            net_ch_tx.set_tx_budget_paused();
        }
    }));
    pci_bus.add_virtio_device(2, Arc::clone(&net_vpci))?;

    let pa_bits = decode_pa_bits(vm.id_aa64mmfr0_el1()).min(vm.ipa_bits());
    let snap_has_metal = parsed_snap.as_ref().map(|parsed| {
        parsed
            .state
            .devices
            .pci
            .slots
            .iter()
            .any(|s| s.dev_num == 3 && s.pci_device_id == PCI_DEVICE_VIRTIO_METAL)
    });
    let attach_metal_slot = should_attach_metal_slot(
        snap_has_metal,
        cfg.gpu,
        cfg.gpu_worker.is_some(),
        pa_bits,
    )?;

    let mut metal_dev: Option<Arc<VirtioMetal>> = None;
    let mut web_display_srv: Option<Arc<web_display::WebDisplayServer>> = None;
    let extra_disk_slot_base: usize = if attach_metal_slot {
        validate_warm_slot_gpu_restore(
            snap_has_metal == Some(true),
            cfg.restore.as_deref(),
            parent_ram.as_ref().and_then(|(p, _)| p.parent()),
            cfg.gpu,
        )?;
        let kmst_bar_size = cfg.restore.as_deref().and_then(peek_kmst_bar_size);
        let mut bar_size = resolve_gpu_bar_size(
            cfg.gpu_bar_size,
            kmst_bar_size,
            default_gpu_bar_size_for_pa_bits(pa_bits),
        )?;
        if guest_is_apple_pv && bar_size > crate::vma2::pci::VMA2_MAX_BAR4_SIZE {
            if cfg.gpu_bar_size.is_some() {
                return Err(format!(
                    "--gpu-bar-size {bar_size:#x} exceeds Apple vma2 IOPCIFamily 64-bit BAR limit ({:#x})",
                    crate::vma2::pci::VMA2_MAX_BAR4_SIZE
                ));
            }
            bar_size = crate::vma2::pci::VMA2_MAX_BAR4_SIZE;
        }
        if bar_size > ecam.mmio64_size {
            if cfg.gpu_bar_size.is_some() {
                return Err(format!(
                    "--gpu-bar-size {bar_size:#x} exceeds host {pa_bits}-bit IPA 64-bit PCI MMIO window ({:#x})",
                    ecam.mmio64_size
                ));
            }
            bar_size = ecam.mmio64_size;
        }
        let bar4_mapper = vm.bar4_mapper();
        let policy = build_hotplug_policy(&cfg);
        let metal = VirtioMetal::new_dormant(
            bar_size,
            policy,
            Some(Arc::clone(&bar4_mapper) as Arc<dyn Bar4SliceMapper>),
            cfg.gpu_worker.clone(),
            cfg.gpu_trace.clone(),
        )?;
        metal.set_gpu_backend(cfg.gpu_backend.clone());
        if let Some(bind_addr) = cfg.web_display {
            let (dw, dh) = cfg.web_display_size;
            let srv = web_display::WebDisplayServer::start(web_display::WebDisplayConfig {
                bind_addr,
                token: cfg.web_display_token.clone(),
                width: dw,
                height: dh,
                max_viewers: web_display::DEFAULT_MAX_VIEWERS,
                default_input_only: cfg.web_display_input_only,
            })?;
            let actual = srv.local_addr();
            let mode_suffix = if cfg.web_display_input_only {
                "&mode=input"
            } else {
                ""
            };
            if let Some(tok) = srv.token() {
                eprintln!(
                    "kido-vmm-hvf: headless web display listening on http://{actual}/?token={tok}{mode_suffix} ({dw}x{dh}, auth=enabled, input_only={})",
                    cfg.web_display_input_only
                );
            } else {
                let q = if cfg.web_display_input_only { "?mode=input" } else { "" };
                eprintln!(
                    "kido-vmm-hvf: headless web display listening on http://{actual}/{q} ({dw}x{dh}, auth=disabled, input_only={})",
                    cfg.web_display_input_only
                );
            }
            metal.set_web_display(Arc::clone(&srv));
            web_display_srv = Some(srv);
        }
        let metal_spi = pci_intx_spi(3, 1);
        let metal_vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioMetalAdapter(Arc::clone(&metal))),
            Arc::clone(&mem),
            spi_mux.line(metal_spi, 3),
        ));
        metal.set_vpci(&metal_vpci);
        let shm_cfg = ShmBarConfig::new_in_window(
            bar_size,
            ecam.mmio64_base,
            ecam.mmio64_size,
            bar4_mapper as Arc<dyn crate::pci::ShmRegionMapper>,
        )?;
        pci_bus.add_virtio_device_with_shm(3, metal_vpci, Some(shm_cfg))?;
        if parsed_snap.is_some() {
            if let Some(ref rdir) = cfg.restore {
                let restored_gpu = metal.restore_from_snapshot_dir(rdir)?;
                if cfg.gpu && !restored_gpu {
                    return Err(
                        "--restore with --gpu requires metal-state.kmst in snapshot directory"
                            .to_string(),
                    );
                }
            }
        } else if cfg.gpu {
            let effective_gpu_mib = if cfg.gpu_memory_explicit {
                cfg.gpu_memory_mib
            } else {
                let host_ram_mib = crate::memory::probe_host_ram_bytes()
                    .map(|b| usize::try_from(b >> 20).unwrap_or(usize::MAX));
                default_linux_gpu_mib_for(cfg.memory_mib, host_ram_mib, Some(bar_size))
            };
            let shm_bytes = (effective_gpu_mib as u64) << 20;
            let req = AttachRequest {
                spec: cfg.gpu_backend.clone(),
                slot_id: Some(0),
                memory_bytes: shm_bytes,
                profile: cfg.gpu_profile.clone(),
                ..Default::default()
            };
            if guest_is_apple_pv {
                metal.start_initial_slot_async(req)?;
            } else {
                metal.attach_initial_slot(req)?;
            }
        }
        metal_dev = Some(metal);
        4
    } else {
        3
    };

    let mut fs_dev = FsShutdownGuard(None);
    let mut next_slot = extra_disk_slot_base;
    if !cfg.shares.is_empty() {
        let fs = VirtioFs::new(DEFAULT_FS_TAG, &cfg.shares)?;
        let fs_slot = next_slot as u8;
        let fs_spi = pci_intx_spi(fs_slot, 1);
        let fs_vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioFsAdapter(Arc::clone(&fs))),
            Arc::clone(&mem),
            spi_mux.line(fs_spi, fs_slot as u32),
        ));
        fs.start_workers(Arc::clone(&fs_vpci), Arc::clone(&mem))?;
        fs_dev.0 = Some(fs);
        pci_bus.add_virtio_device(fs_slot, fs_vpci)?;
        next_slot += 1;
    }

    for (i, spec) in cfg.extra_disks.iter().enumerate() {
        let dev_num = (next_slot + i) as u8;
        let blk = Arc::new(VirtioBlk::open(
            &spec.path,
            spec.read_only,
            cfg.disk_sync,
            disk_idx,
        )?);
        disk_sizes.push(blk.disk_bytes());
        disk_idx += 1;
        let spi = pci_intx_spi(dev_num, 1);
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioBlkAdapter(Arc::clone(&blk))),
            Arc::clone(&mem),
            spi_mux.line(spi, dev_num as u32),
        ));
        blk.start_workers_with_config(Arc::clone(&vpci), Arc::clone(&mem), cfg.blk_workers)?;
        blk_dev.push(blk);
        pci_bus.add_virtio_device(dev_num, vpci)?;
    }


    let snap_has_sound = parsed_snap.as_ref().is_some_and(|p| {
        p.state.devices.pci.slots.iter().any(|s| {
            s.dev_num == PCI_SLOT_VIRTIO_SOUND && s.pci_device_id == PCI_DEVICE_VIRTIO_SOUND
        })
    });
    let mut sound_dev: Option<Arc<VirtioSound>> = None;
    if let Some(audio_mode) = resolve_sound_slot_plan(
        parsed_snap.is_some(),
        cfg.audio,
        guest_is_apple_pv,
        web_display_srv.is_some(),
        false,
        snap_has_sound,
        cfg.isolation.is_hardened(),
    ) {
        let backend = create_audio_backend_with_ipc(audio_mode, cfg.audio_ipc_config().as_ref());
        let snd = VirtioSound::new(backend);
        let snd_spi = pci_intx_spi(PCI_SLOT_VIRTIO_SOUND, 1);
        let snd_vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioSoundAdapter(Arc::clone(&snd))),
            Arc::clone(&mem),
            spi_mux.line(snd_spi, PCI_SLOT_VIRTIO_SOUND as u32),
        ));
        snd.set_vpci(&snd_vpci);
        pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_SOUND, snd_vpci)?;
        sound_dev = Some(snd);
    }
    let virtio_sound = sound_dev
        .as_ref()
        .map(|snd| (PCI_SLOT_VIRTIO_SOUND, Arc::clone(snd)));

    let snap_has_input_slot = |slot: u8| -> bool {
        parsed_snap.as_ref().is_some_and(|p| {
            p.state.devices.pci.slots.iter().any(|s| {
                s.dev_num == slot && s.pci_device_id == PCI_DEVICE_VIRTIO_INPUT
            })
        })
    };
    let (attach_input_kbd, attach_input_tablet, attach_input_mouse) = resolve_input_slot_plan(
        parsed_snap.is_some(),
        web_display_srv.is_some(),
        false,
        false,
        snap_has_input_slot(PCI_SLOT_VIRTIO_INPUT_KBD),
        snap_has_input_slot(PCI_SLOT_VIRTIO_INPUT_TABLET),
        snap_has_input_slot(PCI_SLOT_VIRTIO_INPUT_MOUSE),
    );

    let mut virtio_inputs: Vec<(u8, Arc<VirtioInput>)> = Vec::new();
    let mut input_kbd_dev: Option<Arc<VirtioInput>> = None;
    let mut input_tablet_dev: Option<Arc<VirtioInput>> = None;
    if attach_input_kbd {
        let kbd = VirtioInput::keyboard();
        let kbd_spi = pci_intx_spi(PCI_SLOT_VIRTIO_INPUT_KBD, 1);
        let kbd_vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioInputAdapter(Arc::clone(&kbd))),
            Arc::clone(&mem),
            spi_mux.line(kbd_spi, PCI_SLOT_VIRTIO_INPUT_KBD as u32),
        ));
        kbd.set_vpci(&kbd_vpci);
        pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_INPUT_KBD, kbd_vpci)?;
        virtio_inputs.push((PCI_SLOT_VIRTIO_INPUT_KBD, Arc::clone(&kbd)));
        input_kbd_dev = Some(kbd);
    }
    if attach_input_tablet {
        let tablet = VirtioInput::tablet();
        let tab_spi = pci_intx_spi(PCI_SLOT_VIRTIO_INPUT_TABLET, 1);
        let tab_vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioInputAdapter(Arc::clone(&tablet))),
            Arc::clone(&mem),
            spi_mux.line(tab_spi, PCI_SLOT_VIRTIO_INPUT_TABLET as u32),
        ));
        tablet.set_vpci(&tab_vpci);
        pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_INPUT_TABLET, tab_vpci)?;
        virtio_inputs.push((PCI_SLOT_VIRTIO_INPUT_TABLET, Arc::clone(&tablet)));
        input_tablet_dev = Some(tablet);
    }
    // Attach optional standard xHCI 1.1 USB controller at slot 24 when USB features are enabled.
    let usb_xhci_attached =
        attach_usb_xhci_if_enabled(&cfg, &mem, &spi_mux, &mut pci_bus, "kido-vmm-hvf")?;
    let (usb_xhci_dev, usb_hid_handle, usb_gamepad_handle) = match usb_xhci_attached {
        Some(a) => (Some(a.controller), a.hid_handle, a.gamepad_handle),
        None => (None, None, None),
    };

    if let Some(ref srv) = web_display_srv {
        if let Some(ref gp) = usb_gamepad_handle {
            bind_web_display_gamepad(srv, gp);
        }
        if let (Some(ref kbd), Some(ref tablet)) = (&input_kbd_dev, &input_tablet_dev) {
            let bridge = WebToVirtioBridge::new(Arc::clone(kbd), Arc::clone(tablet));
            let hid_for_web = usb_hid_handle.clone();
            let touch_down = Arc::new(AtomicBool::new(false));
            let scan_time = Arc::new(std::sync::atomic::AtomicU16::new(0));
            srv.input_queue().set_on_event(Arc::new(move |ev, w, h| {
                bridge.handle_web_event(ev, w, h);
                if let Some(ref hid) = hid_for_web {
                    forward_web_event_to_usb_hid(hid, &touch_down, &scan_time, ev, w, h);
                }
            }));
        } else if parsed_snap.is_some() {
            eprintln!(
                "kido-vmm-hvf: --web-display running display-only because restored snapshot has no VirtioInput PCI slots"
            );
        }
    }
    if attach_input_mouse {
        let mouse = VirtioInput::mouse();
        let mouse_spi = pci_intx_spi(PCI_SLOT_VIRTIO_INPUT_MOUSE, 1);
        let mouse_vpci = Arc::new(VirtioPciDevice::new(
            Box::new(VirtioInputAdapter(Arc::clone(&mouse))),
            Arc::clone(&mem),
            spi_mux.line(mouse_spi, PCI_SLOT_VIRTIO_INPUT_MOUSE as u32),
        ));
        mouse.set_vpci(&mouse_vpci);
        pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_INPUT_MOUSE, mouse_vpci)?;
        virtio_inputs.push((PCI_SLOT_VIRTIO_INPUT_MOUSE, mouse));
    }

    let attach_rng = match parsed_snap {
        None => true,
        Some(ref p) => p
            .state
            .devices
            .pci
            .slots
            .iter()
            .any(|s| s.dev_num == PCI_SLOT_VIRTIO_RNG && s.pci_device_id == PCI_DEVICE_VIRTIO_RNG),
    };
    let rng_vpci = if attach_rng {
        let rng = VirtioRng::new()?;
        if parsed_snap.is_some() {
            rng.reseed_for_fork()?;
        }
        let rng_spi = pci_intx_spi(PCI_SLOT_VIRTIO_RNG, 1);
        let vpci = Arc::new(VirtioPciDevice::new(
            Box::new(rng),
            Arc::clone(&mem),
            spi_mux.line(rng_spi, PCI_SLOT_VIRTIO_RNG as u32),
        ));
        pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_RNG, Arc::clone(&vpci))?;
        Some(vpci)
    } else {
        None
    };

    let pci_bus = Arc::new(pci_bus);

    let vmgenid = prepare_vmgenid(
        parsed_snap.as_ref(),
        cold_vmgenid,
        &mem,
        device_mac,
        cfg.vsock_cid,
        guest_is_apple_pv,
    )?;

    if let Some(ref parsed) = parsed_snap {
        let snap = &parsed.state;
        if disk_sizes != snap.meta.disk_sizes {
            return Err(format!(
                "restored disk layout mismatch: snapshot {:?}, attached {:?}",
                snap.meta.disk_sizes, disk_sizes
            ));
        }
        spi_mux.restore(snap.devices.spi_sources);
        pl011.restore(&snap.devices.pl011)?;
        pl031.restore(&snap.devices.pl031);
        pci_bus.restore(&snap.devices.pci)?;
        restore_virtio_inputs(&virtio_inputs, &snap.devices.virtio_inputs)?;
        restore_virtio_sound(virtio_sound.as_ref(), snap.devices.virtio_sound.as_ref())?;
        vm.restore_state(snap)?;
        spi_mux.sync_active_levels();
        if let Some(ref vg) = vmgenid {
            vg.notify_guest(&vm)?;
        }
        if net_vpci.inject_queue_bounded(1, 1) {
            net_channel.set_tx_budget_paused();
        }
        if let Some(ref vpci) = rng_vpci {
            vpci.inject_queue(0);
        }
    }
    drop(parsed_snap);

    let mut mmio_bus = MmioBus::new(
        Arc::clone(&pl011),
        Arc::clone(&pl031),
        Arc::clone(&pci_bus),
        ecam,
    );
    if let Some(ref frame) = gicv2m_frame {
        mmio_bus = mmio_bus.with_gicv2m(Arc::clone(frame));
    }
    if let Some(ref nvram) = vma2_nvram {
        mmio_bus = mmio_bus.with_vma2_nvram(Arc::clone(nvram));
    }
    if let Some(ref vg) = vmgenid {
        mmio_bus = mmio_bus.with_vmgenid(Arc::clone(vg));
    }
    let mmio = Arc::new(mmio_bus);

    if let Some(ref snd) = sound_dev {
        snd.start_worker()?;
    }
    let mut usb_xhci_poller = match usb_xhci_dev {
        Some(ref xhci) => Some(xhci.spawn_async_poller()?),
        None => None,
    };
    let _usb_hid_handle = usb_hid_handle;
    let _usb_gamepad_handle = usb_gamepad_handle;

    let net_shutdown = Arc::new(AtomicBool::new(false));
    let (net_pause, net_handle) = net_engine.spawn(Arc::clone(&net_shutdown))?;

    let pl011_stdin_thread = spawn_pl011_stdin_rx(guest_is_apple_pv, &cfg, &pl011, &net_shutdown);

    write_state(cfg.state_file.as_deref(), "running");
    let state_pause = cfg.state_file.clone();
    let state_resume = cfg.state_file.clone();
    let pci_pause = Arc::clone(&pci_bus);
    let pl011_pause = Arc::clone(&pl011);
    let net_on_pause = Arc::clone(&net_pause);
    let net_on_resume = Arc::clone(&net_pause);

    let cold_only_reason = cfg
        .vma2
        .enabled
        .then_some("--apple-vma2 supports cold single-node boot only in this build");
    let snapshot_block_reason: Option<&'static str> = if let Some(reason) = cold_only_reason {
        Some(reason)
    } else if !cfg.shares.is_empty() {
        Some("cannot snapshot VM with live virtio-fs shares")
    } else if cfg.wants_usb_xhci() {
        Some("cannot snapshot VM with live USB xHCI controller")
    } else {
        None
    };

    let snap_ctx = HvfSnapshotContext {
        control_listener,
        control_stream,
        control_peer_pid,
        snapshot_block_reason,
        cold_only_reason,
        mem: Arc::clone(&mem),
        parent_ram,
        ecam,
        net_pause: Arc::clone(&net_pause),
        disk_sizes,
        root_blk: root_blk_arc,
        spi_mux: Arc::clone(&spi_mux),
        pl011: Arc::clone(&pl011),
        pl031: Arc::clone(&pl031),
        pci_bus: Arc::clone(&pci_bus),
        ready_msg,
        virtio_inputs,
        virtio_sound,
        vmgenid,
        metal: metal_dev.clone(),
    };

    let res = vm.run(
        mmio,
        &sig_pipe,
        snap_ctx,
        ready_fd,
        move || {
            net_on_pause.pause();
            pci_pause.flush_all();
            pl011_pause.flush();
            write_state(state_pause.as_deref(), "paused");
        },
        move || {
            net_on_resume.resume();
            write_state(state_resume.as_deref(), "running");
        },
    );

    net_shutdown.store(true, Ordering::Release);
    if let Some(p) = usb_xhci_poller.take() {
        p.shutdown();
    }
    if let Some(h) = pl011_stdin_thread {
        let _ = h.join();
    }
    net_pause.wake_shutdown();
    let _ = net_handle.join();
    blk_dev.shutdown_all();
    if let Some(fs) = fs_dev.0.take() {
        fs.shutdown();
    }
    if let Some(ref metal) = metal_dev {
        metal.shutdown();
    }
    if let Some(ref srv) = web_display_srv {
        srv.shutdown();
    }
    if let Some(ref snd) = sound_dev {
        snd.shutdown();
    }
    drop(sig_pipe);

    pci_bus.flush_all();
    if let Some(ref nvram) = vma2_nvram {
        if let Err(e) = nvram.flush_if_dirty() {
            eprintln!("kido-vmm-hvf: final vma2 nvram flush failed: {e}");
        }
    }
    if guest_is_apple_pv {
        if let Some(summary) = pci_bus.msix_bus_summary() {
            eprintln!("[kido-vmm] pcie summary: {summary}");
            let nm = net_pause.metrics().snapshot();
            let gmac = net_pause.guest_mac();
            eprintln!(
                "[kido-vmm] net summary: tx_pkts={} rx_pkts={} tx_pub={} rx_pub={} in_tx={} in_rx={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                nm.tx_packets,
                nm.rx_packets,
                nm.tx_bytes_public,
                nm.rx_bytes_public,
                nm.inbound_tx_bytes,
                nm.inbound_rx_bytes,
                gmac[0], gmac[1], gmac[2], gmac[3], gmac[4], gmac[5],
            );
        }
    }
    pl011.flush();

    match res {
        Ok(()) => {
            write_state(cfg.state_file.as_deref(), "stopped");
            Ok(())
        }
        Err(e) => Err(e),
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn run_vm(cfg: CliConfig) -> Result<(), String> {
    x86_64::kvm::run_vm(cfg)
}

#[cfg(not(any(
    all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")),
    all(target_os = "macos", target_arch = "aarch64"),
)))]
fn run_vm(_cfg: CliConfig) -> Result<(), String> {
    Err("kido-vmm execution requires Linux aarch64, Linux x86_64, or macOS aarch64".to_string())
}

fn run_probe_cpu_topology(args: &[String]) -> Result<(), String> {
    let mut requested_cpus: Option<usize> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cpus" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "missing value for --cpus".to_string())?;
                let n = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --cpus '{raw}'"))?;
                if n == 0 {
                    return Err("--cpus must be >= 1".to_string());
                }
                requested_cpus = Some(n);
            }
            other => return Err(format!("unknown --probe-cpu-topology option '{other}'")),
        }
        i += 1;
    }

    let topo = cpu_topology::probe_host_cpu_topology();
    let active = topo.active_cpus();
    let perf_count = topo.performance_cpus_ranked().len();
    let eff_count = topo.efficiency_cpus_ranked().len();
    println!(
        "host cpus: total={} active={} ({}) perf={} eff={} heterogeneous={} levels={}",
        topo.all_cpus.len(),
        active.len(),
        cpu_topology::format_cpu_list_compact(&active),
        perf_count,
        eff_count,
        topo.is_heterogeneous(),
        topo.perf_levels.len(),
    );
    for lvl in &topo.perf_levels {
        println!(
            "  L{} class={} cpus=[{}] midr={} cap={} max_freq_khz={} clusters={:?}",
            lvl.rank,
            lvl.class.short_label(),
            cpu_topology::format_cpu_list_compact(&lvl.cpus),
            lvl.midr_part_key
                .map(|(imp, part)| format!("0x{imp:02x}:0x{part:03x}"))
                .unwrap_or_else(|| "-".to_string()),
            lvl.capacity
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string()),
            lvl.max_freq_khz
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string()),
            lvl.cluster_ids,
        );
    }

    let auto_default_vcpus = if topo.is_heterogeneous() && perf_count > 1 && topo.performance_cpus_ranked().contains(&0) {
        perf_count - 1
    } else {
        perf_count.max(1)
    };
    let auto_vcpus = requested_cpus.unwrap_or(auto_default_vcpus);
    let all_vcpus = requested_cpus.unwrap_or_else(|| perf_count.max(1));

    let auto_plan =
        cpu_topology::plan_vcpu_pinning(&topo, auto_vcpus, &cpu_topology::PinPolicy::Auto);
    println!(
        "  {}",
        auto_plan.format_summary(&topo, &auto_plan.worker_cpus, &auto_plan.host_io_cpus)
    );
    let all_plan =
        cpu_topology::plan_vcpu_pinning(&topo, all_vcpus, &cpu_topology::PinPolicy::AllPcores);
    println!(
        "  {}",
        all_plan.format_summary(&topo, &all_plan.worker_cpus, &all_plan.host_io_cpus)
    );
    Ok(())
}

fn run_capabilities(args: &[String]) -> Result<(), String> {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            other => return Err(format!("unknown --capabilities option '{other}'")),
        }
    }
    let caps = capabilities::probe();
    if json {
        println!("{}", caps.to_json());
    } else {
        println!("{}", caps.to_text());
    }
    Ok(())
}

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.len() == 2 && raw_args[1] == "--version" {
        println!("kido-vmm {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if raw_args.len() >= 2 && raw_args[1] == "--capabilities" {
        if let Err(e) = run_capabilities(&raw_args[2..]) {
            eprintln!("kido-vmm --capabilities: {e}");
            std::process::exit(2);
        }
        return;
    }
    if raw_args.len() >= 2 && raw_args[1] == "--probe-cpu-topology" {
        if let Err(e) = run_probe_cpu_topology(&raw_args[2..]) {
            eprintln!("kido-vmm --probe-cpu-topology: {e}");
            std::process::exit(2);
        }
        return;
    }
    if raw_args.len() >= 2 && raw_args[1] == "cow3" {
        if let Err(e) = crate::virtio::cow3::run_cow3_cli(&raw_args[2..]) {
            eprintln!("kido-vmm cow3: {e}");
            std::process::exit(1);
        }
        return;
    }
    if raw_args.len() >= 2 && raw_args[1] == "migration" {
        if let Err(e) = crate::migration::run_migration_cli(&raw_args[2..]) {
            eprintln!("kido-vmm migration: {e}");
            std::process::exit(1);
        }
        return;
    }
    if raw_args.len() <= 1 || raw_args.iter().any(|a| a == "-h" || a == "--help") {
        usage();
    }
    let cfg = match parse_args(raw_args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("kido-vmm: {e}");
            usage();
        }
    };
    if let Err(e) = resolve_egress_policy(&cfg) {
        eprintln!("kido-vmm: {e}");
        std::process::exit(1);
    }
    // Probe and cache host capabilities before Landlock confinement restricts
    // `/dev/kvm`, `/dev/udmabuf`, `/proc/self/pagemap`, and `/proc/self/mountinfo`.
    let _ = capabilities::init_cached();
    if let Err(e) = run_vm(cfg) {
        eprintln!("kido-vmm: {e}");
        std::process::exit(1);
    }
}


#[cfg(test)]
mod tests {
    #[cfg(target_arch = "aarch64")]
    use super::*;

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn virtio_input_and_sound_restore_helpers() {
        let kbd = crate::virtio::input::VirtioInput::keyboard();
        let snap = crate::virtio::input::VirtioInputSnapshot {
            dev_num: PCI_SLOT_VIRTIO_INPUT_KBD,
            select: 0x11,
            subsel: 0x01,
            led_state: 0x03,
        };
        let attached = vec![(PCI_SLOT_VIRTIO_INPUT_KBD, std::sync::Arc::clone(&kbd))];
        restore_virtio_inputs(&attached, std::slice::from_ref(&snap)).unwrap();
        assert_eq!(kbd.snapshot_state(PCI_SLOT_VIRTIO_INPUT_KBD), snap);

        // Unattached slot fails closed.
        let bad_slot = crate::virtio::input::VirtioInputSnapshot {
            dev_num: PCI_SLOT_VIRTIO_INPUT_MOUSE,
            select: 0,
            subsel: 0,
            led_state: 0,
        };
        assert!(restore_virtio_inputs(&attached, &[bad_slot]).is_err());

        // VirtioSound restore fails closed when PCI slot 23 is present without its TLV,
        // or when a TLV references an unattached or mismatched slot.
        let snd = crate::virtio::sound::VirtioSound::new(std::sync::Arc::new(
            crate::virtio::sound::NullAudioBackend,
        ));
        let snd_attached = (PCI_SLOT_VIRTIO_SOUND, std::sync::Arc::clone(&snd));
        assert!(restore_virtio_sound(None, None).is_ok());
        assert!(restore_virtio_sound(Some(&snd_attached), None).is_err());
        let valid_snd_snap = snd.snapshot_state(PCI_SLOT_VIRTIO_SOUND);
        assert!(restore_virtio_sound(None, Some(&valid_snd_snap)).is_err());
        assert!(restore_virtio_sound(Some(&snd_attached), Some(&valid_snd_snap)).is_ok());
        let mut wrong_slot = valid_snd_snap.clone();
        wrong_slot.dev_num = 22;
        assert!(restore_virtio_sound(Some(&snd_attached), Some(&wrong_slot)).is_err());
    }

}
