use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kvm_bindings::{
    kvm_clock_data, kvm_cpuid_entry2, kvm_debugregs, kvm_device_attr, kvm_fpu, kvm_irqchip,
    kvm_lapic_state, kvm_mp_state, kvm_msr_entry, kvm_pit_config, kvm_pit_state2, kvm_regs,
    kvm_segment, kvm_sregs, kvm_userspace_memory_region, kvm_vcpu_events, kvm_xcrs, kvm_xsave,
    CpuId, Msrs, Xsave, KVM_IRQCHIP_IOAPIC, KVM_IRQCHIP_PIC_MASTER, KVM_IRQCHIP_PIC_SLAVE,
    KVM_MAX_CPUID_ENTRIES, KVM_PIT_SPEAKER_DUMMY, KVM_SYSTEM_EVENT_RESET,
    KVM_SYSTEM_EVENT_SHUTDOWN,
};
use kvm_ioctls::{Cap, Kvm, VcpuExit, VcpuFd, VmFd};

use crate::affinity::{pin_current_thread, resolve_and_pin_process, vcpu_affinity_cpus};
use crate::boot::zeroize_bytes;
use crate::hardening::{
    apply_baseline_process_hardening, apply_early_slot_strict_hardening,
    apply_isolation_hardening, apply_landlock_filesystem_confinement_for_profile,
};
use crate::irq::{SpiBackend, SpiMux};
use crate::memory::{
    clamp_hot_extents, file_identity_of_file, host_page_size, FileIdentity, GuestMemory,
    MemoryMappingOptions, ReservedMemory, SYNC_HOTSET_PREFAULT_MAX_BYTES,
};
use crate::migration::{
    count_dirty_pages, export_ram_dirty_round, export_ram_from_guest_memory, format_hex32,
    merge_dirty_bitmaps, or_slot_bitmap_into_ram_bitmap, parse_precopy_start_arg,
    probe_local_host_profile, sha256_path, validate_control_output_file, IrqchipKind,
    MigrationArtifactRef, MigrationDiskDeltaRef, MigrationManifest, PrecopyConvergence,
    RamCompression, MIGRATION_FILE_NAME,
};
use crate::raid1::{
    capture_epoch_ram_under_pause, cleanup_stopped_raid1_session, finalize_captured_epoch,
    parse_raid1_start_arg, Raid1EpochSession,
};
use crate::net::NetEngine;
use crate::notify::{close_raw_fd, NotifyHandle, PreparedNotify};
use crate::pci::{PciBus, PCI_DEVICE_VIRTIO_RNG, PCI_DEVICE_VIRTIO_VSOCK};
use crate::pl011::ConsoleSink;
use crate::seccomp::{apply_seccomp_filter_for_profile, SeccompConfig};
use crate::slot::{format_slot_ready, recv_slot_claim, signal_ready_fd, write_fd_line};
use crate::snapshot::{
    clamp_resumed_clock_ns, compute_resumed_tsc, current_host_page_size,
    split_x86_msrs_for_tsc_sync, validate_snapshot_dir, HotSet, SnapshotDir,
    DEFAULT_HOTSET_MAX_BYTES, HOTSET_FILE_NAME, MAX_HOTSET_EXTENTS, MAX_RESUME_CLOCK_ADVANCE_NS,
    RAM_FILE_NAME, STATE_FILE_NAME,
};
use crate::virtio::blk::{VirtioBlk, VirtioBlkAdapter};
use crate::virtio::fs::{VirtioFs, VirtioFsAdapter, DEFAULT_FS_TAG};
use crate::virtio::net::{NetChannel, VirtioNet};
use crate::virtio::pci::VirtioPciDevice;
use crate::virtio::rng::VirtioRng;
use crate::virtio::vsock::{VirtioVsock, VirtioVsockAdapter, VSOCK_EVENT_QUEUE};
use crate::x86_64::acpi::{ACPI_RESET_VALUE, X86_MAX_VCPUS};
use crate::x86_64::cpuid::{
    encode_cpuid_brand_leaves, mask_cpuid_brand_leaf, CPUID_LEAF_BRAND_END,
    CPUID_LEAF_BRAND_START, CPUID_LEAF_EXT_MAX, GUEST_CPU_BRAND_STRING,
};
use crate::x86_64::boot::{
    load_x86_boot_state, pci_cf8_ecam_offset, pci_intx_gsi, X86LoadedKernel, X86_ACPI_RESET_PORT,
    X86_ACPI_SLEEP_PORT, X86_ACPI_STAT_PORT, X86_BOOT_STACK, X86_COM1_IRQ, X86_CR0_LONG,
    X86_CR4_PAE, X86_ECAM_BASE, X86_ECAM_SIZE, X86_EFER_LONG, X86_GDT_GPA, X86_HOLE_SIZE,
    X86_HOLE_START, X86_IDMAP_ADDR, X86_IDT_GPA, X86_MMIO32_BASE, X86_MMIO32_SIZE,
    X86_PCI_GSI_BASE, X86_PML4_GPA, X86_RAM_BASE, X86_TSS_ADDR, X86_ZERO_PAGE,
};
use crate::x86_64::serial::{Serial16550, COM1_BASE, COM1_END};
use crate::x86_64::snapshot::{
    ParsedX86Snapshot, X86DevicesSnapshot, X86SnapshotMeta, X86VcpuSnapshot, X86VmSnapshot,
    X86VmStateSnapshot,
};
use crate::{
    open_root_disk, parse_snapshot_cmd, raise_nofile_limit, resolve_boot_args, write_state,
    CliConfig, FsShutdownGuard, PCI_SLOT_VIRTIO_RNG, PCI_SLOT_VIRTIO_VSOCK,
};

const KVM_API_VERSION: i32 = 12;
const KVM_SET_SIGNAL_MASK: libc::c_ulong = 0x4004_ae8b;
const KVM_MEM_LOG_DIRTY_PAGES: u32 = 1 << 0;
const KVM_CAP_NR_VCPUS: libc::c_ulong = 9;
const KVM_CAP_TSC_CONTROL: libc::c_ulong = 60;
const KVM_CAP_MAX_VCPUS: libc::c_ulong = 66;
const KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2: libc::c_ulong = 168;
const KVM_CAP_PRE_FAULT_MEM: libc::c_ulong = 236;
const KVM_DIRTY_LOG_MANUAL_PROTECT_ENABLE: u64 = 1 << 0;
const KVM_CHECK_EXTENSION: libc::Ioctl = 0x0000_ae03u32 as libc::Ioctl;
const KVM_GET_DIRTY_LOG: libc::Ioctl = 0x4010_ae42u32 as libc::Ioctl;
const KVM_ENABLE_CAP: libc::Ioctl = 0x4068_aea3u32 as libc::Ioctl;
const KVM_GET_TSC_KHZ: libc::Ioctl = 0x0000_aea3u32 as libc::Ioctl;
const KVM_CLEAR_DIRTY_LOG: libc::Ioctl = 0xc018_aec0u32 as libc::Ioctl;
const KVM_PRE_FAULT_MEM: libc::Ioctl = 0xc040_aed5u32 as libc::Ioctl;
const KVM_SET_DEVICE_ATTR: libc::Ioctl = 0x4018_aee1u32 as libc::Ioctl;
const KVM_GET_DEVICE_ATTR: libc::Ioctl = 0x4018_aee2u32 as libc::Ioctl;
const KVM_VCPU_TSC_CTRL: u32 = 0;
const KVM_VCPU_TSC_OFFSET: u64 = 0;

const _: () = assert!(std::mem::size_of::<kvm_device_attr>() == 24);

const MSR_IA32_TSC: u32 = 0x0000_0010;
const MSR_IA32_APICBASE: u32 = 0x0000_001b;
const MSR_IA32_TSC_ADJUST: u32 = 0x0000_003b;
const MSR_IA32_UCODE_REV: u32 = 0x0000_008b;
const MSR_MTRR_CAP: u32 = 0x0000_00fe;
const MSR_ARCH_CAPS: u32 = 0x0000_010a;
const MSR_TSX_CTRL: u32 = 0x0000_0122;
const MSR_MCU_OPT_CTRL: u32 = 0x0000_0123;
const MSR_SYSENTER_CS: u32 = 0x0000_0174;
const MSR_SYSENTER_ESP: u32 = 0x0000_0175;
const MSR_SYSENTER_EIP: u32 = 0x0000_0176;
const MSR_MCG_CAP: u32 = 0x0000_0179;
const MSR_MISC_ENABLE: u32 = 0x0000_01a0;
const MSR_CR_PAT: u32 = 0x0000_0277;
const MSR_MTRR_DEF_TYPE: u32 = 0x0000_02ff;
const MSR_PERF_CAPS: u32 = 0x0000_0345;
const MSR_TSC_DEADLINE: u32 = 0x0000_06e0;
const MSR_EFER: u32 = 0xc000_0080;
const MSR_STAR: u32 = 0xc000_0081;
const MSR_LSTAR: u32 = 0xc000_0082;
const MSR_CSTAR: u32 = 0xc000_0083;
const MSR_SYSCALL_MASK: u32 = 0xc000_0084;
const MSR_FS_BASE: u32 = 0xc000_0100;
const MSR_GS_BASE: u32 = 0xc000_0101;
const MSR_KERNEL_GS_BASE: u32 = 0xc000_0102;
const MSR_TSC_AUX: u32 = 0xc000_0103;
const MSR_KVM_WALL_OLD: u32 = 0x0000_0011;
const MSR_KVM_TIME_OLD: u32 = 0x0000_0012;
const MSR_KVM_WALL_NEW: u32 = 0x4b56_4d00;
const MSR_KVM_TIME_NEW: u32 = 0x4b56_4d01;
const MSR_KVM_ASYNC_PF: u32 = 0x4b56_4d02;
const MSR_KVM_STEAL_TIME: u32 = 0x4b56_4d03;
const MSR_KVM_PV_EOI: u32 = 0x4b56_4d04;
const MSR_KVM_POLL_CTRL: u32 = 0x4b56_4d05;
const MSR_KVM_ASYNC_INT: u32 = 0x4b56_4d06;

const ESSENTIAL_MSRS: &[u32] = &[
    MSR_IA32_TSC,
    MSR_SYSENTER_CS,
    MSR_SYSENTER_ESP,
    MSR_SYSENTER_EIP,
    MSR_MISC_ENABLE,
    MSR_CR_PAT,
    MSR_MTRR_DEF_TYPE,
    MSR_EFER,
    MSR_STAR,
    MSR_LSTAR,
    MSR_CSTAR,
    MSR_SYSCALL_MASK,
    MSR_FS_BASE,
    MSR_GS_BASE,
    MSR_KERNEL_GS_BASE,
    MSR_TSC_AUX,
    MSR_KVM_WALL_NEW,
    MSR_KVM_TIME_NEW,
    MSR_KVM_ASYNC_PF,
    MSR_KVM_STEAL_TIME,
    MSR_KVM_PV_EOI,
    MSR_KVM_POLL_CTRL,
    MSR_KVM_ASYNC_INT,
    MSR_KVM_WALL_OLD,
    MSR_KVM_TIME_OLD,
];

fn is_critical_msr(idx: u32) -> bool {
    matches!(
        idx,
        MSR_IA32_TSC
            | MSR_CR_PAT
            | MSR_EFER
            | MSR_STAR
            | MSR_LSTAR
            | MSR_CSTAR
            | MSR_SYSCALL_MASK
            | MSR_KERNEL_GS_BASE
            | MSR_TSC_AUX
            | MSR_KVM_WALL_NEW
            | MSR_KVM_TIME_NEW
    )
}

fn should_skip_msr(idx: u32) -> bool {
    matches!(
        idx,
        MSR_IA32_APICBASE
            | MSR_IA32_TSC_ADJUST
            | MSR_IA32_UCODE_REV
            | MSR_MTRR_CAP
            | MSR_ARCH_CAPS
            | MSR_TSX_CTRL
            | MSR_MCU_OPT_CTRL
            | MSR_MCG_CAP
            | MSR_PERF_CAPS
            | MSR_TSC_DEADLINE
            | 0x0000_0400..=0x0000_04ff
            | 0x0000_0800..=0x0000_08ff
            | 0xc001_0000..=0xc001_00ff
    )
}

#[repr(C)]
struct KvmPreFaultMemory {
    gpa: u64,
    size: u64,
    flags: u64,
    padding: [u64; 5],
}

const _: () = assert!(std::mem::size_of::<KvmPreFaultMemory>() == 0x40);

#[repr(C)]
struct KvmEnableCap {
    cap: u32,
    flags: u32,
    args: [u64; 4],
    pad: [u8; 64],
}

const _: () = assert!(std::mem::size_of::<KvmEnableCap>() == 0x68);

#[repr(C)]
struct KvmDirtyLog {
    slot: u32,
    padding1: u32,
    dirty_bitmap: *mut libc::c_void,
}

const _: () = assert!(std::mem::size_of::<KvmDirtyLog>() == 0x10);

#[repr(C)]
struct KvmClearDirtyLog {
    slot: u32,
    num_pages: u32,
    first_page: u64,
    dirty_bitmap: *mut libc::c_void,
}

const _: () = assert!(std::mem::size_of::<KvmClearDirtyLog>() == 0x18);

#[repr(C)]
struct KvmSignalMask {
    len: u32,
    sigset: [u8; 8],
}

fn vcpu_kick_sig() -> libc::c_int {
    let candidate = libc::SIGRTMIN() + 1;
    if candidate <= libc::SIGRTMAX() && candidate <= 64 {
        candidate
    } else {
        libc::SIGALRM
    }
}

extern "C" fn noop_sig_handler(_sig: libc::c_int) {}

fn pod_to_bytes<T: Copy>(val: &T) -> Vec<u8> {
    let ptr = (val as *const T).cast::<u8>();
    unsafe { std::slice::from_raw_parts(ptr, std::mem::size_of::<T>()).to_vec() }
}

fn pod_from_bytes<T: Copy>(bytes: &[u8], label: &str) -> Result<T, String> {
    let want = std::mem::size_of::<T>();
    if bytes.len() != want {
        return Err(format!(
            "snapshot {label} size {} != expected {want}",
            bytes.len()
        ));
    }
    Ok(unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}

struct KvmIrqBackend {
    vm: Arc<VmFd>,
}

impl SpiBackend for KvmIrqBackend {
    fn set_spi_level(&self, gsi: u32, active: bool) {
        loop {
            match self.vm.set_irq_line(gsi, active) {
                Ok(()) => break,
                Err(e) if e.errno() == libc::EINTR => continue,
                Err(_) => break,
            }
        }
    }
}

struct X86Bus {
    serial: Arc<Serial16550>,
    pci: Arc<PciBus>,
    pci_cfg_addr: AtomicU32,
    cmos_idx: AtomicU8,
    speaker_port: AtomicU8,
}

impl X86Bus {
    fn new(serial: Arc<Serial16550>, pci: Arc<PciBus>) -> Self {
        Self {
            serial,
            pci,
            pci_cfg_addr: AtomicU32::new(0),
            cmos_idx: AtomicU8::new(0),
            speaker_port: AtomicU8::new(0),
        }
    }

    fn mmio_read(&self, addr: u64, data: &mut [u8]) {
        if !matches!(data.len(), 1 | 2 | 4 | 8) {
            data.fill(0);
            return;
        }
        if let Some(end) = addr.checked_add(data.len() as u64) {
            if addr >= X86_ECAM_BASE && end <= X86_ECAM_BASE + X86_ECAM_SIZE {
                self.pci.ecam_read(addr - X86_ECAM_BASE, data);
                return;
            }
            if addr >= X86_MMIO32_BASE && end <= X86_MMIO32_BASE + X86_MMIO32_SIZE {
                self.pci.bar_read(addr, data);
                return;
            }
        }
        data.fill(0);
    }

    fn mmio_write(&self, addr: u64, data: &[u8]) {
        if !matches!(data.len(), 1 | 2 | 4 | 8) {
            return;
        }
        if let Some(end) = addr.checked_add(data.len() as u64) {
            if addr >= X86_ECAM_BASE && end <= X86_ECAM_BASE + X86_ECAM_SIZE {
                self.pci.ecam_write(addr - X86_ECAM_BASE, data);
                return;
            }
            if addr >= X86_MMIO32_BASE && end <= X86_MMIO32_BASE + X86_MMIO32_SIZE {
                self.pci.bar_write(addr, data);
            }
        }
    }

    fn pio_read(&self, port: u16, data: &mut [u8]) {
        match port {
            COM1_BASE..=COM1_END => self.serial.pio_read(port - COM1_BASE, data),
            0x0cf8 => {
                let val = self.pci_cfg_addr.load(Ordering::Relaxed).to_le_bytes();
                let n = data.len().min(4);
                data[..n].copy_from_slice(&val[..n]);
                for b in &mut data[n..] {
                    *b = 0;
                }
            }
            0x0cf9 => {
                data.fill(0);
            }
            0x0cfc..=0x0cff => {
                let addr = self.pci_cfg_addr.load(Ordering::Relaxed);
                match pci_cf8_ecam_offset(addr, port, data.len()) {
                    Some(off) => self.pci.ecam_read(off, data),
                    None => data.fill(0xff),
                }
            }
            X86_ACPI_SLEEP_PORT | X86_ACPI_RESET_PORT | X86_ACPI_STAT_PORT => {
                data.fill(0);
            }
            0x0061 => {
                let prev = self.speaker_port.fetch_xor(0x10, Ordering::Relaxed);
                data.fill(0);
                if !data.is_empty() {
                    data[0] = prev ^ 0x10;
                }
            }
            0x0064 => {
                data.fill(0);
            }
            0x0071 => {
                let idx = self.cmos_idx.load(Ordering::Relaxed) & 0x7f;
                let val = read_cmos_rtc(idx);
                data.fill(0);
                if !data.is_empty() {
                    data[0] = val;
                }
            }
            _ => {
                data.fill(0xff);
            }
        }
    }

    /// Returns `true` if the guest requested clean shutdown / reset.
    fn pio_write(&self, port: u16, data: &[u8]) -> bool {
        match port {
            COM1_BASE..=COM1_END => {
                self.serial.pio_write(port - COM1_BASE, data);
                false
            }
            0x0cf8 => {
                if data.len() == 4 {
                    let v = u32::from_le_bytes(data.try_into().unwrap());
                    self.pci_cfg_addr.store(v, Ordering::Relaxed);
                }
                false
            }
            0x0cf9 => {
                // PCI Reset Control Register (SYS_RST | RST_CPU = 0x06)
                data.len() == 1 && (data[0] & 0x06) == 0x06
            }
            0x0cfc..=0x0cff => {
                let addr = self.pci_cfg_addr.load(Ordering::Relaxed);
                if let Some(off) = pci_cf8_ecam_offset(addr, port, data.len()) {
                    self.pci.ecam_write(off, data);
                }
                false
            }
            X86_ACPI_SLEEP_PORT => {
                // SLP_EN is bit 5 (0x20) in ACPI HW_REDUCED SLEEP_CONTROL_REG.
                !data.is_empty() && (data[0] & 0x20) != 0
            }
            X86_ACPI_RESET_PORT => data == [ACPI_RESET_VALUE],
            0x0064 => {
                // i8042 pulse reset line command (0xFE)
                !data.is_empty() && data[0] == 0xfe
            }
            0x0061 => {
                if !data.is_empty() {
                    self.speaker_port.store(data[0] & 0x0f, Ordering::Relaxed);
                }
                false
            }
            0x0070 => {
                if !data.is_empty() {
                    self.cmos_idx.store(data[0], Ordering::Relaxed);
                }
                false
            }
            _ => false,
        }
    }
}

fn to_bcd(v: u8) -> u8 {
    ((v / 10) << 4) | (v % 10)
}

fn read_cmos_rtc(reg: u8) -> u8 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let t = secs as i64;
    unsafe {
        libc::gmtime_r(&t, &mut tm);
    }
    match reg {
        0x00 => to_bcd(tm.tm_sec.clamp(0, 59) as u8),
        0x02 => to_bcd(tm.tm_min.clamp(0, 59) as u8),
        0x04 => to_bcd(tm.tm_hour.clamp(0, 23) as u8),
        0x06 => to_bcd((tm.tm_wday + 1).clamp(1, 7) as u8),
        0x07 => to_bcd(tm.tm_mday.clamp(1, 31) as u8),
        0x08 => to_bcd((tm.tm_mon + 1).clamp(1, 12) as u8),
        0x09 => to_bcd(((tm.tm_year + 1900) % 100).clamp(0, 99) as u8),
        0x32 => to_bcd(((tm.tm_year + 1900) / 100).clamp(19, 99) as u8),
        0x0a => 0x26, // 32.768 kHz, UIP=0
        0x0b => 0x02, // 24h BCD mode
        0x0c => 0x00,
        0x0d => 0x80, // VRT=1 (valid RAM & time)
        _ => 0x00,
    }
}

fn configure_vcpu_cpuid(base: &CpuId, cpu_idx: usize, num_cpus: usize) -> Result<CpuId, String> {
    let mut cpuid = base.clone();
    let mut max_ext_leaf: u32 = 0;
    let mut brand_seen = [false; 3];
    for entry in cpuid.as_mut_slice().iter_mut() {
        match entry.function {
            0x0000_0001 => {
                entry.ebx = (entry.ebx & 0x0000_00ff)
                    | (8u32 << 8)
                    | (((num_cpus.min(255) as u32) & 0xff) << 16)
                    | (((cpu_idx as u32) & 0xff) << 24);
                entry.ecx = (entry.ecx | (1u32 << 31)) & !(1u32 << 5);
                if num_cpus > 1 {
                    entry.edx |= 1u32 << 28;
                } else {
                    entry.edx &= !(1u32 << 28);
                }
            }
            0x0000_000b | 0x0000_001f => {
                entry.edx = cpu_idx as u32;
                let level_type = (entry.ecx >> 8) & 0xff;
                if level_type == 1 {
                    entry.ebx = 1;
                } else if level_type == 2 {
                    entry.ebx = num_cpus as u32;
                }
            }
            CPUID_LEAF_EXT_MAX => {
                max_ext_leaf = entry.eax;
            }
            0x8000_0001 => {
                entry.ecx &= !(1u32 << 2);
            }
            CPUID_LEAF_BRAND_START..=CPUID_LEAF_BRAND_END => {
                let idx = (entry.function - CPUID_LEAF_BRAND_START) as usize;
                brand_seen[idx] = true;
                mask_cpuid_brand_leaf(
                    entry.function,
                    &mut entry.eax,
                    &mut entry.ebx,
                    &mut entry.ecx,
                    &mut entry.edx,
                );
            }
            _ => {}
        }
    }
    if max_ext_leaf >= CPUID_LEAF_BRAND_END && brand_seen.iter().any(|&seen| !seen) {
        let masked_leaves = encode_cpuid_brand_leaves(GUEST_CPU_BRAND_STRING);
        for (idx, seen) in brand_seen.iter().enumerate() {
            if !seen {
                let leaf = CPUID_LEAF_BRAND_START + idx as u32;
                cpuid
                    .push(kvm_cpuid_entry2 {
                        function: leaf,
                        index: 0,
                        flags: 0,
                        eax: masked_leaves[idx][0],
                        ebx: masked_leaves[idx][1],
                        ecx: masked_leaves[idx][2],
                        edx: masked_leaves[idx][3],
                        padding: [0; 3],
                    })
                    .map_err(|e| {
                        format!("vcpu{cpu_idx}: failed to append CPUID brand leaf {leaf:#x}: {e:?}")
                    })?;
            }
        }
    }
    Ok(cpuid)
}

fn extract_phys_bits(cpuid: &CpuId) -> u32 {
    for entry in cpuid.as_slice() {
        if entry.function == 0x8000_0008 {
            let bits = entry.eax & 0xff;
            if (36..=52).contains(&bits) {
                return bits;
            }
        }
    }
    40
}

fn build_saveable_msr_list(kvm: &Kvm) -> Vec<u32> {
    let mut set = BTreeSet::new();
    if let Ok(list) = kvm.get_msr_index_list() {
        for &idx in list.as_slice() {
            if !should_skip_msr(idx) {
                set.insert(idx);
            }
        }
    }
    for &idx in ESSENTIAL_MSRS {
        set.insert(idx);
    }
    set.into_iter().collect()
}

fn detect_xsave_size(kvm: &Kvm, vm: &VmFd) -> usize {
    let sz = vm.check_extension_int(Cap::Xsave2);
    if sz > 0 {
        (sz as usize).max(std::mem::size_of::<kvm_xsave>())
    } else if kvm.check_extension(Cap::Xsave) {
        std::mem::size_of::<kvm_xsave>()
    } else {
        0
    }
}

fn capture_xsave(vcpu: &VcpuFd, xsave_size: usize) -> Result<Vec<u8>, String> {
    if xsave_size == 0 {
        return Ok(Vec::new());
    }
    let base_sz = std::mem::size_of::<kvm_xsave>();
    if xsave_size > base_sz {
        let fam_entries = (xsave_size - base_sz).div_ceil(std::mem::size_of::<u32>());
        let mut xs = Xsave::new(fam_entries)
            .map_err(|e| format!("Xsave::new({fam_entries}): {e:?}"))?;
        unsafe { vcpu.get_xsave2(&mut xs) }.map_err(|e| format!("KVM_GET_XSAVE2: {e}"))?;
        let mut out = Vec::with_capacity((1024 + fam_entries) * 4);
        for &w in &xs.as_fam_struct_ref().xsave.region {
            out.extend_from_slice(&w.to_le_bytes());
        }
        for &w in xs.as_slice() {
            out.extend_from_slice(&w.to_le_bytes());
        }
        Ok(out)
    } else {
        let xs = vcpu
            .get_xsave()
            .map_err(|e| format!("KVM_GET_XSAVE: {e}"))?;
        let mut out = Vec::with_capacity(base_sz);
        for &w in &xs.region {
            out.extend_from_slice(&w.to_le_bytes());
        }
        Ok(out)
    }
}

fn restore_xsave(vcpu: &VcpuFd, bytes: &[u8], host_xsave_size: usize) -> Result<(), String> {
    if bytes.is_empty() {
        return Ok(());
    }
    let base_sz = std::mem::size_of::<kvm_xsave>();
    if bytes.len() < base_sz || !bytes.len().is_multiple_of(4) {
        return Err(format!("invalid snapshot xsave size {}", bytes.len()));
    }
    let target_sz = bytes.len().max(host_xsave_size).max(base_sz);
    let fam_entries = target_sz
        .saturating_sub(base_sz)
        .div_ceil(std::mem::size_of::<u32>());
    let mut xs =
        Xsave::new(fam_entries).map_err(|e| format!("Xsave::new({fam_entries}): {e:?}"))?;
    {
        let region = &mut unsafe { xs.as_mut_fam_struct() }.xsave.region;
        for (i, word) in region.iter_mut().enumerate() {
            *word = u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap());
        }
    }
    let extra_words = (bytes.len() - base_sz) / 4;
    if extra_words > 0 {
        let dst = xs.as_mut_slice();
        for (i, word) in dst.iter_mut().take(extra_words).enumerate() {
            let off = base_sz + i * 4;
            *word = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        }
    }
    unsafe { vcpu.set_xsave2(&xs) }.map_err(|e| format!("KVM_SET_XSAVE: {e}"))
}

fn capture_msrs(vcpu: &VcpuFd, indices: &[u32]) -> Vec<(u32, u64)> {
    let mut out = Vec::with_capacity(indices.len() + 1);
    let mut entries: Vec<kvm_msr_entry> = indices
        .iter()
        .map(|&index| kvm_msr_entry {
            index,
            ..Default::default()
        })
        .collect();
    // Try fast batch read first; fall back to per-MSR read if host rejects any optional MSR.
    if let Ok(mut msrs) = Msrs::from_entries(&entries) {
        if let Ok(n) = vcpu.get_msrs(&mut msrs) {
            if n == entries.len() {
                for e in msrs.as_slice() {
                    out.push((e.index, e.data));
                }
            } else {
                entries.clear();
            }
        } else {
            entries.clear();
        }
    } else {
        entries.clear();
    }
    if out.is_empty() {
        for &index in indices {
            if let Ok(mut one) = Msrs::from_entries(&[kvm_msr_entry {
                index,
                ..Default::default()
            }]) {
                if vcpu.get_msrs(&mut one).ok() == Some(1) {
                    out.push((index, one.as_slice()[0].data));
                }
            }
        }
    }
    // Append MSR_IA32_TSC_DEADLINE last so it is restored after LAPIC and TSC.
    if let Ok(mut one) = Msrs::from_entries(&[kvm_msr_entry {
        index: MSR_TSC_DEADLINE,
        ..Default::default()
    }]) {
        if vcpu.get_msrs(&mut one).ok() == Some(1) {
            out.push((MSR_TSC_DEADLINE, one.as_slice()[0].data));
        }
    }
    out
}

fn get_vcpu_tsc_offset(vcpu: &VcpuFd) -> Option<u64> {
    let mut offset: u64 = 0;
    let mut attr = kvm_device_attr {
        flags: 0,
        group: KVM_VCPU_TSC_CTRL,
        attr: KVM_VCPU_TSC_OFFSET,
        addr: (&mut offset as *mut u64) as u64,
    };
    let rc = unsafe { libc::ioctl(vcpu.as_raw_fd(), KVM_GET_DEVICE_ATTR, &mut attr) };
    (rc == 0).then_some(offset)
}

fn set_vcpu_tsc_offset(vcpu: &VcpuFd, offset: u64) -> bool {
    let attr = kvm_device_attr {
        flags: 0,
        group: KVM_VCPU_TSC_CTRL,
        attr: KVM_VCPU_TSC_OFFSET,
        addr: (&offset as *const u64) as u64,
    };
    unsafe { libc::ioctl(vcpu.as_raw_fd(), KVM_SET_DEVICE_ATTR, &attr) == 0 }
}

fn get_vcpu_tsc(vcpu: &VcpuFd) -> Option<u64> {
    let mut msr = Msrs::from_entries(&[kvm_msr_entry {
        index: MSR_IA32_TSC,
        ..Default::default()
    }])
    .ok()?;
    (vcpu.get_msrs(&mut msr).ok() == Some(1)).then(|| msr.as_slice()[0].data)
}

fn set_vcpu_tsc(vcpu: &VcpuFd, tsc: u64) -> bool {
    Msrs::from_entries(&[kvm_msr_entry {
        index: MSR_IA32_TSC,
        data: tsc,
        ..Default::default()
    }])
    .ok()
    .and_then(|m| vcpu.set_msrs(&m).ok())
    .is_some_and(|n| n == 1)
}

fn restore_msrs(
    vcpu: &VcpuFd,
    msrs_list: &[(u32, u64)],
    cpu_idx: usize,
    strip_tsc: bool,
) -> Result<(), String> {
    let (normal_pairs, _tsc, deadline) = split_x86_msrs_for_tsc_sync(msrs_list, strip_tsc);
    let normal: Vec<kvm_msr_entry> = normal_pairs
        .into_iter()
        .map(|(index, data)| kvm_msr_entry {
            index,
            data,
            ..Default::default()
        })
        .collect();

    if !normal.is_empty() {
        let batch_ok = Msrs::from_entries(&normal)
            .ok()
            .and_then(|m| vcpu.set_msrs(&m).ok())
            .is_some_and(|n| n == normal.len());
        if !batch_ok {
            for entry in &normal {
                let single_ok = Msrs::from_entries(&[*entry])
                    .ok()
                    .and_then(|m| vcpu.set_msrs(&m).ok())
                    .is_some_and(|n| n == 1);
                if !single_ok && is_critical_msr(entry.index) {
                    return Err(format!(
                        "vcpu{cpu_idx}: KVM_SET_MSRS failed for critical MSR {:#x}",
                        entry.index
                    ));
                }
            }
        }
    }

    if let Some(val) = deadline {
        let entry = kvm_msr_entry {
            index: MSR_TSC_DEADLINE,
            data: val,
            ..Default::default()
        };
        let ok = Msrs::from_entries(&[entry])
            .ok()
            .and_then(|m| vcpu.set_msrs(&m).ok())
            .is_some_and(|n| n == 1);
        if !ok && val != 0 {
            return Err(format!(
                "vcpu{cpu_idx}: KVM_SET_MSRS failed for MSR_IA32_TSC_DEADLINE"
            ));
        }
    }
    Ok(())
}

fn capture_vcpu_state(
    vcpu: &VcpuFd,
    msr_indices: &[u32],
    xsave_size: usize,
) -> Result<X86VcpuSnapshot, String> {
    let mp_state = vcpu
        .get_mp_state()
        .map_err(|e| format!("KVM_GET_MP_STATE: {e}"))?
        .mp_state;
    let regs = vcpu.get_regs().map_err(|e| format!("KVM_GET_REGS: {e}"))?;
    let sregs = vcpu
        .get_sregs()
        .map_err(|e| format!("KVM_GET_SREGS: {e}"))?;
    let fpu = vcpu.get_fpu().map_err(|e| format!("KVM_GET_FPU: {e}"))?;
    let xsave = capture_xsave(vcpu, xsave_size)?;
    let xcrs = vcpu.get_xcrs().map_err(|e| format!("KVM_GET_XCRS: {e}"))?;
    let lapic = vcpu
        .get_lapic()
        .map_err(|e| format!("KVM_GET_LAPIC: {e}"))?;
    let events = vcpu
        .get_vcpu_events()
        .map_err(|e| format!("KVM_GET_VCPU_EVENTS: {e}"))?;
    let debugregs = vcpu
        .get_debug_regs()
        .map_err(|e| format!("KVM_GET_DEBUGREGS: {e}"))?;
    let msrs = capture_msrs(vcpu, msr_indices);

    Ok(X86VcpuSnapshot {
        mp_state,
        regs: pod_to_bytes(&regs),
        sregs: pod_to_bytes(&sregs),
        fpu: pod_to_bytes(&fpu),
        xsave,
        xcrs: pod_to_bytes(&xcrs),
        lapic: pod_to_bytes(&lapic),
        events: pod_to_bytes(&events),
        debugregs: pod_to_bytes(&debugregs),
        msrs,
    })
}

fn restore_vcpu_state(
    vcpu: &VcpuFd,
    snap: &X86VcpuSnapshot,
    cpu_idx: usize,
    host_xsave_size: usize,
    synced_tsc_offset: Option<u64>,
) -> Result<(), String> {
    let regs: kvm_regs = pod_from_bytes(&snap.regs, "vcpu_regs")?;
    let sregs: kvm_sregs = pod_from_bytes(&snap.sregs, "vcpu_sregs")?;
    let fpu: kvm_fpu = pod_from_bytes(&snap.fpu, "vcpu_fpu")?;
    let xcrs: kvm_xcrs = pod_from_bytes(&snap.xcrs, "vcpu_xcrs")?;
    let lapic: kvm_lapic_state = pod_from_bytes(&snap.lapic, "vcpu_lapic")?;
    let events: kvm_vcpu_events = pod_from_bytes(&snap.events, "vcpu_events")?;
    let debugregs: kvm_debugregs = pod_from_bytes(&snap.debugregs, "vcpu_debugregs")?;

    // Strict x86_64 KVM restore ordering:
    // 1. regs + sregs (sets CR0/CR3/CR4/EFER/segments/apic_base)
    // 2. xcrs BEFORE xsave (enables XCR0 feature bits before loading XSAVE components)
    // 3. xsave (or fpu fallback) + debugregs
    // 4. lapic BEFORE msrs (set_lapic resets TSC-deadline timer if mode changes)
    // 5. KVM_VCPU_TSC_OFFSET alignment (secondary vCPUs) + msrs (TSC before TSC_DEADLINE)
    // 6. vcpu_events + mp_state LAST + kvmclock_ctrl
    vcpu.set_regs(&regs)
        .map_err(|e| format!("vcpu{cpu_idx}: KVM_SET_REGS: {e}"))?;
    vcpu.set_sregs(&sregs)
        .map_err(|e| format!("vcpu{cpu_idx}: KVM_SET_SREGS: {e}"))?;
    vcpu.set_xcrs(&xcrs)
        .map_err(|e| format!("vcpu{cpu_idx}: KVM_SET_XCRS: {e}"))?;
    if !snap.xsave.is_empty() && host_xsave_size > 0 {
        restore_xsave(vcpu, &snap.xsave, host_xsave_size)
            .map_err(|e| format!("vcpu{cpu_idx}: {e}"))?;
    } else {
        vcpu.set_fpu(&fpu)
            .map_err(|e| format!("vcpu{cpu_idx}: KVM_SET_FPU: {e}"))?;
    }
    vcpu.set_debug_regs(&debugregs)
        .map_err(|e| format!("vcpu{cpu_idx}: KVM_SET_DEBUGREGS: {e}"))?;
    vcpu.set_lapic(&lapic)
        .map_err(|e| format!("vcpu{cpu_idx}: KVM_SET_LAPIC: {e}"))?;
    let strip_tsc = synced_tsc_offset.is_some_and(|off| set_vcpu_tsc_offset(vcpu, off));
    restore_msrs(vcpu, &snap.msrs, cpu_idx, strip_tsc)?;
    vcpu.set_vcpu_events(&events)
        .map_err(|e| format!("vcpu{cpu_idx}: KVM_SET_VCPU_EVENTS: {e}"))?;
    vcpu.set_mp_state(kvm_mp_state {
        mp_state: snap.mp_state,
    })
    .map_err(|e| format!("vcpu{cpu_idx}: KVM_SET_MP_STATE: {e}"))?;
    let _ = vcpu.kvmclock_ctrl();
    Ok(())
}

fn kvm_max_vcpus(kvm: &Kvm) -> usize {
    let max = unsafe { libc::ioctl(kvm.as_raw_fd(), KVM_CHECK_EXTENSION, KVM_CAP_MAX_VCPUS) };
    let probed = if max > 0 {
        max as usize
    } else {
        let nr = unsafe { libc::ioctl(kvm.as_raw_fd(), KVM_CHECK_EXTENSION, KVM_CAP_NR_VCPUS) };
        if nr > 0 {
            nr as usize
        } else {
            X86_MAX_VCPUS
        }
    };
    probed.clamp(1, X86_MAX_VCPUS)
}

/// Probes the maximum vCPU count supported by host x86_64 KVM (`KVM_CAP_MAX_VCPUS`,
/// falling back to `KVM_CAP_NR_VCPUS`), clamped by 8-bit xAPIC (`X86_MAX_VCPUS = 254`).
pub fn max_vcpus() -> usize {
    match Kvm::new() {
        Ok(kvm) => kvm_max_vcpus(&kvm),
        Err(_) => X86_MAX_VCPUS,
    }
}

struct X86DirtyTrackState {
    enabled: bool,
    slot_bitmaps: Vec<Vec<u64>>,
    vsock: Option<Arc<VirtioVsock>>,
}

/// Manages x86_64 KVM multi-slot guest RAM dirty-page logging (`KVM_MEM_LOG_DIRTY_PAGES`,
/// `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` + `KVM_GET_DIRTY_LOG` + `KVM_CLEAR_DIRTY_LOG`)
/// merged atomically with `GuestMemory`'s lock-free `DmaDirtyTracker`.
struct X86GuestDirtyTracker {
    vm: Arc<VmFd>,
    mem: Arc<GuestMemory>,
    host_page_size: usize,
    manual_dirty_clear: bool,
    state: Mutex<X86DirtyTrackState>,
}

impl X86GuestDirtyTracker {
    fn new(vm: Arc<VmFd>, mem: Arc<GuestMemory>, manual_dirty_clear: bool) -> Self {
        Self {
            vm,
            mem,
            host_page_size: host_page_size(),
            manual_dirty_clear,
            state: Mutex::new(X86DirtyTrackState {
                enabled: false,
                slot_bitmaps: Vec::new(),
                vsock: None,
            }),
        }
    }

    fn attach_vsock(&self, vsock: Option<Arc<VirtioVsock>>) {
        self.state.lock().unwrap().vsock = vsock;
    }

    fn set_region_retry(&self, region: kvm_userspace_memory_region) -> Result<(), String> {
        loop {
            match unsafe { self.vm.set_user_memory_region(region) } {
                Ok(()) => return Ok(()),
                Err(e) if e.errno() == libc::EINTR => continue,
                Err(e) => {
                    return Err(format!(
                        "KVM_SET_USER_MEMORY_REGION(slot={}, flags={:#x}): {e}",
                        region.slot, region.flags
                    ));
                }
            }
        }
    }

    fn ioctl_get_dirty_log(&self, slot: u32, bitmap: &mut [u64]) -> Result<(), String> {
        let log = KvmDirtyLog {
            slot,
            padding1: 0,
            dirty_bitmap: bitmap.as_mut_ptr() as *mut libc::c_void,
        };
        loop {
            let rc = unsafe { libc::ioctl(self.vm.as_raw_fd(), KVM_GET_DIRTY_LOG, &log) };
            if rc == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(format!("KVM_GET_DIRTY_LOG(slot={slot}): {err}"));
        }
    }

    fn ioctl_clear_dirty_log(
        &self,
        slot: u32,
        first_page: u64,
        num_pages: u32,
        sub_bitmap: &mut [u64],
    ) -> Result<(), String> {
        let mut clear = KvmClearDirtyLog {
            slot,
            num_pages,
            first_page,
            dirty_bitmap: sub_bitmap.as_mut_ptr() as *mut libc::c_void,
        };
        loop {
            let rc = unsafe { libc::ioctl(self.vm.as_raw_fd(), KVM_CLEAR_DIRTY_LOG, &mut clear) };
            if rc == 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(format!(
                "KVM_CLEAR_DIRTY_LOG(slot={slot}, first={first_page}, n={num_pages}): {err}"
            ));
        }
    }

    fn enable_dirty_tracking(&self) -> Result<bool, String> {
        let mut st = self.state.lock().unwrap();
        if st.enabled {
            return Ok(self.manual_dirty_clear);
        }
        if self.host_page_size == 0 || !self.mem.len().is_multiple_of(self.host_page_size) {
            return Err("guest RAM size is not aligned to host page size".to_string());
        }
        let regions = self.mem.regions();
        let mut bitmaps = Vec::with_capacity(regions.len());
        for (slot_idx, &(gpa, host_off, byte_len)) in regions.iter().enumerate() {
            if !byte_len.is_multiple_of(self.host_page_size) {
                for (rb_idx, &(rb_gpa, rb_off, rb_len)) in regions.iter().take(slot_idx).enumerate() {
                    let _ = self.set_region_retry(kvm_userspace_memory_region {
                        slot: rb_idx as u32,
                        flags: 0,
                        guest_phys_addr: rb_gpa,
                        memory_size: rb_len as u64,
                        userspace_addr: unsafe { self.mem.host_ptr().add(rb_off) } as u64,
                    });
                }
                return Err(format!(
                    "KVM memslot {slot_idx} length {byte_len:#x} not page aligned"
                ));
            }
            let region = kvm_userspace_memory_region {
                slot: slot_idx as u32,
                flags: KVM_MEM_LOG_DIRTY_PAGES,
                guest_phys_addr: gpa,
                memory_size: byte_len as u64,
                userspace_addr: unsafe { self.mem.host_ptr().add(host_off) } as u64,
            };
            if let Err(e) = self.set_region_retry(region) {
                for (rb_idx, &(rb_gpa, rb_off, rb_len)) in regions.iter().take(slot_idx).enumerate() {
                    let _ = self.set_region_retry(kvm_userspace_memory_region {
                        slot: rb_idx as u32,
                        flags: 0,
                        guest_phys_addr: rb_gpa,
                        memory_size: rb_len as u64,
                        userspace_addr: unsafe { self.mem.host_ptr().add(rb_off) } as u64,
                    });
                }
                return Err(e);
            }
            let slot_pages = byte_len / self.host_page_size;
            bitmaps.push(vec![0u64; slot_pages.div_ceil(64)]);
        }
        self.mem.enable_dma_dirty_tracking();
        let _ = self.mem.swap_dma_dirty_pages();
        if let Some(ref vsock) = st.vsock {
            if let Err(e) = vsock.enable_dirty_log(&self.mem) {
                self.mem.disable_dma_dirty_tracking();
                for (rb_idx, &(rb_gpa, rb_off, rb_len)) in regions.iter().enumerate() {
                    let _ = self.set_region_retry(kvm_userspace_memory_region {
                        slot: rb_idx as u32,
                        flags: 0,
                        guest_phys_addr: rb_gpa,
                        memory_size: rb_len as u64,
                        userspace_addr: unsafe { self.mem.host_ptr().add(rb_off) } as u64,
                    });
                }
                return Err(e);
            }
        }
        st.slot_bitmaps = bitmaps;
        st.enabled = true;
        Ok(self.manual_dirty_clear)
    }

    fn harvest_dirty_bitmap(&self) -> Result<Vec<u64>, String> {
        let mut st = self.state.lock().unwrap();
        if !st.enabled {
            return Err("KVM dirty tracking is not enabled".to_string());
        }
        let total_pages = self.mem.len() / self.host_page_size;
        let mut merged = vec![0u64; total_pages.div_ceil(64)];
        let regions = self.mem.regions();
        if st.slot_bitmaps.len() != regions.len() {
            return Err("KVM dirty tracker slot layout mismatch".to_string());
        }
        for (slot_idx, &(_gpa, host_off, byte_len)) in regions.iter().enumerate() {
            let slot_pages = byte_len / self.host_page_size;
            let bm = &mut st.slot_bitmaps[slot_idx];
            bm.fill(0);
            self.ioctl_get_dirty_log(slot_idx as u32, bm)?;

            if self.manual_dirty_clear {
                let mut first_nz: Option<usize> = None;
                let mut last_nz: usize = 0;
                for (w_idx, &word) in bm.iter().enumerate() {
                    if word != 0 {
                        if first_nz.is_none() {
                            first_nz = Some(w_idx);
                        }
                        last_nz = w_idx;
                    }
                }
                if let Some(first_w) = first_nz {
                    let mut cur_w = first_w;
                    let max_chunk_words = 65_536usize;
                    while cur_w <= last_nz {
                        let end_w = (cur_w + max_chunk_words - 1).min(last_nz);
                        let first_page = (cur_w * 64) as u64;
                        let max_pages =
                            ((end_w + 1 - cur_w) * 64).min(slot_pages - cur_w * 64);
                        let num_pages = u32::try_from(max_pages)
                            .map_err(|_| "dirty log clear range overflows u32".to_string())?;
                        self.ioctl_clear_dirty_log(
                            slot_idx as u32,
                            first_page,
                            num_pages,
                            &mut bm[cur_w..=end_w],
                        )?;
                        cur_w = end_w + 1;
                    }
                }
            }

            or_slot_bitmap_into_ram_bitmap(
                &mut merged,
                bm,
                host_off / self.host_page_size,
                slot_pages,
            );
        }

        let dma_dirty = self.mem.swap_dma_dirty_pages();
        merge_dirty_bitmaps(&mut merged, &dma_dirty);
        if let Some(ref vsock) = st.vsock {
            vsock.harvest_dirty_into_ram_bitmap(&self.mem, self.host_page_size, &mut merged);
        }
        Ok(merged)
    }

    fn disable_dirty_tracking(&self) -> Result<(), String> {
        let mut st = self.state.lock().unwrap();
        if !st.enabled {
            return Ok(());
        }
        self.mem.disable_dma_dirty_tracking();
        let mut first_err: Option<String> = None;
        if let Some(ref vsock) = st.vsock {
            if let Err(e) = vsock.disable_dirty_log() {
                first_err = Some(e);
            }
        }
        for (slot_idx, (gpa, host_off, byte_len)) in self.mem.regions().into_iter().enumerate() {
            let region = kvm_userspace_memory_region {
                slot: slot_idx as u32,
                flags: 0,
                guest_phys_addr: gpa,
                memory_size: byte_len as u64,
                userspace_addr: unsafe { self.mem.host_ptr().add(host_off) } as u64,
            };
            if let Err(e) = self.set_region_retry(region) {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
        st.slot_bitmaps.clear();
        st.enabled = false;
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

struct X86KvmVm {
    _kvm: Kvm,
    vm: Arc<VmFd>,
    vcpus: Vec<VcpuFd>,
    phys_bits: u32,
    xsave_size: usize,
    msr_indices: Arc<[u32]>,
    manual_dirty_clear: bool,
    tsc_khz: u64,
    tsc_scaling_supported: bool,
    dirty_tracker: Option<Arc<X86GuestDirtyTracker>>,
    _mem: Option<Arc<GuestMemory>>,
}

impl X86KvmVm {
    fn create_empty(num_cpus: usize) -> Result<Self, String> {
        let kvm = Kvm::new().map_err(|e| format!("open /dev/kvm: {e}"))?;
        let ver = kvm.get_api_version();
        if ver != KVM_API_VERSION {
            return Err(format!("/dev/kvm API version {ver}, want {KVM_API_VERSION}"));
        }
        let hw_max = kvm_max_vcpus(&kvm);
        if num_cpus == 0 || num_cpus > hw_max {
            return Err(format!(
                "invalid vCPU count {num_cpus} (host x86_64 KVM supports 1..={hw_max})"
            ));
        }
        let vm = Arc::new(
            kvm.create_vm()
                .map_err(|e| format!("KVM_CREATE_VM: {e}"))?,
        );

        let mut manual_dirty_clear = false;
        let cap_bits = unsafe {
            libc::ioctl(
                vm.as_raw_fd(),
                KVM_CHECK_EXTENSION,
                KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2,
            )
        };
        if cap_bits > 0 && ((cap_bits as u64) & KVM_DIRTY_LOG_MANUAL_PROTECT_ENABLE) != 0 {
            let enable = KvmEnableCap {
                cap: KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2 as u32,
                flags: 0,
                args: [KVM_DIRTY_LOG_MANUAL_PROTECT_ENABLE, 0, 0, 0],
                pad: [0u8; 64],
            };
            if unsafe { libc::ioctl(vm.as_raw_fd(), KVM_ENABLE_CAP, &enable) } == 0 {
                manual_dirty_clear = true;
            }
        }
        let tsc_scaling_supported =
            unsafe { libc::ioctl(vm.as_raw_fd(), KVM_CHECK_EXTENSION, KVM_CAP_TSC_CONTROL) } > 0;

        vm.set_tss_address(X86_TSS_ADDR as usize)
            .map_err(|e| format!("KVM_SET_TSS_ADDR: {e}"))?;
        vm.set_identity_map_address(X86_IDMAP_ADDR)
            .map_err(|e| format!("KVM_SET_IDENTITY_MAP_ADDR: {e}"))?;
        vm.create_irq_chip()
            .map_err(|e| format!("KVM_CREATE_IRQCHIP: {e}"))?;
        vm.create_pit2(kvm_pit_config {
            flags: KVM_PIT_SPEAKER_DUMMY,
            pad: [0; 15],
        })
        .map_err(|e| format!("KVM_CREATE_PIT2: {e}"))?;

        let base_cpuid = kvm
            .get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)
            .map_err(|e| format!("KVM_GET_SUPPORTED_CPUID: {e}"))?;
        let phys_bits = extract_phys_bits(&base_cpuid);
        let xsave_size = detect_xsave_size(&kvm, &vm);
        let msr_indices: Arc<[u32]> = Arc::from(build_saveable_msr_list(&kvm));

        let mut vcpus = Vec::with_capacity(num_cpus);
        for cpu_idx in 0..num_cpus {
            let vcpu = vm
                .create_vcpu(cpu_idx as u64)
                .map_err(|e| format!("KVM_CREATE_VCPU({cpu_idx}): {e}"))?;
            let cpuid = configure_vcpu_cpuid(&base_cpuid, cpu_idx, num_cpus)?;
            vcpu.set_cpuid2(&cpuid)
                .map_err(|e| format!("vcpu{cpu_idx}: KVM_SET_CPUID2: {e}"))?;
            vcpus.push(vcpu);
        }

        let tsc_khz = vcpus
            .first()
            .map(|vcpu0| {
                let rc = unsafe { libc::ioctl(vcpu0.as_raw_fd(), KVM_GET_TSC_KHZ) };
                if rc > 0 {
                    rc as u64
                } else {
                    0
                }
            })
            .unwrap_or(0);

        Ok(Self {
            _kvm: kvm,
            vm,
            vcpus,
            phys_bits,
            xsave_size,
            msr_indices,
            manual_dirty_clear,
            tsc_khz,
            tsc_scaling_supported,
            dirty_tracker: None,
            _mem: None,
        })
    }

    fn attach_memory(&mut self, mem: Arc<GuestMemory>) -> Result<(), String> {
        let max_gpa = 1u64.checked_shl(self.phys_bits).unwrap_or(u64::MAX);
        if mem.end() > max_gpa {
            return Err(format!(
                "guest RAM end {:#x} exceeds host physical address limit {max_gpa:#x} ({}-bit)",
                mem.end(),
                self.phys_bits
            ));
        }
        for (slot_idx, (gpa, host_off, byte_len)) in mem.regions().into_iter().enumerate() {
            let region = kvm_userspace_memory_region {
                slot: slot_idx as u32,
                flags: 0,
                guest_phys_addr: gpa,
                memory_size: byte_len as u64,
                userspace_addr: unsafe { mem.host_ptr().add(host_off) } as u64,
            };
            unsafe { self.vm.set_user_memory_region(region) }.map_err(|e| {
                format!(
                    "KVM_SET_USER_MEMORY_REGION(slot={slot_idx}, gpa={gpa:#x}, len={byte_len:#x}): {e}"
                )
            })?;
        }
        self.dirty_tracker = Some(Arc::new(X86GuestDirtyTracker::new(
            Arc::clone(&self.vm),
            Arc::clone(&mem),
            self.manual_dirty_clear,
        )));
        self._mem = Some(mem);
        Ok(())
    }

    #[allow(dead_code)]
    fn enable_dirty_tracking(&self) -> Result<bool, String> {
        let tracker = self
            .dirty_tracker
            .as_ref()
            .ok_or_else(|| "KVM guest RAM is not attached".to_string())?;
        tracker.enable_dirty_tracking()
    }

    #[allow(dead_code)]
    fn harvest_dirty_bitmap(&self) -> Result<Vec<u64>, String> {
        let tracker = self
            .dirty_tracker
            .as_ref()
            .ok_or_else(|| "KVM guest RAM is not attached".to_string())?;
        tracker.harvest_dirty_bitmap()
    }

    #[allow(dead_code)]
    fn disable_dirty_tracking(&self) -> Result<(), String> {
        let tracker = self
            .dirty_tracker
            .as_ref()
            .ok_or_else(|| "KVM guest RAM is not attached".to_string())?;
        tracker.disable_dirty_tracking()
    }

    fn configure_vcpu0_boot(&self, loaded: X86LoadedKernel) -> Result<(), String> {
        let vcpu = &self.vcpus[0];
        let mut sregs = vcpu
            .get_sregs()
            .map_err(|e| format!("vcpu0: KVM_GET_SREGS: {e}"))?;

        let code_seg = kvm_segment {
            base: 0,
            limit: 0xffff_ffff,
            selector: 0x08,
            type_: 11,
            present: 1,
            dpl: 0,
            db: 0,
            s: 1,
            l: 1,
            g: 1,
            avl: 0,
            unusable: 0,
            padding: 0,
        };
        let data_seg = kvm_segment {
            base: 0,
            limit: 0xffff_ffff,
            selector: 0x10,
            type_: 3,
            present: 1,
            dpl: 0,
            db: 1,
            s: 1,
            l: 0,
            g: 1,
            avl: 0,
            unusable: 0,
            padding: 0,
        };
        let tss_seg = kvm_segment {
            base: 0,
            limit: 0x67,
            selector: 0x18,
            type_: 11,
            present: 1,
            dpl: 0,
            db: 0,
            s: 0,
            l: 0,
            g: 0,
            avl: 0,
            unusable: 0,
            padding: 0,
        };
        sregs.cs = code_seg;
        sregs.ds = data_seg;
        sregs.es = data_seg;
        sregs.fs = data_seg;
        sregs.gs = data_seg;
        sregs.ss = data_seg;
        sregs.tr = tss_seg;
        sregs.gdt.base = X86_GDT_GPA;
        sregs.gdt.limit = 39;
        sregs.idt.base = X86_IDT_GPA;
        sregs.idt.limit = 0;
        sregs.cr0 = X86_CR0_LONG;
        sregs.cr3 = X86_PML4_GPA;
        sregs.cr4 = X86_CR4_PAE;
        sregs.efer = X86_EFER_LONG;

        vcpu.set_sregs(&sregs)
            .map_err(|e| format!("vcpu0: KVM_SET_SREGS: {e}"))?;

        let regs = kvm_regs {
            rip: loaded.entry_rip,
            rsi: X86_ZERO_PAGE,
            rsp: X86_BOOT_STACK,
            rflags: 0x2,
            ..Default::default()
        };
        vcpu.set_regs(&regs)
            .map_err(|e| format!("vcpu0: KVM_SET_REGS: {e}"))?;

        let fpu = kvm_fpu {
            fcw: 0x037f,
            mxcsr: 0x1f80,
            ..Default::default()
        };
        vcpu.set_fpu(&fpu)
            .map_err(|e| format!("vcpu0: KVM_SET_FPU: {e}"))?;
        Ok(())
    }

    fn prefault_hotset_bounded(
        &self,
        mem: &GuestMemory,
        hotset: &HotSet,
        max_bytes: usize,
    ) -> usize {
        if hotset.extents.is_empty() || self.vcpus.is_empty() || max_bytes == 0 {
            return 0;
        }
        let supported = unsafe {
            libc::ioctl(
                self.vm.as_raw_fd(),
                KVM_CHECK_EXTENSION,
                KVM_CAP_PRE_FAULT_MEM,
            )
        };
        if supported <= 0 {
            return 0;
        }
        let (sync_extents, _tail) =
            clamp_hot_extents(&hotset.extents, max_bytes, mem.len(), host_page_size());
        let vcpu_fd = self.vcpus[0].as_raw_fd();
        let mut prefaulted = 0usize;
        for ext in &sync_extents {
            let mut off = ext.offset;
            let mut rem = ext.len;
            while rem > 0 {
                let Some(gpa) = mem.file_offset_to_gpa(off) else {
                    break;
                };
                // Keep each prefault request within one contiguous GPA segment.
                let Some(off_end) = off.checked_add(rem) else {
                    break;
                };
                let chunk = if off < X86_HOLE_START && off_end > X86_HOLE_START {
                    X86_HOLE_START - off
                } else {
                    rem
                };
                let mut req = KvmPreFaultMemory {
                    gpa,
                    size: chunk,
                    flags: 0,
                    padding: [0; 5],
                };
                let mut inner_rem = chunk;
                while inner_rem > 0 {
                    let rc = unsafe { libc::ioctl(vcpu_fd, KVM_PRE_FAULT_MEM, &mut req) };
                    if rc == 0 {
                        let done = inner_rem.saturating_sub(req.size);
                        prefaulted += done as usize;
                        if req.size == 0 || done == 0 {
                            break;
                        }
                        inner_rem = req.size;
                    } else {
                        let errno = std::io::Error::last_os_error().raw_os_error();
                        if errno == Some(libc::EINTR) || errno == Some(libc::EAGAIN) {
                            let done = inner_rem.saturating_sub(req.size);
                            prefaulted += done as usize;
                            inner_rem = req.size;
                            continue;
                        }
                        return prefaulted;
                    }
                }
                off += chunk;
                rem -= chunk;
            }
        }
        prefaulted
    }

    fn restore_state(&self, snap: &X86VmSnapshot) -> Result<(), String> {
        if snap.vcpus.len() != self.vcpus.len() {
            return Err(format!(
                "snapshot vCPU count {} != VM vCPU count {}",
                snap.vcpus.len(),
                self.vcpus.len()
            ));
        }

        // Restore VM-wide clock (flags MUST be 0 on KVM_SET_CLOCK), IRQCHIP, and PIT2.
        let clock = kvm_clock_data {
            clock: snap.vm.clock_ns,
            flags: 0,
            ..Default::default()
        };
        self.vm
            .set_clock(&clock)
            .map_err(|e| format!("KVM_SET_CLOCK: {e}"))?;

        let pic_master: kvm_irqchip = pod_from_bytes(&snap.vm.pic_master, "pic_master")?;
        let pic_slave: kvm_irqchip = pod_from_bytes(&snap.vm.pic_slave, "pic_slave")?;
        let ioapic: kvm_irqchip = pod_from_bytes(&snap.vm.ioapic, "ioapic")?;
        if pic_master.chip_id != KVM_IRQCHIP_PIC_MASTER {
            return Err(format!(
                "invalid snapshot pic_master chip_id {} (expected {KVM_IRQCHIP_PIC_MASTER})",
                pic_master.chip_id
            ));
        }
        if pic_slave.chip_id != KVM_IRQCHIP_PIC_SLAVE {
            return Err(format!(
                "invalid snapshot pic_slave chip_id {} (expected {KVM_IRQCHIP_PIC_SLAVE})",
                pic_slave.chip_id
            ));
        }
        if ioapic.chip_id != KVM_IRQCHIP_IOAPIC {
            return Err(format!(
                "invalid snapshot ioapic chip_id {} (expected {KVM_IRQCHIP_IOAPIC})",
                ioapic.chip_id
            ));
        }
        self.vm
            .set_irqchip(&pic_master)
            .map_err(|e| format!("KVM_SET_IRQCHIP(PIC_MASTER): {e}"))?;
        self.vm
            .set_irqchip(&pic_slave)
            .map_err(|e| format!("KVM_SET_IRQCHIP(PIC_SLAVE): {e}"))?;
        self.vm
            .set_irqchip(&ioapic)
            .map_err(|e| format!("KVM_SET_IRQCHIP(IOAPIC): {e}"))?;

        let pit2: kvm_pit_state2 = pod_from_bytes(&snap.vm.pit2, "pit2")?;
        self.vm
            .set_pit2(&pit2)
            .map_err(|e| format!("KVM_SET_PIT2: {e}"))?;

        // Restore vCPU 0 first so its KVM_VCPU_TSC_OFFSET can be aligned onto secondary vCPUs
        // before arming secondary MSR_IA32_TSC_DEADLINE timers (eliminates cross-vCPU TSC drift).
        let mut synced_tsc_offset: Option<u64> = None;
        for (cpu_idx, (vcpu, vsnap)) in self.vcpus.iter().zip(snap.vcpus.iter()).enumerate() {
            let offset = if cpu_idx == 0 {
                None
            } else {
                synced_tsc_offset
            };
            restore_vcpu_state(vcpu, vsnap, cpu_idx, self.xsave_size, offset)?;
            if cpu_idx == 0 && self.vcpus.len() > 1 {
                synced_tsc_offset = get_vcpu_tsc_offset(vcpu);
            }
        }
        Ok(())
    }

    fn irq_backend(&self) -> Arc<dyn SpiBackend> {
        Arc::new(KvmIrqBackend {
            vm: Arc::clone(&self.vm),
        })
    }

    fn irq_pulse_fn(&self, gsi: u32) -> Arc<dyn Fn() + Send + Sync> {
        let vm = Arc::clone(&self.vm);
        Arc::new(move || {
            let _ = vm.set_irq_line(gsi, true);
            let _ = vm.set_irq_line(gsi, false);
        })
    }
}

struct PauseState {
    paused: bool,
    parked: usize,
    capture_epoch: u64,
    captured: usize,
    vcpu_snaps: Vec<Option<Result<X86VcpuSnapshot, String>>>,
    paused_at: Option<Instant>,
    paused_clock_ns: Option<u64>,
    vcpu0_paused_tsc: Option<u64>,
    resume_clock_epoch: u64,
    resume_vcpu0_done_epoch: u64,
    resume_tsc_target: Option<u64>,
    resume_tsc_offset: Option<u64>,
}

type ParentRamRef = Option<(PathBuf, Option<FileIdentity>)>;

struct X86SnapCtx {
    control_sock: Option<PathBuf>,
    ctrl_listener: Option<UnixListener>,
    ctrl_stream: Option<UnixStream>,
    control_peer_pid: Option<libc::pid_t>,
    allow_snapshot: bool,
    mem: Arc<GuestMemory>,
    parent_ram: ParentRamRef,
    net_pause: Arc<crate::net::NetPauseControl>,
    disk_sizes: Vec<u64>,
    root_blk: Option<Arc<VirtioBlk>>,
    irq_mux: Arc<SpiMux>,
    bus: Arc<X86Bus>,
    ready_msg: &'static str,
    vsock: Option<Arc<VirtioVsock>>,
}

fn setup_control_signalfd() -> Result<OwnedFd, String> {
    unsafe {
        let mut sfd_mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut sfd_mask);
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGUSR1, libc::SIGUSR2] {
            libc::sigaddset(&mut sfd_mask, sig);
        }
        let mut block_mask = sfd_mask;
        libc::sigaddset(&mut block_mask, vcpu_kick_sig());
        let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &block_mask, std::ptr::null_mut());
        if rc != 0 {
            return Err(format!("pthread_sigmask: errno={rc}"));
        }
        let fd = libc::signalfd(-1, &sfd_mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
        if fd < 0 {
            return Err(format!("signalfd: {}", std::io::Error::last_os_error()));
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

fn read_signalfd_sig(fd: RawFd) -> Option<libc::c_int> {
    let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
    let n = unsafe {
        libc::read(
            fd,
            (&mut info as *mut libc::signalfd_siginfo).cast::<libc::c_void>(),
            std::mem::size_of::<libc::signalfd_siginfo>(),
        )
    };
    if n == std::mem::size_of::<libc::signalfd_siginfo>() as isize {
        Some(info.ssi_signo as libc::c_int)
    } else {
        None
    }
}

fn create_eventfd() -> Result<OwnedFd, String> {
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd < 0 {
        return Err(format!("eventfd: {}", std::io::Error::last_os_error()));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn install_kick_signal_handler() {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = noop_sig_handler as *const () as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        libc::sigaction(vcpu_kick_sig(), &sa, std::ptr::null_mut());
    }
}

fn configure_vcpu_signal_mask(vcpu: &VcpuFd) -> Result<(), String> {
    let kick = vcpu_kick_sig();
    unsafe {
        let mut block: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut block);
        libc::sigaddset(&mut block, kick);
        let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &block, std::ptr::null_mut());
        if rc != 0 {
            return Err(format!("block vcpu kick signal: errno={rc}"));
        }
        let mut current: libc::sigset_t = std::mem::zeroed();
        libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut current);
        libc::sigdelset(&mut current, kick);
        let mut kvm_mask = KvmSignalMask {
            len: 8,
            sigset: [0u8; 8],
        };
        std::ptr::copy_nonoverlapping(
            (&current as *const libc::sigset_t).cast::<u8>(),
            kvm_mask.sigset.as_mut_ptr(),
            8,
        );
        let irc = libc::ioctl(vcpu.as_raw_fd(), KVM_SET_SIGNAL_MASK as _, &kvm_mask);
        if irc < 0 {
            return Err(format!(
                "KVM_SET_SIGNAL_MASK: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

fn drain_pending_kick_sig() {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, vcpu_kick_sig());
        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        while libc::sigtimedwait(&set, std::ptr::null_mut(), &ts) > 0 {}
    }
}

fn current_kernel_tid() -> libc::pid_t {
    let raw = unsafe { libc::syscall(libc::SYS_gettid) };
    libc::pid_t::try_from(raw)
        .ok()
        .filter(|&tid| tid > 0)
        .unwrap_or(0)
}

fn kick_all_vcpus(tids: &Mutex<Vec<libc::pid_t>>, skip_tid: Option<libc::pid_t>) {
    static LOGGED_TGKILL_ERR: AtomicBool = AtomicBool::new(false);
    let self_pid = unsafe { libc::getpid() };
    if self_pid <= 0 {
        return;
    }
    let sig = vcpu_kick_sig();
    let list = tids.lock().unwrap_or_else(|e| e.into_inner());
    for &tid in list.iter() {
        if tid <= 0 || skip_tid == Some(tid) {
            continue;
        }
        // Issue SYS_tgkill directly instead of libc::pthread_kill because musl emits
        // SYS_tkill, which the seccomp filter denies with ENOSYS while allowing
        // SYS_tgkill pinned to self_pid. Holding the tids lock guarantees the target
        // thread cannot drop its TidGuard and exit (allowing TID reuse) mid-syscall.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_tgkill,
                self_pid as libc::c_long,
                tid as libc::c_long,
                sig as libc::c_long,
            )
        };
        if rc != 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno != libc::ESRCH && !LOGGED_TGKILL_ERR.swap(true, Ordering::Relaxed) {
                eprintln!(
                    "kido-vmm: vcpu tgkill(pid={self_pid}, tid={tid}, sig={sig}) failed: errno={errno}"
                );
            }
        }
    }
}

fn signal_shutdown(
    shutdown: &AtomicBool,
    tids: &Mutex<Vec<libc::pid_t>>,
    wake_fd: RawFd,
    my_tid: libc::pid_t,
) {
    if !shutdown.swap(true, Ordering::AcqRel) {
        let val = 1u64;
        unsafe {
            libc::write(wake_fd, (&val as *const u64).cast::<libc::c_void>(), 8);
        }
    }
    kick_all_vcpus(tids, Some(my_tid));
}

fn bind_control_socket(path: &Path) -> Result<UnixListener, String> {
    crate::net::bind_private_unix_socket(path, "control socket")
}

struct X86ControlHandlers<'a> {
    do_pause: &'a dyn Fn(&mut bool, &mut crate::metrics::VmRuntimeClock),
    do_resume: &'a dyn Fn(&mut bool, &mut crate::metrics::VmRuntimeClock),
    do_snapshot: &'a dyn Fn(&str, bool) -> Result<(), String>,
    do_promote_disk: &'a dyn Fn(&str, bool) -> Result<(), String>,
    do_cow3_export_delta: &'a dyn Fn(&str, bool) -> Result<String, String>,
    do_migrate_precopy_start: &'a dyn Fn(Option<&str>) -> Result<String, String>,
    do_migrate_precopy_round: &'a dyn Fn(&str) -> Result<String, String>,
    do_migrate_precopy_abort: &'a dyn Fn() -> Result<(), String>,
    do_migrate_finalize:
        &'a dyn Fn(&str, &mut bool, &mut crate::metrics::VmRuntimeClock) -> Result<String, String>,
    do_raid1_epoch_start: &'a dyn Fn(Option<&str>) -> Result<String, String>,
    do_raid1_epoch_capture:
        &'a dyn Fn(&str, &mut bool, &mut crate::metrics::VmRuntimeClock) -> Result<String, String>,
    do_raid1_epoch_stop: &'a dyn Fn() -> Result<(), String>,
    do_metrics: &'a dyn Fn(&crate::metrics::VmRuntimeClock) -> String,
}

fn dispatch_x86_control_command(
    trimmed: &str,
    is_paused: &mut bool,
    vm_clock: &mut crate::metrics::VmRuntimeClock,
    h: &X86ControlHandlers<'_>,
) -> (String, Duration) {
    let mut timeout = Duration::from_secs(5);
    let reply = if trimmed == "PAUSE" {
        (h.do_pause)(is_paused, vm_clock);
        if *is_paused {
            "OK\n".to_string()
        } else {
            "ERR failed to pause VM\n".to_string()
        }
    } else if trimmed == "RESUME" {
        (h.do_resume)(is_paused, vm_clock);
        "OK\n".to_string()
    } else if trimmed == "STATUS" {
        if *is_paused {
            "OK paused\n".to_string()
        } else {
            "OK running\n".to_string()
        }
    } else if trimmed == "METRICS" {
        format!("OK {}\n", (h.do_metrics)(vm_clock))
    } else if let Some(dir) = trimmed.strip_prefix("SNAPSHOT ") {
        match (h.do_snapshot)(dir, *is_paused) {
            Ok(()) => "OK\n".to_string(),
            Err(e) => format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
        }
    } else if let Some(dst) = trimmed.strip_prefix("PROMOTE_DISK ") {
        match (h.do_promote_disk)(dst, *is_paused) {
            Ok(()) => "OK\n".to_string(),
            Err(e) => format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
        }
    } else if let Some(arg) = trimmed.strip_prefix("COW3_EXPORT_DELTA ") {
        timeout = Duration::from_secs(300);
        match (h.do_cow3_export_delta)(arg, *is_paused) {
            Ok(json) => format!("OK {json}\n"),
            Err(e) => format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
        }
    } else if trimmed == "MIGRATE_PRECOPY_START" {
        match (h.do_migrate_precopy_start)(None) {
            Ok(json) => format!("OK {json}\n"),
            Err(e) => format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
        }
    } else if let Some(cfg_json) = trimmed.strip_prefix("MIGRATE_PRECOPY_START ") {
        match (h.do_migrate_precopy_start)(Some(cfg_json)) {
            Ok(json) => format!("OK {json}\n"),
            Err(e) => format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
        }
    } else if let Some(out_path) = trimmed.strip_prefix("MIGRATE_PRECOPY_ROUND ") {
        timeout = Duration::from_secs(300);
        match (h.do_migrate_precopy_round)(out_path) {
            Ok(json) => format!("OK {json}\n"),
            Err(e) => format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
        }
    } else if trimmed == "MIGRATE_PRECOPY_ABORT" {
        match (h.do_migrate_precopy_abort)() {
            Ok(()) => "OK\n".to_string(),
            Err(e) => format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
        }
    } else if let Some(out_dir) = trimmed.strip_prefix("MIGRATE_FINALIZE ") {
        timeout = Duration::from_secs(300);
        match (h.do_migrate_finalize)(out_dir, is_paused, vm_clock) {
            Ok(json) => format!("OK {json}\n"),
            Err(e) => format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
        }
    } else if trimmed == "RAID1_EPOCH_START" {
        match (h.do_raid1_epoch_start)(None) {
            Ok(json) => format!("OK {json}\n"),
            Err(e) => format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
        }
    } else if let Some(cfg_json) = trimmed.strip_prefix("RAID1_EPOCH_START ") {
        match (h.do_raid1_epoch_start)(Some(cfg_json)) {
            Ok(json) => format!("OK {json}\n"),
            Err(e) => format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
        }
    } else if let Some(out_dir) = trimmed.strip_prefix("RAID1_EPOCH_CAPTURE ") {
        timeout = Duration::from_secs(300);
        match (h.do_raid1_epoch_capture)(out_dir, is_paused, vm_clock) {
            Ok(json) => format!("OK {json}\n"),
            Err(e) => format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
        }
    } else if trimmed == "RAID1_EPOCH_STOP" {
        match (h.do_raid1_epoch_stop)() {
            Ok(()) => "OK\n".to_string(),
            Err(e) => format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
        }
    } else if trimmed == "GPU_LS" {
        "OK []\n".to_string()
    } else {
        "ERR unknown command\n".to_string()
    };
    (reply, timeout)
}

fn handle_control_client(
    mut stream: UnixStream,
    expected_peer_pid: Option<libc::pid_t>,
    is_paused: &mut bool,
    vm_clock: &mut crate::metrics::VmRuntimeClock,
    h: &X86ControlHandlers<'_>,
) {
    if !crate::check_control_peer_cred(&stream, expected_peer_pid) {
        return;
    }
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let Ok(reader_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(std::io::Read::take(
        reader_stream,
        crate::MAX_CONTROL_CMD_BYTES as u64,
    ));
    let mut line = String::new();
    let Ok(n) = reader.read_line(&mut line) else {
        return;
    };
    if n == 0 {
        return;
    }
    let reply = if line.contains('\0') {
        "ERR invalid command\n".to_string()
    } else if n >= crate::MAX_CONTROL_CMD_BYTES && !line.ends_with('\n') {
        "ERR command too long\n".to_string()
    } else {
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        let (reply, timeout) = dispatch_x86_control_command(trimmed, is_paused, vm_clock, h);
        let _ = stream.set_write_timeout(Some(timeout));
        reply
    };
    let _ = stream.write_all(reply.as_bytes());
    let _ = stream.flush();
}

impl X86KvmVm {
    #[allow(clippy::too_many_arguments)]
    fn run<FP, FR>(
        self,
        pin_cpus: &[usize],
        sig_fd: &OwnedFd,
        snap_ctx: X86SnapCtx,
        ready_fd: &mut Option<OwnedFd>,
        on_pause: FP,
        on_resume: FR,
    ) -> Result<(), String>
    where
        FP: Fn(),
        FR: Fn(),
    {
        install_kick_signal_handler();
        let wake_fd = Arc::new(create_eventfd()?);
        let mut ctrl_channel = snap_ctx
            .ctrl_stream
            .map(crate::ControlFdChannel::new);
        let control_peer_pid = snap_ctx.control_peer_pid;
        let ctrl_listener = if ctrl_channel.is_some() {
            None
        } else {
            match snap_ctx.ctrl_listener {
                Some(listener) => Some(listener),
                None => match snap_ctx.control_sock {
                    Some(ref p) => Some(bind_control_socket(p)?),
                    None => None,
                },
            }
        };
        struct SockCleanup(Option<PathBuf>);
        impl Drop for SockCleanup {
            fn drop(&mut self) {
                if let Some(ref p) = self.0 {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
        let _sock_cleanup = SockCleanup(if ctrl_channel.is_some() {
            None
        } else {
            snap_ctx.control_sock.clone()
        });

        let num_vcpus = self.vcpus.len();
        let phys_bits = self.phys_bits;
        let xsave_size = self.xsave_size;
        let msr_indices = Arc::clone(&self.msr_indices);
        let vm_arc = Arc::clone(&self.vm);
        let tsc_khz = self.tsc_khz;
        let tsc_scaling_supported = self.tsc_scaling_supported;
        let dirty_tracker = self.dirty_tracker.unwrap_or_else(|| {
            Arc::new(X86GuestDirtyTracker::new(
                Arc::clone(&self.vm),
                Arc::clone(&snap_ctx.mem),
                self.manual_dirty_clear,
            ))
        });
        dirty_tracker.attach_vsock(snap_ctx.vsock.clone());
        let _keep_kvm = self._kvm;
        let _keep_mem = self._mem;

        let shutdown = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(AtomicBool::new(false));
        let pause_sync = Arc::new((
            Mutex::new(PauseState {
                paused: false,
                parked: 0,
                capture_epoch: 0,
                captured: 0,
                vcpu_snaps: (0..num_vcpus).map(|_| None).collect(),
                paused_at: None,
                paused_clock_ns: None,
                vcpu0_paused_tsc: None,
                resume_clock_epoch: 0,
                resume_vcpu0_done_epoch: 0,
                resume_tsc_target: None,
                resume_tsc_offset: None,
            }),
            Condvar::new(),
        ));
        let tids: Arc<Mutex<Vec<libc::pid_t>>> =
            Arc::new(Mutex::new(Vec::with_capacity(num_vcpus)));
        let alive = Arc::new((Mutex::new(0usize), Condvar::new()));
        let first_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        struct TidGuard {
            tid: libc::pid_t,
            tids: Arc<Mutex<Vec<libc::pid_t>>>,
            alive: Arc<(Mutex<usize>, Condvar)>,
        }
        impl Drop for TidGuard {
            fn drop(&mut self) {
                if self.tid > 0 {
                    self.tids
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .retain(|&t| t != self.tid);
                }
                let mut count = self.alive.0.lock().unwrap_or_else(|e| e.into_inner());
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.alive.1.notify_all();
                }
            }
        }

        let vcpu_pin_mask: Arc<[usize]> = Arc::from(vcpu_affinity_cpus(pin_cpus));
        let mut handles = Vec::with_capacity(num_vcpus);
        for (cpu_idx, mut vcpu) in self.vcpus.into_iter().enumerate() {
            let t_bus = Arc::clone(&snap_ctx.bus);
            let t_msrs = Arc::clone(&msr_indices);
            let t_shutdown = Arc::clone(&shutdown);
            let t_paused = Arc::clone(&paused);
            let t_pause_sync = Arc::clone(&pause_sync);
            let t_tids = Arc::clone(&tids);
            let t_alive = Arc::clone(&alive);
            let t_first_err = Arc::clone(&first_err);
            let wake_fd_thread = Arc::clone(&wake_fd);
            let t_pin_mask = Arc::clone(&vcpu_pin_mask);

            *alive.0.lock().unwrap() += 1;
            let spawn_res = thread::Builder::new()
                .name(format!("vcpu-{cpu_idx}"))
                .spawn(move || {
                    if !t_pin_mask.is_empty() {
                        let _ = pin_current_thread(&t_pin_mask);
                    }
                    let my_tid = current_kernel_tid();
                    if my_tid > 0 {
                        t_tids.lock().unwrap().push(my_tid);
                    }
                    let _guard = TidGuard {
                        tid: my_tid,
                        tids: Arc::clone(&t_tids),
                        alive: Arc::clone(&t_alive),
                    };
                    if my_tid <= 0 {
                        let mut slot = t_first_err.lock().unwrap();
                        if slot.is_none() {
                            *slot = Some(format!("vcpu{cpu_idx}: failed to query kernel thread id"));
                        }
                        signal_shutdown(&t_shutdown, &t_tids, wake_fd_thread.as_raw_fd(), 0);
                        return;
                    }

                    if let Err(msg) = configure_vcpu_signal_mask(&vcpu) {
                        let mut slot = t_first_err.lock().unwrap();
                        if slot.is_none() {
                            *slot = Some(format!("vcpu{cpu_idx}: {msg}"));
                        }
                        signal_shutdown(&t_shutdown, &t_tids, wake_fd_thread.as_raw_fd(), my_tid);
                        return;
                    }

                    let mut last_capture_epoch = 0u64;
                    let mut last_resume_clock_epoch = 0u64;
                    while !t_shutdown.load(Ordering::Acquire) {
                        if t_paused.load(Ordering::Acquire) {
                            let (mu, cv) = &*t_pause_sync;
                            let mut st = mu.lock().unwrap();
                            if cpu_idx == 0 {
                                st.vcpu0_paused_tsc = get_vcpu_tsc(&vcpu);
                            }
                            st.parked += 1;
                            cv.notify_all();
                            while st.paused && !t_shutdown.load(Ordering::Acquire) {
                                if st.capture_epoch != last_capture_epoch {
                                    last_capture_epoch = st.capture_epoch;
                                    drop(st);
                                    let cap = capture_vcpu_state(&vcpu, &t_msrs, xsave_size);
                                    st = mu.lock().unwrap();
                                    st.vcpu_snaps[cpu_idx] = Some(cap);
                                    st.captured += 1;
                                    cv.notify_all();
                                    continue;
                                }
                                st = cv.wait(st).unwrap();
                            }
                            let target_resume_epoch = st.resume_clock_epoch;
                            if target_resume_epoch != last_resume_clock_epoch
                                && !t_shutdown.load(Ordering::Acquire)
                            {
                                last_resume_clock_epoch = target_resume_epoch;
                                if cpu_idx == 0 {
                                    let target_tsc = st.resume_tsc_target;
                                    drop(st);
                                    if let Some(tsc) = target_tsc {
                                        let _ = set_vcpu_tsc(&vcpu, tsc);
                                    }
                                    let synced_off = get_vcpu_tsc_offset(&vcpu);
                                    let _ = vcpu.kvmclock_ctrl();
                                    st = mu.lock().unwrap();
                                    st.resume_tsc_offset = synced_off;
                                    st.resume_vcpu0_done_epoch = target_resume_epoch;
                                    cv.notify_all();
                                } else {
                                    while st.resume_vcpu0_done_epoch < target_resume_epoch
                                        && !t_shutdown.load(Ordering::Acquire)
                                    {
                                        st = cv.wait(st).unwrap();
                                    }
                                    let synced_off = st.resume_tsc_offset;
                                    drop(st);
                                    if !t_shutdown.load(Ordering::Acquire) {
                                        if let Some(off) = synced_off {
                                            let _ = set_vcpu_tsc_offset(&vcpu, off);
                                        }
                                        let _ = vcpu.kvmclock_ctrl();
                                    }
                                    st = mu.lock().unwrap();
                                }
                            }
                            st.parked = st.parked.saturating_sub(1);
                            cv.notify_all();
                            drop(st);
                            drain_pending_kick_sig();
                            continue;
                        }

                        match vcpu.run() {
                            Ok(VcpuExit::IoIn(port, data)) => {
                                t_bus.pio_read(port, data);
                            }
                            Ok(VcpuExit::IoOut(port, data)) => {
                                if t_bus.pio_write(port, data) {
                                    signal_shutdown(
                                        &t_shutdown,
                                        &t_tids,
                                        wake_fd_thread.as_raw_fd(),
                                        my_tid,
                                    );
                                    break;
                                }
                            }
                            Ok(VcpuExit::MmioRead(addr, data)) => {
                                t_bus.mmio_read(addr, data);
                            }
                            Ok(VcpuExit::MmioWrite(addr, data)) => {
                                t_bus.mmio_write(addr, data);
                            }
                            Ok(VcpuExit::Shutdown) | Ok(VcpuExit::Hlt) => {
                                signal_shutdown(
                                    &t_shutdown,
                                    &t_tids,
                                    wake_fd_thread.as_raw_fd(),
                                    my_tid,
                                );
                                break;
                            }
                            Ok(VcpuExit::SystemEvent(ev_type, _)) => {
                                if ev_type != KVM_SYSTEM_EVENT_SHUTDOWN
                                    && ev_type != KVM_SYSTEM_EVENT_RESET
                                {
                                    let msg =
                                        format!("vcpu{cpu_idx} unexpected system event {ev_type}");
                                    let mut slot = t_first_err.lock().unwrap();
                                    if slot.is_none() {
                                        *slot = Some(msg);
                                    }
                                }
                                signal_shutdown(
                                    &t_shutdown,
                                    &t_tids,
                                    wake_fd_thread.as_raw_fd(),
                                    my_tid,
                                );
                                break;
                            }
                            Ok(VcpuExit::Intr) => {
                                drain_pending_kick_sig();
                            }
                            Ok(other) => {
                                let msg = format!("vcpu{cpu_idx} unexpected KVM exit: {other:?}");
                                let mut slot = t_first_err.lock().unwrap();
                                if slot.is_none() {
                                    *slot = Some(msg);
                                }
                                signal_shutdown(
                                    &t_shutdown,
                                    &t_tids,
                                    wake_fd_thread.as_raw_fd(),
                                    my_tid,
                                );
                                break;
                            }
                            Err(e) => {
                                let errno = e.errno();
                                if errno == libc::EINTR {
                                    drain_pending_kick_sig();
                                    continue;
                                }
                                if errno == libc::EAGAIN {
                                    continue;
                                }
                                let msg = format!("vcpu{cpu_idx} KVM_RUN failed: {e}");
                                let mut slot = t_first_err.lock().unwrap();
                                if slot.is_none() {
                                    *slot = Some(msg);
                                }
                                signal_shutdown(
                                    &t_shutdown,
                                    &t_tids,
                                    wake_fd_thread.as_raw_fd(),
                                    my_tid,
                                );
                                break;
                            }
                        }
                    }
                });

            match spawn_res {
                Ok(h) => handles.push(h),
                Err(e) => {
                    *alive.0.lock().unwrap() -= 1;
                    shutdown.store(true, Ordering::Release);
                    let mut count = alive.0.lock().unwrap();
                    while *count > 0 {
                        kick_all_vcpus(&tids, None);
                        let (guard, _) = alive
                            .1
                            .wait_timeout(count, Duration::from_millis(10))
                            .unwrap();
                        count = guard;
                    }
                    drop(count);
                    for h in handles {
                        let _ = h.join();
                    }
                    return Err(format!("spawn vcpu-{cpu_idx}: {e}"));
                }
            }
        }

        let ready_msg = if snap_ctx.ready_msg.is_empty() {
            "READY\n"
        } else {
            snap_ctx.ready_msg
        };
        signal_ready_fd(ready_fd.take(), ready_msg);

        let mut is_paused = false;
        let mut vm_clock = crate::metrics::VmRuntimeClock::new();
        let net_metrics = snap_ctx.net_pause.metrics();
        let do_pause = |is_paused: &mut bool, clock: &mut crate::metrics::VmRuntimeClock| {
            if *is_paused {
                return;
            }
            let (mu, cv) = &*pause_sync;
            let mut st = mu.lock().unwrap();
            if shutdown.load(Ordering::Acquire) {
                return;
            }
            paused.store(true, Ordering::Release);
            st.paused = true;
            while st.parked < *alive.0.lock().unwrap() && !shutdown.load(Ordering::Acquire) {
                kick_all_vcpus(&tids, None);
                let (g, _) = cv.wait_timeout(st, Duration::from_millis(10)).unwrap();
                st = g;
            }
            if !shutdown.load(Ordering::Acquire) {
                st.paused_at = Some(Instant::now());
                st.paused_clock_ns = vm_arc.get_clock().ok().map(|c| c.clock);
            }
            drop(st);
            if !shutdown.load(Ordering::Acquire) {
                on_pause();
                *is_paused = true;
                clock.on_pause();
            }
        };
        let do_resume = |is_paused: &mut bool, clock: &mut crate::metrics::VmRuntimeClock| {
            if !*is_paused {
                return;
            }
            if !shutdown.load(Ordering::Acquire) {
                on_resume();
            }
            let (mu, cv) = &*pause_sync;
            let mut st = mu.lock().unwrap();
            if !shutdown.load(Ordering::Acquire) {
                if let Some(paused_at) = st.paused_at.take() {
                    let elapsed_ns =
                        u64::try_from(paused_at.elapsed().as_nanos()).unwrap_or(u64::MAX);
                    if elapsed_ns > MAX_RESUME_CLOCK_ADVANCE_NS {
                        if let Some(saved_clock_ns) = st.paused_clock_ns.take() {
                            let target_clock = clamp_resumed_clock_ns(
                                saved_clock_ns,
                                elapsed_ns,
                                MAX_RESUME_CLOCK_ADVANCE_NS,
                            );
                            let _ = vm_arc.set_clock(&kvm_clock_data {
                                clock: target_clock,
                                flags: 0,
                                ..Default::default()
                            });
                        }
                        if let Some(saved_tsc) = st.vcpu0_paused_tsc.take() {
                            let target_tsc = compute_resumed_tsc(
                                saved_tsc,
                                elapsed_ns,
                                tsc_khz,
                                MAX_RESUME_CLOCK_ADVANCE_NS,
                            );
                            st.resume_tsc_target = Some(target_tsc);
                            st.resume_tsc_offset = None;
                            st.resume_clock_epoch = st.resume_clock_epoch.wrapping_add(1).max(1);
                        }
                    } else {
                        st.paused_clock_ns = None;
                        st.vcpu0_paused_tsc = None;
                    }
                }
            }
            paused.store(false, Ordering::Release);
            st.paused = false;
            cv.notify_all();
            drop(st);
            *is_paused = false;
            clock.on_resume();
        };
        let do_metrics = |clock: &crate::metrics::VmRuntimeClock| -> String {
            let (uptime_ns, paused_ns, paused_now) = clock.snapshot();
            let net_snap = net_metrics.snapshot();
            let blk_snap = snap_ctx
                .root_blk
                .as_ref()
                .map_or_else(crate::virtio::blk::BlkMetricsSnapshot::default, |b| {
                    b.metrics_snapshot()
                });
            crate::metrics::format_vmm_metrics_json(
                uptime_ns,
                paused_ns,
                paused_now,
                num_vcpus as u32,
                snap_ctx.mem.len() as u64,
                &net_snap,
                &blk_snap,
            )
        };

        let capture_vm_state = || -> Result<X86VmStateSnapshot, String> {
            let clock = vm_arc
                .get_clock()
                .map_err(|e| format!("KVM_GET_CLOCK: {e}"))?;
            let mut pic_master = kvm_irqchip {
                chip_id: KVM_IRQCHIP_PIC_MASTER,
                ..Default::default()
            };
            vm_arc
                .get_irqchip(&mut pic_master)
                .map_err(|e| format!("KVM_GET_IRQCHIP(PIC_MASTER): {e}"))?;
            let mut pic_slave = kvm_irqchip {
                chip_id: KVM_IRQCHIP_PIC_SLAVE,
                ..Default::default()
            };
            vm_arc
                .get_irqchip(&mut pic_slave)
                .map_err(|e| format!("KVM_GET_IRQCHIP(PIC_SLAVE): {e}"))?;
            let mut ioapic = kvm_irqchip {
                chip_id: KVM_IRQCHIP_IOAPIC,
                ..Default::default()
            };
            vm_arc
                .get_irqchip(&mut ioapic)
                .map_err(|e| format!("KVM_GET_IRQCHIP(IOAPIC): {e}"))?;
            let pit2 = vm_arc
                .get_pit2()
                .map_err(|e| format!("KVM_GET_PIT2: {e}"))?;
            Ok(X86VmStateSnapshot {
                clock_ns: clock.clock,
                pic_master: pod_to_bytes(&pic_master),
                pic_slave: pod_to_bytes(&pic_slave),
                ioapic: pod_to_bytes(&ioapic),
                pit2: pod_to_bytes(&pit2),
            })
        };

        let do_snapshot = |cmd_arg: &str, is_paused: bool| -> Result<(), String> {
            if !snap_ctx.allow_snapshot {
                return Err("cannot snapshot VM with live virtio-fs shares".to_string());
            }
            if !is_paused {
                return Err("VM must be paused before snapshot".to_string());
            }
            if shutdown.load(Ordering::Acquire) {
                return Err("VM is shutting down".to_string());
            }
            let (dir_str, explicit_parent) = parse_snapshot_cmd(cmd_arg)?;
            let dir = validate_snapshot_dir(dir_str)?;
            let expected_alive = *alive.0.lock().unwrap();
            if expected_alive != num_vcpus {
                return Err(format!(
                    "expected {num_vcpus} live vCPU threads, found {expected_alive}"
                ));
            }
            let vcpu_snaps = {
                let (mu, cv) = &*pause_sync;
                let mut st = mu.lock().unwrap();
                st.capture_epoch = st.capture_epoch.wrapping_add(1).max(1);
                st.captured = 0;
                st.vcpu_snaps.fill(None);
                cv.notify_all();
                while st.captured < num_vcpus && !shutdown.load(Ordering::Acquire) {
                    let (g, _) = cv.wait_timeout(st, Duration::from_millis(10)).unwrap();
                    st = g;
                }
                if shutdown.load(Ordering::Acquire) {
                    return Err("VM shut down during snapshot".to_string());
                }
                let mut out = Vec::with_capacity(num_vcpus);
                for (idx, slot) in st.vcpu_snaps.iter_mut().enumerate() {
                    match slot.take() {
                        Some(Ok(v)) => out.push(v),
                        Some(Err(e)) => return Err(format!("capture vcpu{idx}: {e}")),
                        None => return Err(format!("missing vcpu{idx} snapshot")),
                    }
                }
                out
            };

            let vm_state = capture_vm_state()?;
            let pci_snap = snap_ctx.bus.pci.snapshot()?;
            let devices = X86DevicesSnapshot {
                irq_sources: snap_ctx.irq_mux.snapshot(),
                serial: snap_ctx.bus.serial.snapshot(),
                pci_cfg_addr: snap_ctx.bus.pci_cfg_addr.load(Ordering::Relaxed),
                pci: pci_snap,
                domain_ip_cache: snap_ctx.net_pause.domain_ip_cache_snapshot(),
            };

            let ram_path = dir.join(RAM_FILE_NAME);
            let state_path = dir.join(STATE_FILE_NAME);
            let hotset_path = dir.join(HOTSET_FILE_NAME);
            let hot_extents = snap_ctx
                .mem
                .collect_hot_extents(DEFAULT_HOTSET_MAX_BYTES, MAX_HOTSET_EXTENTS);
            let parent_ref = match explicit_parent {
                Some(p) => {
                    let id = snap_ctx
                        .parent_ram
                        .as_ref()
                        .filter(|(known, _)| known.as_path() == p)
                        .and_then(|(_, id)| *id);
                    Some((p, id))
                }
                None => snap_ctx
                    .parent_ram
                    .as_ref()
                    .map(|(p, id)| (p.as_path(), *id)),
            };
            let nonzero_pages = snap_ctx.mem.save_snapshot_ram(&ram_path, parent_ref)?;

            if !hot_extents.is_empty() {
                let hotset = HotSet {
                    extents: hot_extents,
                };
                if let Err(e) = hotset.write_to_file(&hotset_path) {
                    let _ = std::fs::remove_file(&ram_path);
                    return Err(e);
                }
            }

            let mut committed_cow3_snap: Option<u64> = None;
            if let Some(ref blk) = snap_ctx.root_blk {
                if blk.is_cow3() {
                    let snap_dst = dir.join("cow3.snap");
                    match blk.commit_cow3_snapshot_to_file(&snap_dst) {
                        Ok(snap_id) => committed_cow3_snap = Some(snap_id),
                        Err(e) => {
                            let _ = std::fs::remove_file(&ram_path);
                            let _ = std::fs::remove_file(&hotset_path);
                            return Err(format!("commit KIDOCOW3 root disk snapshot: {e}"));
                        }
                    }
                } else if blk.is_ephemeral() {
                    let cow_dst = dir.join("disk.cow");
                    if let Err(e) = blk.promote_to_cow2(&cow_dst) {
                        let _ = std::fs::remove_file(&ram_path);
                        let _ = std::fs::remove_file(&hotset_path);
                        return Err(format!("promote ephemeral root disk: {e}"));
                    }
                }
            }

            let vm_snap = X86VmSnapshot {
                meta: X86SnapshotMeta {
                    host_page_size: current_host_page_size(),
                    phys_bits,
                    ecam_base: X86_ECAM_BASE,
                    ecam_size: X86_ECAM_SIZE,
                    ram_base: X86_RAM_BASE,
                    ram_size: snap_ctx.mem.len() as u64,
                    ram_nonzero_pages: nonzero_pages,
                    num_cpus: num_vcpus as u32,
                    guest_mac: snap_ctx.net_pause.guest_mac(),
                    disk_sizes: snap_ctx.disk_sizes.clone(),
                },
                vm: vm_state,
                vcpus: vcpu_snaps,
                devices,
            };
            if let Err(e) = vm_snap.write_to_file(&state_path) {
                let _ = std::fs::remove_file(&ram_path);
                let _ = std::fs::remove_file(&hotset_path);
                let _ = std::fs::remove_file(dir.join("disk.cow"));
                let _ = std::fs::remove_file(dir.join("cow3.snap"));
                if let (Some(snap_id), Some(blk)) =
                    (committed_cow3_snap, snap_ctx.root_blk.as_ref())
                {
                    let _ = blk.delete_cow3_snapshot(snap_id);
                }
                return Err(e);
            }
            Ok(())
        };

        let do_promote_disk = |dst_str: &str, is_paused: bool| -> Result<(), String> {
            if !is_paused {
                return Err("VM must be paused before PROMOTE_DISK".to_string());
            }
            let Some(ref blk) = snap_ctx.root_blk else {
                return Err("VM has no root disk attached".to_string());
            };
            blk.handle_promote_disk_cmd(dst_str)
        };

        let do_cow3_export_delta = |arg: &str, is_paused: bool| -> Result<String, String> {
            if !is_paused {
                return Err("VM must be paused before COW3_EXPORT_DELTA".to_string());
            }
            let Some(ref blk) = snap_ctx.root_blk else {
                return Err("VM has no root disk attached".to_string());
            };
            let stats = blk.handle_export_delta_cmd(arg)?;
            Ok(format!(
                "{{\"source_snap_id\":{},\"parent_snap_id\":{},\"extent_count\":{},\"data_blocks\":{},\"tombstone_blocks\":{},\"bytes\":{},\"stream_sha256\":\"{}\"}}",
                stats.source_snap_id,
                stats.parent_snap_id,
                stats.extent_count,
                stats.data_blocks,
                stats.tombstone_blocks,
                stats.bytes_written,
                format_hex32(&stats.stream_sha256)
            ))
        };

        struct PrecopySession {
            next_round: u32,
            convergence: PrecopyConvergence,
            ram_streams: Vec<MigrationArtifactRef>,
        }
        let precopy_session: Mutex<Option<PrecopySession>> = Mutex::new(None);
        let raid1_session: Mutex<Option<Raid1EpochSession>> = Mutex::new(None);

        let do_migrate_precopy_start = |arg: Option<&str>| -> Result<String, String> {
            if !snap_ctx.allow_snapshot {
                return Err("cannot migrate VM with live virtio-fs shares".to_string());
            }
            if shutdown.load(Ordering::Acquire) {
                return Err("VM is shutting down".to_string());
            }
            let cfg = parse_precopy_start_arg(arg)?;
            let mut guard = precopy_session.lock().unwrap();
            let raid1_guard = raid1_session.lock().unwrap();
            if raid1_guard.is_some() {
                return Err(
                    "cannot start migration pre-copy while RAID1 epoch session is active"
                        .to_string(),
                );
            }
            if guard.is_some() {
                return Err("migration pre-copy session is already active".to_string());
            }
            let manual_clear = dirty_tracker.enable_dirty_tracking()?;
            *guard = Some(PrecopySession {
                next_round: 0,
                convergence: PrecopyConvergence::new(cfg),
                ram_streams: Vec::new(),
            });
            Ok(format!(
                "{{\"manual_dirty_clear\":{manual_clear},\"page_size\":{},\"ram_size\":{},\"max_rounds\":{},\"target_dirty_bytes\":{},\"min_progress_pct\":{},\"max_stall_rounds\":{}}}",
                current_host_page_size(),
                snap_ctx.mem.len(),
                cfg.max_rounds,
                cfg.target_dirty_bytes,
                cfg.min_progress_pct,
                cfg.max_stall_rounds,
            ))
        };

        let do_migrate_precopy_round = |arg: &str| -> Result<String, String> {
            if shutdown.load(Ordering::Acquire) {
                return Err("VM is shutting down".to_string());
            }
            let out_path = validate_control_output_file(arg, "KIDORAM1 pre-copy round")?;
            let filename = out_path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| "invalid pre-copy output filename".to_string())?
                .to_string();
            let mut guard = precopy_session.lock().unwrap();
            let Some(session) = guard.as_mut() else {
                return Err(
                    "no active pre-copy session; call MIGRATE_PRECOPY_START first".to_string(),
                );
            };
            let round = session.next_round;
            let page_sz = host_page_size();
            let total_pages = snap_ctx.mem.len() / page_sz;
            let (dirty_pages, stats) = if round == 0 {
                let _ = dirty_tracker.harvest_dirty_bitmap()?;
                let s =
                    export_ram_from_guest_memory(&snap_ctx.mem, &out_path, RamCompression::RleZero)?;
                (s.data_pages, s)
            } else {
                let bitmap = dirty_tracker.harvest_dirty_bitmap()?;
                let dirty = count_dirty_pages(&bitmap, total_pages);
                let s = export_ram_dirty_round(
                    &snap_ctx.mem,
                    &bitmap,
                    page_sz,
                    round,
                    &out_path,
                    RamCompression::RleZero,
                )?;
                (dirty, s)
            };
            let decision = session.convergence.record_round(dirty_pages, stats.bytes_written);
            session.ram_streams.push(MigrationArtifactRef {
                filename,
                byte_len: stats.bytes_written,
                sha256: stats.file_sha256,
            });
            session.next_round = round.saturating_add(1);
            Ok(format!(
                "{{\"round\":{},\"dirty_pages\":{dirty_pages},\"data_pages\":{},\"zero_pages\":{},\"extent_count\":{},\"bytes\":{},\"decision\":\"{}\",\"sha256\":\"{}\"}}",
                stats.round_index,
                stats.data_pages,
                stats.zero_pages,
                stats.extent_count,
                stats.bytes_written,
                decision.as_str(),
                format_hex32(&stats.file_sha256)
            ))
        };

        let do_migrate_precopy_abort = || -> Result<(), String> {
            let mut guard = precopy_session.lock().unwrap();
            let raid1_guard = raid1_session.lock().unwrap();
            let had_precopy = guard.take().is_some();
            if had_precopy && raid1_guard.is_none() {
                dirty_tracker.disable_dirty_tracking()
            } else {
                Ok(())
            }
        };

        let do_migrate_finalize = |arg: &str,
                                   is_paused: &mut bool,
                                   clock: &mut crate::metrics::VmRuntimeClock|
         -> Result<String, String> {
            if !snap_ctx.allow_snapshot {
                return Err("cannot migrate VM with live virtio-fs shares".to_string());
            }
            if shutdown.load(Ordering::Acquire) {
                return Err("VM is shutting down".to_string());
            }
            let dir = validate_snapshot_dir(arg)?;
            if !*is_paused {
                do_pause(is_paused, clock);
                if !*is_paused {
                    return Err("failed to pause VM for MIGRATE_FINALIZE".to_string());
                }
            }
            let expected_alive = *alive.0.lock().unwrap();
            if expected_alive != num_vcpus {
                return Err(format!(
                    "expected {num_vcpus} live vCPU threads, found {expected_alive}"
                ));
            }

            let final_ram_name = "ram-final.kram";
            let final_ram_path = dir.join(final_ram_name);
            let page_sz = host_page_size();
            let (active_session, has_raid1) = {
                let mut pg = precopy_session.lock().unwrap();
                let rg = raid1_session.lock().unwrap();
                (pg.take(), rg.is_some())
            };
            let (mut ram_streams, final_stats) = match active_session {
                Some(sess) if sess.next_round > 0 => {
                    let final_bitmap = dirty_tracker.harvest_dirty_bitmap()?;
                    if !has_raid1 {
                        let _ = dirty_tracker.disable_dirty_tracking();
                    }
                    let stats = export_ram_dirty_round(
                        &snap_ctx.mem,
                        &final_bitmap,
                        page_sz,
                        sess.next_round,
                        &final_ram_path,
                        RamCompression::RleZero,
                    )?;
                    (sess.ram_streams, stats)
                }
                other => {
                    if other.is_some() && !has_raid1 {
                        let _ = dirty_tracker.disable_dirty_tracking();
                    }
                    let stats = export_ram_from_guest_memory(
                        &snap_ctx.mem,
                        &final_ram_path,
                        RamCompression::RleZero,
                    )?;
                    (Vec::new(), stats)
                }
            };
            ram_streams.push(MigrationArtifactRef {
                filename: final_ram_name.to_string(),
                byte_len: final_stats.bytes_written,
                sha256: final_stats.file_sha256,
            });

            let vcpu_snaps = {
                let (mu, cv) = &*pause_sync;
                let mut st = mu.lock().unwrap();
                st.capture_epoch = st.capture_epoch.wrapping_add(1).max(1);
                st.captured = 0;
                st.vcpu_snaps.fill(None);
                cv.notify_all();
                while st.captured < num_vcpus && !shutdown.load(Ordering::Acquire) {
                    let (g, _) = cv.wait_timeout(st, Duration::from_millis(10)).unwrap();
                    st = g;
                }
                if shutdown.load(Ordering::Acquire) {
                    return Err("VM shut down during MIGRATE_FINALIZE".to_string());
                }
                let mut out = Vec::with_capacity(num_vcpus);
                for (idx, slot) in st.vcpu_snaps.iter_mut().enumerate() {
                    match slot.take() {
                        Some(Ok(v)) => out.push(v),
                        Some(Err(e)) => return Err(format!("capture vcpu{idx}: {e}")),
                        None => return Err(format!("missing vcpu{idx} snapshot")),
                    }
                }
                out
            };

            let vm_state = capture_vm_state()?;
            let pci_snap = snap_ctx.bus.pci.snapshot()?;
            let devices = X86DevicesSnapshot {
                irq_sources: snap_ctx.irq_mux.snapshot(),
                serial: snap_ctx.bus.serial.snapshot(),
                pci_cfg_addr: snap_ctx.bus.pci_cfg_addr.load(Ordering::Relaxed),
                pci: pci_snap,
                domain_ip_cache: snap_ctx.net_pause.domain_ip_cache_snapshot(),
            };

            let hotset_path = dir.join(HOTSET_FILE_NAME);
            let hot_extents = snap_ctx
                .mem
                .collect_hot_extents(DEFAULT_HOTSET_MAX_BYTES, MAX_HOTSET_EXTENTS);
            let hotset_ref = if !hot_extents.is_empty() {
                let hotset = HotSet {
                    extents: hot_extents,
                };
                hotset.write_to_file(&hotset_path)?;
                let (byte_len, sha256) = sha256_path(&hotset_path)?;
                Some(MigrationArtifactRef {
                    filename: HOTSET_FILE_NAME.to_string(),
                    byte_len,
                    sha256,
                })
            } else {
                None
            };

            let disk_delta_ref = if let Some(ref blk) = snap_ctx.root_blk {
                if blk.is_cow3() {
                    let disk_name = "disk.kc3d";
                    let disk_path = dir.join(disk_name);
                    let stats = blk.export_cow3_delta(0, &disk_path)?;
                    let (byte_len, sha256) = sha256_path(&disk_path)?;
                    Some(MigrationDiskDeltaRef {
                        filename: disk_name.to_string(),
                        byte_len,
                        sha256,
                        base_sha256: stats.base_sha256,
                        source_snap_id: stats.source_snap_id,
                        parent_snap_id: stats.parent_snap_id,
                        disk_bytes: stats.disk_bytes,
                    })
                } else {
                    None
                }
            } else {
                None
            };

            let vm_snap = X86VmSnapshot {
                meta: X86SnapshotMeta {
                    host_page_size: current_host_page_size(),
                    phys_bits,
                    ecam_base: X86_ECAM_BASE,
                    ecam_size: X86_ECAM_SIZE,
                    ram_base: X86_RAM_BASE,
                    ram_size: snap_ctx.mem.len() as u64,
                    ram_nonzero_pages: final_stats.data_pages,
                    num_cpus: num_vcpus as u32,
                    guest_mac: snap_ctx.net_pause.guest_mac(),
                    disk_sizes: snap_ctx.disk_sizes.clone(),
                },
                vm: vm_state,
                vcpus: vcpu_snaps,
                devices,
            };
            // State is embedded in migration.kmig with state_sha256 (extracted by apply-ram
            // --state-out); do not emit a redundant loose state.bin file in the bundle directory.
            let state_blob = vm_snap.encode()?;

            let host = probe_local_host_profile(
                IrqchipKind::X86Apic,
                phys_bits,
                tsc_khz,
                tsc_scaling_supported,
            );
            let manifest = MigrationManifest::new(
                host,
                snap_ctx.mem.len() as u64,
                num_vcpus as u32,
                state_blob,
                ram_streams,
                disk_delta_ref,
                hotset_ref,
            )?;
            let manifest_path = dir.join(MIGRATION_FILE_NAME);
            let manifest_sha = manifest.write_to_file(&manifest_path)?;
            Ok(format!(
                "{{\"manifest\":\"{MIGRATION_FILE_NAME}\",\"final_ram\":\"{final_ram_name}\",\"final_data_pages\":{},\"final_zero_pages\":{},\"manifest_sha256\":\"{}\"}}",
                final_stats.data_pages,
                final_stats.zero_pages,
                format_hex32(&manifest_sha)
            ))
        };

        let do_raid1_epoch_start = |arg: Option<&str>| -> Result<String, String> {
            if !snap_ctx.allow_snapshot {
                return Err("cannot run RAID1 epoch capture with live virtio-fs shares".to_string());
            }
            if shutdown.load(Ordering::Acquire) {
                return Err("VM is shutting down".to_string());
            }
            let max_retained = parse_raid1_start_arg(arg)?;
            let precopy_guard = precopy_session.lock().unwrap();
            let mut guard = raid1_session.lock().unwrap();
            if precopy_guard.is_some() {
                return Err(
                    "cannot start RAID1 epoch session while migration pre-copy is active"
                        .to_string(),
                );
            }
            if guard.is_some() {
                return Err("RAID1 epoch session is already active".to_string());
            }
            let sess = Raid1EpochSession::new(max_retained)?;
            let manual_clear = dirty_tracker.enable_dirty_tracking()?;
            if let Err(e) = dirty_tracker.harvest_dirty_bitmap() {
                let _ = dirty_tracker.disable_dirty_tracking();
                return Err(e);
            }
            *guard = Some(sess);
            Ok(format!(
                "{{\"epoch_id\":0,\"manual_dirty_clear\":{manual_clear},\"page_size\":{},\"ram_size\":{},\"max_retained_epochs\":{max_retained}}}",
                current_host_page_size(),
                snap_ctx.mem.len(),
            ))
        };

        let do_raid1_epoch_capture = |arg: &str,
                                      is_paused: &mut bool,
                                      clock: &mut crate::metrics::VmRuntimeClock|
         -> Result<String, String> {
            if !snap_ctx.allow_snapshot {
                return Err("cannot run RAID1 epoch capture with live virtio-fs shares".to_string());
            }
            if shutdown.load(Ordering::Acquire) {
                return Err("VM is shutting down".to_string());
            }
            let dir = validate_snapshot_dir(arg)?;
            let mut sess_guard = raid1_session.lock().unwrap();
            let Some(session) = sess_guard.as_mut() else {
                return Err(
                    "no active RAID1 epoch session; call RAID1_EPOCH_START first".to_string(),
                );
            };
            let epoch_id = session.next_epoch_id;
            let _ = session.current_round_index_u32()?;
            let _ = epoch_id
                .checked_add(1)
                .ok_or_else(|| "RAID1 epoch_id overflow".to_string())?;
            let prev_snap_id = session.anchors.parent_snap_id();
            let total_start = std::time::Instant::now();
            let ram_path = dir.join(format!("epoch-{epoch_id}.kram"));
            let page_sz = host_page_size();

            let was_paused = *is_paused;
            let pause_start = std::time::Instant::now();
            if !was_paused {
                do_pause(is_paused, clock);
                if !*is_paused {
                    return Err("failed to pause VM for RAID1_EPOCH_CAPTURE".to_string());
                }
            }

            let captured_res = (|| -> Result<_, String> {
                let expected_alive = *alive.0.lock().unwrap();
                if expected_alive != num_vcpus {
                    return Err(format!(
                        "expected {num_vcpus} live vCPU threads, found {expected_alive}"
                    ));
                }
                // Harvest and immediately merge into session.pending_dirty_bitmap before any
                // fallible operation so a failed capture never drops dirty RAM pages on retry.
                let bitmap = dirty_tracker.harvest_dirty_bitmap()?;
                let (dirty_pages, captured_ram) = capture_epoch_ram_under_pause(
                    session,
                    &bitmap,
                    &snap_ctx.mem,
                    page_sz,
                    &ram_path,
                )?;

                let vcpu_snaps = {
                    let (mu, cv) = &*pause_sync;
                    let mut st = mu.lock().unwrap();
                    st.capture_epoch = st.capture_epoch.wrapping_add(1).max(1);
                    st.captured = 0;
                    st.vcpu_snaps.fill(None);
                    cv.notify_all();
                    while st.captured < num_vcpus && !shutdown.load(Ordering::Acquire) {
                        let (g, _) = cv.wait_timeout(st, Duration::from_millis(10)).unwrap();
                        st = g;
                    }
                    if shutdown.load(Ordering::Acquire) {
                        return Err("VM shut down during RAID1_EPOCH_CAPTURE".to_string());
                    }
                    let mut out = Vec::with_capacity(num_vcpus);
                    for (idx, slot) in st.vcpu_snaps.iter_mut().enumerate() {
                        match slot.take() {
                            Some(Ok(v)) => out.push(v),
                            Some(Err(e)) => return Err(format!("capture vcpu{idx}: {e}")),
                            None => return Err(format!("missing vcpu{idx} snapshot")),
                        }
                    }
                    out
                };
                let vm_state = capture_vm_state()?;
                let pci_snap = snap_ctx.bus.pci.snapshot()?;
                let devices = X86DevicesSnapshot {
                    irq_sources: snap_ctx.irq_mux.snapshot(),
                    serial: snap_ctx.bus.serial.snapshot(),
                    pci_cfg_addr: snap_ctx.bus.pci_cfg_addr.load(Ordering::Relaxed),
                    pci: pci_snap,
                    domain_ip_cache: snap_ctx.net_pause.domain_ip_cache_snapshot(),
                };
                let vm_snap = X86VmSnapshot {
                    meta: X86SnapshotMeta {
                        host_page_size: current_host_page_size(),
                        phys_bits,
                        ecam_base: X86_ECAM_BASE,
                        ecam_size: X86_ECAM_SIZE,
                        ram_base: X86_RAM_BASE,
                        ram_size: snap_ctx.mem.len() as u64,
                        ram_nonzero_pages: dirty_pages,
                        num_cpus: num_vcpus as u32,
                        guest_mac: snap_ctx.net_pause.guest_mac(),
                        disk_sizes: snap_ctx.disk_sizes.clone(),
                    },
                    vm: vm_state,
                    vcpus: vcpu_snaps,
                    devices,
                };
                let state_blob = vm_snap.encode()?;
                // Commit CoW3 anchor last inside the pause so earlier errors leave no anchor.
                let committed_snap_id = if let Some(ref blk) = snap_ctx.root_blk {
                    if blk.is_cow3() {
                        Some(blk.commit_cow3_snapshot()?)
                    } else {
                        None
                    }
                } else {
                    None
                };
                Ok((dirty_pages, captured_ram, state_blob, committed_snap_id))
            })();

            if !was_paused && *is_paused {
                do_resume(is_paused, clock);
            }
            let pause_us = pause_start.elapsed().as_micros() as u64;
            let (dirty_pages, captured_ram, state_blob, committed_snap_id) = captured_res?;
            finalize_captured_epoch(
                session,
                &dir,
                snap_ctx.mem.len() as u64,
                page_sz,
                dirty_pages,
                captured_ram,
                &state_blob,
                snap_ctx.root_blk.as_deref(),
                prev_snap_id,
                committed_snap_id,
                pause_us,
                total_start,
            )
        };

        let do_raid1_epoch_stop = || -> Result<(), String> {
            let precopy_guard = precopy_session.lock().unwrap();
            let prev = raid1_session.lock().unwrap().take();
            let Some(mut sess) = prev else {
                return Ok(());
            };
            cleanup_stopped_raid1_session(&mut sess, snap_ctx.root_blk.as_deref());
            if precopy_guard.is_none() {
                dirty_tracker.disable_dirty_tracking()
            } else {
                Ok(())
            }
        };

        let mut fds = vec![
            libc::pollfd {
                fd: sig_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        if let Some(ref ch) = ctrl_channel {
            fds.push(libc::pollfd {
                fd: ch.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        } else if let Some(ref listener) = ctrl_listener {
            fds.push(libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let err_mask = libc::POLLERR | libc::POLLHUP | libc::POLLNVAL;
        loop {
            for pfd in &mut fds {
                pfd.revents = 0;
            }
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
            if rc < 0 {
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EINTR);
                if err == libc::EINTR {
                    continue;
                }
                break;
            }
            if ((fds[0].revents | fds[1].revents) & err_mask) != 0 {
                shutdown.store(true, Ordering::Release);
                break;
            }
            if (fds[1].revents & libc::POLLIN) != 0 {
                shutdown.store(true, Ordering::Release);
                break;
            }
            if (fds[0].revents & libc::POLLIN) != 0 {
                let mut should_stop = false;
                while let Some(sig) = read_signalfd_sig(sig_fd.as_raw_fd()) {
                    match sig {
                        libc::SIGUSR1 => do_pause(&mut is_paused, &mut vm_clock),
                        libc::SIGUSR2 => do_resume(&mut is_paused, &mut vm_clock),
                        _ => {
                            should_stop = true;
                        }
                    }
                }
                if should_stop {
                    shutdown.store(true, Ordering::Release);
                    break;
                }
            }
            if fds.len() > 2 && (fds[2].revents & (libc::POLLIN | err_mask)) != 0 {
                let handlers = X86ControlHandlers {
                    do_pause: &do_pause,
                    do_resume: &do_resume,
                    do_snapshot: &do_snapshot,
                    do_promote_disk: &do_promote_disk,
                    do_cow3_export_delta: &do_cow3_export_delta,
                    do_migrate_precopy_start: &do_migrate_precopy_start,
                    do_migrate_precopy_round: &do_migrate_precopy_round,
                    do_migrate_precopy_abort: &do_migrate_precopy_abort,
                    do_migrate_finalize: &do_migrate_finalize,
                    do_raid1_epoch_start: &do_raid1_epoch_start,
                    do_raid1_epoch_capture: &do_raid1_epoch_capture,
                    do_raid1_epoch_stop: &do_raid1_epoch_stop,
                    do_metrics: &do_metrics,
                };
                if let Some(ref mut ch) = ctrl_channel {
                    let (lines, mut eof) = ch.drain_lines();
                    for item in lines {
                        let (reply, timeout) = match item {
                            crate::ControlFdLine::Invalid => {
                                ("ERR invalid command\n".to_string(), Duration::from_secs(5))
                            }
                            crate::ControlFdLine::TooLong => {
                                ("ERR command too long\n".to_string(), Duration::from_secs(5))
                            }
                            crate::ControlFdLine::Command(line) => {
                                let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                                dispatch_x86_control_command(
                                    trimmed,
                                    &mut is_paused,
                                    &mut vm_clock,
                                    &handlers,
                                )
                            }
                        };
                        if !ch.write_reply(reply.as_bytes(), timeout) {
                            eof = true;
                            break;
                        }
                    }
                    if eof || (fds[2].revents & err_mask) != 0 {
                        ctrl_channel = None;
                        fds.truncate(2);
                    }
                } else if (fds[2].revents & libc::POLLIN) != 0 {
                    if let Some(ref listener) = ctrl_listener {
                        loop {
                            match listener.accept() {
                                Ok((stream, _)) => {
                                    handle_control_client(
                                        stream,
                                        control_peer_pid,
                                        &mut is_paused,
                                        &mut vm_clock,
                                        &handlers,
                                    );
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                                Err(_) => break,
                            }
                        }
                    }
                }
            }
        }

        let _ = dirty_tracker.disable_dirty_tracking();
        paused.store(false, Ordering::Release);
        {
            let (mu, cv) = &*pause_sync;
            let mut st = mu.lock().unwrap();
            st.paused = false;
            cv.notify_all();
        }
        let mut count = alive.0.lock().unwrap();
        while *count > 0 {
            kick_all_vcpus(&tids, None);
            let (guard, _) = alive
                .1
                .wait_timeout(count, Duration::from_millis(10))
                .unwrap();
            count = guard;
        }
        drop(count);

        for h in handles {
            let _ = h.join();
        }
        if let Some(err) = first_err.lock().unwrap().take() {
            return Err(err);
        }
        Ok(())
    }
}

use crate::{report_startup_err, take_passed_fd};

fn run_slot_wait(mut cfg: CliConfig, ctrl_raw_fd: RawFd) -> Result<(), String> {
    raise_nofile_limit();
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        libc::prctl(libc::PR_SET_NAME, c"kido-vmm-slot".as_ptr(), 0, 0, 0);
    }
    let mut ctrl_fd = Some(take_passed_fd(ctrl_raw_fd));
    apply_early_slot_strict_hardening()
        .map_err(|e| report_startup_err(&mut ctrl_fd, None, e))?;

    let max_ram_bytes = cfg.max_ram_mib * 1024 * 1024;
    let reserved = ReservedMemory::reserve(X86_RAM_BASE, max_ram_bytes)
        .map_err(|e| report_startup_err(&mut ctrl_fd, None, format!("reserve slot VA hole ({} MiB): {e}", cfg.max_ram_mib)))?;
    let mut vm = X86KvmVm::create_empty(cfg.cpus)
        .map_err(|e| report_startup_err(&mut ctrl_fd, None, e))?;
    let page_size = current_host_page_size();
    let ready_line = format_slot_ready(cfg.cpus, "apic", vm.phys_bits, page_size, cfg.max_ram_mib);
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
        match crate::apply_slot_claim(&mut cfg, claim) {
            Ok(v) => v,
            Err(e) => return Err(report_startup_err(&mut ctrl_fd, None, e)),
        };

    let mut chdir_done = claim_work_dir.is_none();
    let setup = (|| -> Result<(OwnedFd, Arc<GuestMemory>, ParsedX86Snapshot, ParentRamRef), String> {
        let sig_fd = setup_control_signalfd()?;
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
        unsafe {
            libc::prctl(libc::PR_SET_NAME, c"kido-vmm".as_ptr(), 0, 0, 0);
        }

        let parsed = ParsedX86Snapshot::load_from_fds(received.state_file, received.hotset_file)?;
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
        let map_opts = MemoryMappingOptions::fork_restore(cfg.hugepages, eff_isolation);
        let mem = Arc::new(
            reserved
                .map_private_fixed(received.ram_file.as_raw_fd(), ram_size, map_opts)?
                .with_hole(X86_HOLE_START, X86_HOLE_SIZE),
        );
        if let Some(ref p) = claim_parent_ram {
            let _ = mem.apply_ram_weave_for_ram_path(p, map_opts)?;
        }
        drop(received.ram_file);

        vm.attach_memory(Arc::clone(&mem))?;
        Ok((sig_fd, mem, parsed, parent_ram))
    })();

    let (sig_fd, mem, parsed, parent_ram) = match setup {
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

    run_prepared_vm(
        cfg,
        sig_fd,
        mem,
        vm,
        Some(parsed),
        parent_ram,
        ctrl_fd,
        "CLAIMED ok\n",
    )
}

pub(crate) fn run_vm(cfg: CliConfig) -> Result<(), String> {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    if cfg.gpu {
        let mut ready_fd = cfg.ready_fd.map(take_passed_fd);
        return Err(report_startup_err(
            &mut ready_fd,
            cfg.state_file.as_deref(),
            "--gpu (VirtioMetal) is not yet supported on x86_64 Linux KVM".to_string(),
        ));
    }
    if cfg.npu {
        let mut ready_fd = cfg.ready_fd.map(take_passed_fd);
        return Err(report_startup_err(
            &mut ready_fd,
            cfg.state_file.as_deref(),
            "--npu (VirtioNPU) is not yet supported on x86_64 Linux KVM".to_string(),
        ));
    }
    if let Some(ctrl_fd) = cfg.slot_wait_fd {
        return run_slot_wait(cfg, ctrl_fd);
    }

    raise_nofile_limit();
    unsafe {
        libc::prctl(libc::PR_SET_NAME, c"kido-vmm".as_ptr(), 0, 0, 0);
    }

    let mut ready_fd = cfg.ready_fd.map(take_passed_fd);

    struct X86VmSetup {
        sig_fd: OwnedFd,
        mem: Arc<GuestMemory>,
        vm: X86KvmVm,
        parsed_snap: Option<ParsedX86Snapshot>,
        parent_ram: ParentRamRef,
    }
    write_state(cfg.state_file.as_deref(), "starting");
    let setup = (|| -> Result<X86VmSetup, String> {
        if cfg.isolation.is_hardened() {
            apply_isolation_hardening(cfg.isolation, cfg.core_sched_share_pid)?;
        } else {
            apply_baseline_process_hardening()?;
        }
        let sig_fd = setup_control_signalfd()?;
        let (mem, vm, parsed_snap, parent_ram) = if let Some(ref snap_dir_path) = cfg.restore {
            let snap_dir = SnapshotDir::open_readonly(snap_dir_path)?;
            let parsed = ParsedX86Snapshot::load_from_dir(&snap_dir)?;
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
            let map_opts = MemoryMappingOptions::fork_restore(cfg.hugepages, cfg.isolation);
            let mem = Arc::new(
                GuestMemory::map_private_opened_file(X86_RAM_BASE, &ram_file, ram_size, map_opts)?
                    .with_hole(X86_HOLE_START, X86_HOLE_SIZE),
            );
            let _ = mem.apply_ram_weave_for_ram_path(&ram_path, map_opts)?;
            drop(ram_file);
            drop(snap_dir);

            let mut vm = X86KvmVm::create_empty(parsed.state.meta.num_cpus as usize)?;
            vm.attach_memory(Arc::clone(&mem))?;
            (mem, vm, Some(parsed), parent_ram)
        } else {
            let mut boot_args = resolve_boot_args(&cfg)?;
            let ram_size = cfg.memory_mib * 1024 * 1024;
            let map_opts = MemoryMappingOptions::cold_boot(cfg.isolation);
            let mem = Arc::new(
                GuestMemory::allocate_with_options(X86_RAM_BASE, ram_size, map_opts)
                    .map_err(|e| format!("allocate {ram_size} bytes guest RAM: {e}"))?
                    .with_hole(X86_HOLE_START, X86_HOLE_SIZE),
            );
            let kernel = cfg
                .kernel
                .as_ref()
                .ok_or_else(|| "--kernel is required".to_string())?;
            let loaded =
                load_x86_boot_state(&mem, kernel, cfg.initrd.as_deref(), &boot_args, cfg.cpus);
            unsafe {
                zeroize_bytes(boot_args.as_bytes_mut());
            }
            drop(boot_args);
            let loaded = loaded?;

            let mut vm = X86KvmVm::create_empty(cfg.cpus)?;
            vm.attach_memory(Arc::clone(&mem))?;
            vm.configure_vcpu0_boot(loaded)?;
            (mem, vm, None, None)
        };
        Ok(X86VmSetup {
            sig_fd,
            mem,
            vm,
            parsed_snap,
            parent_ram,
        })
    })();

    let X86VmSetup {
        sig_fd,
        mem,
        vm,
        parsed_snap,
        parent_ram,
    } = match setup {
        Ok(v) => v,
        Err(e) => return Err(report_startup_err(&mut ready_fd, cfg.state_file.as_deref(), e)),
    };

    run_prepared_vm(
        cfg,
        sig_fd,
        mem,
        vm,
        parsed_snap,
        parent_ram,
        ready_fd,
        "READY\n",
    )
}

#[allow(clippy::too_many_arguments)]
fn run_prepared_vm(
    cfg: CliConfig,
    sig_fd: OwnedFd,
    mem: Arc<GuestMemory>,
    vm: X86KvmVm,
    parsed_snap: Option<ParsedX86Snapshot>,
    parent_ram: ParentRamRef,
    mut ready_fd: Option<OwnedFd>,
    ready_msg: &'static str,
) -> Result<(), String> {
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

    let mut vsock_dev: Option<Arc<VirtioVsock>> = None;
    let mut fs_dev = FsShutdownGuard(None);
    let pre_run = (|| -> Result<_, String> {
        let pin_cpus = resolve_and_pin_process(cfg.pin_cpus.as_deref())?;

        if let Some(ref parsed) = parsed_snap {
            if let Some(ref hotset) = parsed.hotset {
                let _ = mem.prefault_hotset_sync_bounded(
                    &hotset.extents,
                    SYNC_HOTSET_PREFAULT_MAX_BYTES,
                );
                let _ = vm.prefault_hotset_bounded(&mem, hotset, SYNC_HOTSET_PREFAULT_MAX_BYTES);
            }
        }

        let net_mac = parsed_snap
            .as_ref()
            .map(|p| p.state.meta.guest_mac)
            .unwrap_or(cfg.mac);
        let device_mac = if cfg.mac_explicit { cfg.mac } else { net_mac };

        let egress_policy = crate::resolve_egress_policy(&cfg)?;
        let net_channel = NetChannel::new();
        let mut net_engine = NetEngine::bind_with_policy(
            Arc::clone(&net_channel),
            net_mac,
            &cfg.forwards,
            crate::net::NetQuotaConfig::default(),
            egress_policy,
        )?;
        if let Some(ref ps) = parsed_snap {
            let _ = net_engine.restore_domain_ip_cache(&ps.state.devices.domain_ip_cache);
        }

        let irq_mux = SpiMux::new(vm.irq_backend());

        let sink = match cfg.console_log {
            Some(ref path) => ConsoleSink::rotating_file(path.clone(), cfg.console_max)
                .map_err(|e| format!("open console log '{}': {e}", path.display()))?,
            None => ConsoleSink::stdout(),
        };
        let serial = Arc::new(Serial16550::new(sink, vm.irq_pulse_fn(X86_COM1_IRQ)));

        let mut pci_bus = PciBus::new_with_mmio32(X86_MMIO32_BASE, X86_MMIO32_SIZE);
        let mut disk_sizes: Vec<u64> = Vec::new();
        let mut root_blk_arc: Option<Arc<VirtioBlk>> = None;

        let mut disk_idx = 0usize;
        if let Some(blk) = open_root_disk(&cfg, disk_idx)? {
            disk_sizes.push(blk.disk_bytes());
            root_blk_arc = Some(Arc::clone(&blk));
            disk_idx += 1;
            let gsi = pci_intx_gsi(1, 1);
            let vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioBlkAdapter(blk)),
                Arc::clone(&mem),
                irq_mux.line(gsi, 1),
            ));
            pci_bus.add_virtio_device(1, vpci)?;
        }

        let vnet = VirtioNet::new(device_mac, Arc::clone(&net_channel));
        let net_gsi = pci_intx_gsi(2, 1);
        let net_vpci = Arc::new(VirtioPciDevice::new(
            Box::new(vnet),
            Arc::clone(&mem),
            irq_mux.line(net_gsi, 2),
        ));
        let net_vpci_rx = Arc::clone(&net_vpci);
        net_channel.set_wake_guest_rx(Arc::new(move || {
            net_vpci_rx.inject_queue(0);
        }));
        pci_bus.add_virtio_device(2, net_vpci)?;

        let mut next_slot = 3usize;
        let mut pending_fs_workers: Option<(Arc<VirtioFs>, Arc<VirtioPciDevice>)> = None;
        if !cfg.shares.is_empty() {
            let fs = VirtioFs::new(DEFAULT_FS_TAG, &cfg.shares)?;
            let fs_slot = next_slot as u8;
            let fs_gsi = pci_intx_gsi(fs_slot, 1);
            let fs_vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioFsAdapter(Arc::clone(&fs))),
                Arc::clone(&mem),
                irq_mux.line(fs_gsi, fs_slot as u32),
            ));
            pending_fs_workers = Some((Arc::clone(&fs), Arc::clone(&fs_vpci)));
            fs_dev.0 = Some(fs);
            pci_bus.add_virtio_device(fs_slot, fs_vpci)?;
            next_slot += 1;
        }

        for (i, spec) in cfg.extra_disks.iter().enumerate() {
            let dev_num = (next_slot + i) as u8;
            let blk = VirtioBlk::open(&spec.path, spec.read_only, cfg.disk_sync, disk_idx)?;
            disk_sizes.push(blk.disk_bytes());
            disk_idx += 1;
            let gsi = pci_intx_gsi(dev_num, 1);
            let vpci = Arc::new(VirtioPciDevice::new(
                Box::new(blk),
                Arc::clone(&mem),
                irq_mux.line(gsi, dev_num as u32),
            ));
            pci_bus.add_virtio_device(dev_num, vpci)?;
        }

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
            let vsock = VirtioVsock::open_linux(cid, &mem)?;
            let vsock_gsi = pci_intx_gsi(PCI_SLOT_VIRTIO_VSOCK, 1);
            let vpci = Arc::new(VirtioPciDevice::new(
                Box::new(VirtioVsockAdapter(Arc::clone(&vsock))),
                Arc::clone(&mem),
                irq_mux.line(vsock_gsi, PCI_SLOT_VIRTIO_VSOCK as u32),
            ));
            pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_VSOCK, Arc::clone(&vpci))?;
            vsock_vpci = Some(vpci);
            vsock_dev = Some(vsock);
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
            let rng_gsi = pci_intx_gsi(PCI_SLOT_VIRTIO_RNG, 1);
            let vpci = Arc::new(VirtioPciDevice::new(
                Box::new(rng),
                Arc::clone(&mem),
                irq_mux.line(rng_gsi, PCI_SLOT_VIRTIO_RNG as u32),
            ));
            pci_bus.add_virtio_device(PCI_SLOT_VIRTIO_RNG, Arc::clone(&vpci))?;
            Some(vpci)
        } else {
            None
        };

        let pci_bus = Arc::new(pci_bus);
        let bus = Arc::new(X86Bus::new(Arc::clone(&serial), Arc::clone(&pci_bus)));

        if let Some(ref parsed) = parsed_snap {
            let snap = &parsed.state;
            if disk_sizes != snap.meta.disk_sizes {
                return Err(format!(
                    "restored disk layout mismatch: snapshot {:?}, attached {:?}",
                    snap.meta.disk_sizes, disk_sizes
                ));
            }
            let pci_gsi_start = X86_PCI_GSI_BASE as usize;
            let pci_gsi_end = pci_gsi_start + 4;
            let mut filtered_irqs = snap.devices.irq_sources;
            for (idx, mask) in filtered_irqs.iter_mut().enumerate() {
                if *mask != 0 && !(pci_gsi_start..pci_gsi_end).contains(&idx) {
                    return Err(format!(
                        "snapshot irq_sources[{idx}]={:#x} outside PCI GSI range",
                        *mask
                    ));
                }
            }
            irq_mux.restore(filtered_irqs);
            serial.restore(&snap.devices.serial)?;
            bus.pci_cfg_addr
                .store(snap.devices.pci_cfg_addr, Ordering::Relaxed);
            pci_bus.restore(&snap.devices.pci)?;
            vm.restore_state(snap)?;
            irq_mux.sync_active_levels();
            if let Some(ref vpci) = rng_vpci {
                vpci.inject_queue(0);
            }
            // Inject VIRTIO_VSOCK_EVENT_TRANSPORT_RESET into event queue 2 after IRQCHIP restore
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

        // Adopt pre-connected --control-fd (skipping filesystem socket) or bind control.sock
        // BEFORE Landlock/seccomp and BEFORE spawning worker threads so all worker threads
        // inherit both Landlock and seccomp-bpf confinement.
        let control_peer_pid = crate::resolve_control_peer_pid(
            cfg.control_peer_pid,
            cfg.isolation.is_hardened(),
            cfg.control_fd.is_none() && cfg.control_sock.is_some(),
        )?;
        let (ctrl_listener, ctrl_stream, active_control_sock) = match cfg.control_fd {
            Some(fd) => (None, Some(crate::take_control_fd_stream(fd)?), None),
            None => match cfg.control_sock {
                Some(ref p) => (Some(bind_control_socket(p)?), None, Some(p.clone())),
                None => (None, None, None),
            },
        };
        let landlock_policy = crate::collect_vmm_landlock_policy(&cfg);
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

        // Spawn all worker threads strictly after Landlock and seccomp-bpf confinement so
        // every thread inherits the full ruleset (Landlock has no TSYNC flag).
        if let Some(prepared) = pending_notify.take() {
            match prepared.spawn() {
                Ok(h) => notify_handle = Some(h),
                Err(e) => eprintln!("kido-vmm: notifications off: {e}"),
            }
        }
        if let (Some(ref vsock), Some(ref vpci)) = (&vsock_dev, &vsock_vpci) {
            vsock.attach_vpci(vpci);
        }
        if let Some((ref fs, ref fs_vpci)) = pending_fs_workers {
            fs.start_workers(Arc::clone(fs_vpci), Arc::clone(&mem))?;
        }
        let net_shutdown = Arc::new(AtomicBool::new(false));
        let (net_pause, net_handle) = net_engine.spawn(Arc::clone(&net_shutdown))?;

        Ok((
            pin_cpus,
            disk_sizes,
            root_blk_arc,
            irq_mux,
            serial,
            pci_bus,
            bus,
            ctrl_listener,
            ctrl_stream,
            active_control_sock,
            control_peer_pid,
            net_shutdown,
            net_pause,
            net_handle,
        ))
    })();
    drop(parsed_snap);

    let (
        pin_cpus,
        disk_sizes,
        root_blk_arc,
        irq_mux,
        serial,
        pci_bus,
        bus,
        ctrl_listener,
        ctrl_stream,
        active_control_sock,
        control_peer_pid,
        net_shutdown,
        net_pause,
        net_handle,
    ) = match pre_run {
        Ok(v) => v,
        Err(e) => {
            if cfg.control_fd.is_none() {
                if let Some(ref p) = cfg.control_sock {
                    let _ = std::fs::remove_file(p);
                }
            }
            if let Some(fs) = fs_dev.0.take() {
                fs.shutdown();
            }
            if let Some(nh) = notify_handle.take() {
                nh.shutdown();
            }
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
    let serial_pause = Arc::clone(&serial);
    let net_on_pause = Arc::clone(&net_pause);
    let net_on_resume = Arc::clone(&net_pause);
    let vsock_on_pause = vsock_dev.clone();
    let vsock_on_resume = vsock_dev.clone();

    let snap_ctx = X86SnapCtx {
        control_sock: active_control_sock,
        ctrl_listener,
        ctrl_stream,
        control_peer_pid,
        allow_snapshot: cfg.shares.is_empty(),
        mem: Arc::clone(&mem),
        parent_ram,
        net_pause: Arc::clone(&net_pause),
        disk_sizes,
        root_blk: root_blk_arc,
        irq_mux: Arc::clone(&irq_mux),
        bus: Arc::clone(&bus),
        ready_msg,
        vsock: vsock_dev.clone(),
    };

    let res = vm.run(
        &pin_cpus,
        &sig_fd,
        snap_ctx,
        &mut ready_fd,
        move || {
            if let Some(ref v) = vsock_on_pause {
                v.pause();
            }
            net_on_pause.pause();
            pci_pause.flush_all();
            serial_pause.flush();
            write_state(state_pause.as_deref(), "paused");
        },
        move || {
            net_on_resume.resume();
            if let Some(ref v) = vsock_on_resume {
                v.resume();
            }
            write_state(state_resume.as_deref(), "running");
        },
    );

    net_shutdown.store(true, Ordering::Release);
    net_pause.wake_shutdown();
    let _ = net_handle.join();
    if let Some(fs) = fs_dev.0.take() {
        fs.shutdown();
    }
    if let Some(nh) = notify_handle.take() {
        nh.shutdown();
    }
    if let Some(vsock) = vsock_dev.take() {
        vsock.shutdown();
    }
    drop(sig_fd);

    pci_bus.flush_all();
    serial.flush();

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
