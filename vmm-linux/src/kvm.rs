#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::io::{BufRead, BufReader, Write};
#[cfg(target_os = "linux")]
use std::mem::offset_of;
#[cfg(target_os = "linux")]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(target_os = "linux")]
use std::sync::{Arc, Condvar, Mutex};
#[cfg(target_os = "linux")]
use std::thread;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use kvm_bindings::{
    kvm_create_device, kvm_device_attr, kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_V2,
    kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_V3, kvm_mp_state, kvm_regs,
    kvm_userspace_memory_region, kvm_vcpu_init, user_fpsimd_state, user_pt_regs, RegList,
    KVM_ARM_IRQ_NUM_MASK, KVM_ARM_IRQ_TYPE_SHIFT, KVM_ARM_IRQ_TYPE_SPI, KVM_ARM_VCPU_POWER_OFF,
    KVM_ARM_VCPU_PSCI_0_2, KVM_DEV_ARM_VGIC_CPUID_SHIFT, KVM_DEV_ARM_VGIC_CTRL_INIT,
    KVM_DEV_ARM_VGIC_GRP_ADDR, KVM_DEV_ARM_VGIC_GRP_CPU_REGS, KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS,
    KVM_DEV_ARM_VGIC_GRP_CTRL, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO,
    KVM_DEV_ARM_VGIC_GRP_NR_IRQS, KVM_DEV_ARM_VGIC_GRP_REDIST_REGS,
    KVM_DEV_ARM_VGIC_SAVE_PENDING_TABLES, KVM_DEV_ARM_VGIC_V3_MPIDR_SHIFT, KVM_REG_ARM64,
    KVM_REG_ARM64_SYSREG, KVM_REG_ARM64_SYSREG_CRM_MASK, KVM_REG_ARM64_SYSREG_CRM_SHIFT,
    KVM_REG_ARM64_SYSREG_CRN_MASK, KVM_REG_ARM64_SYSREG_CRN_SHIFT,
    KVM_REG_ARM64_SYSREG_OP0_MASK, KVM_REG_ARM64_SYSREG_OP0_SHIFT,
    KVM_REG_ARM64_SYSREG_OP1_MASK, KVM_REG_ARM64_SYSREG_OP1_SHIFT,
    KVM_REG_ARM64_SYSREG_OP2_MASK, KVM_REG_ARM64_SYSREG_OP2_SHIFT, KVM_REG_ARM_COPROC_MASK,
    KVM_REG_ARM_CORE, KVM_REG_ARM_DEMUX, KVM_REG_ARM_FW, KVM_REG_ARM_FW_FEAT_BMAP,
    KVM_REG_SIZE_MASK, KVM_REG_SIZE_SHIFT, KVM_REG_SIZE_U32, KVM_REG_SIZE_U64, KVM_REG_SIZE_U128,
    KVM_SYSTEM_EVENT_RESET, KVM_SYSTEM_EVENT_SHUTDOWN, KVM_VGIC_V2_ADDR_TYPE_CPU,
    KVM_VGIC_V2_ADDR_TYPE_DIST, KVM_VGIC_V3_ADDR_TYPE_DIST, KVM_VGIC_V3_ADDR_TYPE_REDIST,
};
#[cfg(target_os = "linux")]
use kvm_ioctls::{DeviceFd, Kvm, VcpuExit, VcpuFd, VmFd};

#[cfg(target_os = "linux")]
use crate::affinity::{pin_current_thread, vcpu_affinity_cpus};
#[cfg(target_os = "linux")]
use crate::arm64_decode::{
    decode_arm64_nisv_insn, sign_extend_nisv, translate_arm64_va, NisvKind,
};
#[cfg(target_os = "linux")]
use crate::boot::{
    kvm_gicr_layout, read_urandom_seed, EcamLayout, GicVersion, FDT_GPA, GICC_BASE, GICC_SIZE,
    GICD_BASE, GICD_SIZE, GICR_FRAME_SIZE, GICR_MAX_HIGH_CPUS,
};
#[cfg(target_os = "linux")]
use crate::irq::{SpiBackend, SpiMux};
#[cfg(target_os = "linux")]
use crate::memory::{clamp_hot_extents, host_page_size, GuestMemory};
#[cfg(target_os = "linux")]
use crate::migration::{
    count_dirty_pages, export_ram_dirty_round, export_ram_from_guest_memory, format_hex32,
    merge_dirty_bitmaps, or_slot_bitmap_into_ram_bitmap, parse_precopy_start_arg,
    probe_local_host_profile, sha256_path, validate_control_output_file, IrqchipKind,
    MigrationArtifactRef, MigrationDiskDeltaRef, MigrationManifest, PrecopyConvergence,
    RamCompression, MIGRATION_FILE_NAME,
};
#[cfg(target_os = "linux")]
use crate::raid1::{
    capture_epoch_ram_under_pause, cleanup_stopped_raid1_session, finalize_captured_epoch,
    parse_raid1_start_arg, Raid1EpochSession,
};
#[cfg(target_os = "linux")]
use crate::mmio::MmioBus;
#[cfg(target_os = "linux")]
use crate::pci::{PciBus, ShmRegionMapper};
#[cfg(target_os = "linux")]
use crate::pl011::Pl011;
#[cfg(target_os = "linux")]
use crate::pl031::Pl031;
#[cfg(target_os = "linux")]
use crate::slot::signal_ready_fd;
#[cfg(target_os = "linux")]
use crate::snapshot::{
    arm64_kvm_restore, compute_fork_cntvct, compute_resumed_cntvct, current_host_page_size,
    validate_snapshot_dir, DevicesSnapshot, HotSet, SnapshotMeta, VcpuReg, VcpuSnapshot,
    VgicSnapshot, VmSnapshot, ARCH_AARCH64, DEFAULT_HOTSET_MAX_BYTES, HOTSET_FILE_NAME,
    MAX_HOTSET_EXTENTS, MAX_RESUME_CLOCK_ADVANCE_NS, RAM_FILE_NAME, STATE_FILE_NAME,
};
#[cfg(target_os = "linux")]
use crate::virtio::blk::VirtioBlk;
#[cfg(target_os = "linux")]
use crate::virtio::metal::{Bar4SliceMapper, ShmBacking, ShmDirtySync, VirtioMetal};
#[cfg(target_os = "linux")]
use crate::virtio::vsock::VirtioVsock;

#[cfg(target_os = "linux")]
const KVM_API_VERSION: i32 = 12;
#[cfg(target_os = "linux")]
const VGIC_NR_IRQS: u32 = 128;
#[cfg(target_os = "linux")]
const PSTATE_EL1H_MASKED: u64 = 0x3c5;
#[cfg(target_os = "linux")]
const KVM_SET_SIGNAL_MASK: libc::c_ulong = 0x4004_ae8b;
#[cfg(target_os = "linux")]
const KVM_MEM_LOG_DIRTY_PAGES: u32 = 1 << 0;
#[cfg(target_os = "linux")]
const KVM_CAP_NR_VCPUS: libc::c_ulong = 9;
#[cfg(target_os = "linux")]
const KVM_CAP_MAX_VCPUS: libc::c_ulong = 66;
#[cfg(target_os = "linux")]
const KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2: libc::c_ulong = 168;
#[cfg(target_os = "linux")]
const KVM_CAP_ARM_NISV_TO_USER: libc::c_ulong = 177;
#[cfg(target_os = "linux")]
const KVM_CAP_PRE_FAULT_MEMORY: libc::c_ulong = 236;
#[cfg(target_os = "linux")]
const KVM_EXIT_ARM_NISV: u32 = 28;
#[cfg(target_os = "linux")]
const KVM_DIRTY_LOG_MANUAL_PROTECT_ENABLE: u64 = 1 << 0;
#[cfg(target_os = "linux")]
const KVM_CHECK_EXTENSION: libc::Ioctl = 0x0000_ae03u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const KVM_GET_DIRTY_LOG: libc::Ioctl = 0x4010_ae42u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const KVM_ENABLE_CAP: libc::Ioctl = 0x4068_aea3u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const KVM_CLEAR_DIRTY_LOG: libc::Ioctl = 0xc018_aec0u32 as libc::Ioctl;
#[cfg(target_os = "linux")]
const KVM_PRE_FAULT_MEMORY: libc::Ioctl = 0xc040_aed5u32 as libc::Ioctl;

#[cfg(target_os = "linux")]
#[repr(C)]
struct KvmPreFaultMemory {
    gpa: u64,
    size: u64,
    flags: u64,
    padding: [u64; 5],
}

#[cfg(target_os = "linux")]
const _: () = assert!(std::mem::size_of::<KvmPreFaultMemory>() == 0x40);

#[cfg(target_os = "linux")]
#[repr(C)]
struct KvmEnableCap {
    cap: u32,
    flags: u32,
    args: [u64; 4],
    pad: [u8; 64],
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct KvmDirtyLog {
    slot: u32,
    padding1: u32,
    dirty_bitmap: *mut libc::c_void,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct KvmClearDirtyLog {
    slot: u32,
    num_pages: u32,
    first_page: u64,
    dirty_bitmap: *mut libc::c_void,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct KvmSignalMask {
    len: u32,
    sigset: [u8; 8],
}

#[cfg(target_os = "linux")]
fn vcpu_kick_sig() -> libc::c_int {
    let candidate = libc::SIGRTMIN() + 1;
    if candidate <= libc::SIGRTMAX() && candidate <= 64 {
        candidate
    } else {
        libc::SIGALRM
    }
}

#[cfg(target_os = "linux")]
const fn arm64_core_reg(byte_offset: usize) -> u64 {
    KVM_REG_ARM64 | KVM_REG_SIZE_U64 | (KVM_REG_ARM_CORE as u64) | ((byte_offset / 4) as u64)
}

#[cfg(target_os = "linux")]
const fn arm64_sys_reg(op0: u64, op1: u64, crn: u64, crm: u64, op2: u64) -> u64 {
    KVM_REG_ARM64
        | KVM_REG_SIZE_U64
        | (KVM_REG_ARM64_SYSREG as u64)
        | ((op0 << KVM_REG_ARM64_SYSREG_OP0_SHIFT) & (KVM_REG_ARM64_SYSREG_OP0_MASK as u64))
        | ((op1 << KVM_REG_ARM64_SYSREG_OP1_SHIFT) & (KVM_REG_ARM64_SYSREG_OP1_MASK as u64))
        | ((crn << KVM_REG_ARM64_SYSREG_CRN_SHIFT) & (KVM_REG_ARM64_SYSREG_CRN_MASK as u64))
        | ((crm << KVM_REG_ARM64_SYSREG_CRM_SHIFT) & (KVM_REG_ARM64_SYSREG_CRM_MASK as u64))
        | ((op2 << KVM_REG_ARM64_SYSREG_OP2_SHIFT) & (KVM_REG_ARM64_SYSREG_OP2_MASK as u64))
}

#[cfg(target_os = "linux")]
const fn arm64_x_reg(n: u8) -> u64 {
    arm64_core_reg(offset_of!(kvm_regs, regs) + offset_of!(user_pt_regs, regs) + (n as usize) * 8)
}

#[cfg(target_os = "linux")]
const REG_X0: u64 = arm64_x_reg(0);
#[cfg(target_os = "linux")]
const REG_X1: u64 = arm64_x_reg(1);
#[cfg(target_os = "linux")]
const REG_X2: u64 = arm64_x_reg(2);
#[cfg(target_os = "linux")]
const REG_X3: u64 = arm64_x_reg(3);
#[cfg(target_os = "linux")]
const REG_SP: u64 = arm64_core_reg(offset_of!(kvm_regs, regs) + offset_of!(user_pt_regs, sp));
#[cfg(target_os = "linux")]
const REG_PC: u64 = arm64_core_reg(offset_of!(kvm_regs, regs) + offset_of!(user_pt_regs, pc));
#[cfg(target_os = "linux")]
const REG_PSTATE: u64 =
    arm64_core_reg(offset_of!(kvm_regs, regs) + offset_of!(user_pt_regs, pstate));

#[cfg(target_os = "linux")]
const SYSREG_MIDR_EL1: u64 = arm64_sys_reg(3, 0, 0, 0, 0);
#[cfg(target_os = "linux")]
const SYSREG_MPIDR_EL1: u64 = arm64_sys_reg(3, 0, 0, 0, 5);
#[cfg(target_os = "linux")]
const SYSREG_ID_AA64MMFR0_EL1: u64 = arm64_sys_reg(3, 0, 0, 7, 0);

// Compile-time ABI parity checks between pure-Rust `arm64_kvm_restore` UAPI constants
// and Linux ARM64 `kvm_bindings`.
#[cfg(target_os = "linux")]
const _: () = {
    assert!(arm64_kvm_restore::KVM_REG_ARM64 == KVM_REG_ARM64);
    assert!(arm64_kvm_restore::KVM_REG_SIZE_U32 == KVM_REG_SIZE_U32);
    assert!(arm64_kvm_restore::KVM_REG_SIZE_U64 == KVM_REG_SIZE_U64);
    assert!(arm64_kvm_restore::KVM_REG_SIZE_U128 == KVM_REG_SIZE_U128);
    assert!(arm64_kvm_restore::KVM_REG_ARM_COPROC_MASK == KVM_REG_ARM_COPROC_MASK);
    assert!(arm64_kvm_restore::KVM_REG_ARM_CORE == KVM_REG_ARM_CORE);
    assert!(arm64_kvm_restore::KVM_REG_ARM_DEMUX == KVM_REG_ARM_DEMUX);
    assert!(arm64_kvm_restore::KVM_REG_ARM64_SYSREG == KVM_REG_ARM64_SYSREG);
    assert!(arm64_kvm_restore::KVM_REG_ARM_FW == KVM_REG_ARM_FW);
    assert!(arm64_kvm_restore::KVM_REG_ARM_FW_FEAT_BMAP == KVM_REG_ARM_FW_FEAT_BMAP);
    assert!(arm64_kvm_restore::SYSREG_MIDR_EL1 == SYSREG_MIDR_EL1);
    assert!(arm64_kvm_restore::SYSREG_MPIDR_EL1 == SYSREG_MPIDR_EL1);
    assert!(arm64_kvm_restore::SYSREG_ID_AA64MMFR0_EL1 == SYSREG_ID_AA64MMFR0_EL1);
    assert!(arm64_kvm_restore::CORE_IDX_SPSR1 == ((offset_of!(kvm_regs, spsr) + 8) / 4) as u64);
    assert!(arm64_kvm_restore::CORE_IDX_SPSR4 == ((offset_of!(kvm_regs, spsr) + 32) / 4) as u64);
    assert!(
        arm64_kvm_restore::CORE_IDX_VREG0
            == ((offset_of!(kvm_regs, fp_regs) + offset_of!(user_fpsimd_state, vregs)) / 4) as u64
    );
    assert!(
        arm64_kvm_restore::CORE_IDX_VREG31
            == ((offset_of!(kvm_regs, fp_regs) + offset_of!(user_fpsimd_state, vregs) + 31 * 16)
                / 4) as u64
    );
    assert!(
        arm64_kvm_restore::CORE_IDX_FPSR
            == ((offset_of!(kvm_regs, fp_regs) + offset_of!(user_fpsimd_state, fpsr)) / 4) as u64
    );
    assert!(
        arm64_kvm_restore::CORE_IDX_FPCR
            == ((offset_of!(kvm_regs, fp_regs) + offset_of!(user_fpsimd_state, fpcr)) / 4) as u64
    );
};
#[cfg(target_os = "linux")]
const SYSREG_SCTLR_EL1: u64 = arm64_sys_reg(3, 0, 1, 0, 0);
#[cfg(target_os = "linux")]
const SYSREG_TTBR0_EL1: u64 = arm64_sys_reg(3, 0, 2, 0, 0);
#[cfg(target_os = "linux")]
const SYSREG_TTBR1_EL1: u64 = arm64_sys_reg(3, 0, 2, 0, 1);
#[cfg(target_os = "linux")]
const SYSREG_TCR_EL1: u64 = arm64_sys_reg(3, 0, 2, 0, 2);
#[cfg(target_os = "linux")]
const REG_TIMER_CNTFRQ_EL0: u64 = arm64_sys_reg(3, 3, 14, 0, 0);
#[cfg(target_os = "linux")]
const REG_TIMER_CNTVCT_EL0: u64 = arm64_sys_reg(3, 3, 14, 3, 2);
#[cfg(target_os = "linux")]
const REG_TIMER_CNTV_CTL_EL0: u64 = arm64_sys_reg(3, 3, 14, 3, 1);
#[cfg(target_os = "linux")]
const REG_TIMER_CNTV_CVAL_EL0: u64 = arm64_sys_reg(3, 3, 14, 0, 2);
#[cfg(target_os = "linux")]
const REG_TIMER_CNTP_CTL_EL0: u64 = arm64_sys_reg(3, 3, 14, 2, 1);

#[cfg(target_os = "linux")]
const fn vgic_v3_sysreg(op0: u32, op1: u32, crn: u32, crm: u32, op2: u32) -> u32 {
    (op0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2
}

#[cfg(target_os = "linux")]
const VGIC_V3_SYSREGS: &[u32] = &[
    vgic_v3_sysreg(3, 0, 12, 12, 5), // ICC_SRE_EL1
    vgic_v3_sysreg(3, 0, 12, 12, 4), // ICC_CTLR_EL1 (must precede BPR/AP/IGRPEN)
    vgic_v3_sysreg(3, 0, 4, 6, 0),   // ICC_PMR_EL1
    vgic_v3_sysreg(3, 0, 12, 8, 3),  // ICC_BPR0_EL1
    vgic_v3_sysreg(3, 0, 12, 12, 3), // ICC_BPR1_EL1
    vgic_v3_sysreg(3, 0, 12, 8, 4),  // ICC_AP0R0_EL1
    vgic_v3_sysreg(3, 0, 12, 8, 5),  // ICC_AP0R1_EL1
    vgic_v3_sysreg(3, 0, 12, 8, 6),  // ICC_AP0R2_EL1
    vgic_v3_sysreg(3, 0, 12, 8, 7),  // ICC_AP0R3_EL1
    vgic_v3_sysreg(3, 0, 12, 9, 0),  // ICC_AP1R0_EL1
    vgic_v3_sysreg(3, 0, 12, 9, 1),  // ICC_AP1R1_EL1
    vgic_v3_sysreg(3, 0, 12, 9, 2),  // ICC_AP1R2_EL1
    vgic_v3_sysreg(3, 0, 12, 9, 3),  // ICC_AP1R3_EL1
    vgic_v3_sysreg(3, 0, 12, 12, 6), // ICC_IGRPEN0_EL1
    vgic_v3_sysreg(3, 0, 12, 12, 7), // ICC_IGRPEN1_EL1
];

#[cfg(target_os = "linux")]
extern "C" fn noop_sig_handler(_sig: libc::c_int) {}

#[cfg(target_os = "linux")]
pub struct KvmSpiBackend {
    vm: Arc<VmFd>,
}

#[cfg(target_os = "linux")]
impl SpiBackend for KvmSpiBackend {
    fn set_spi_level(&self, spi: u32, active: bool) {
        let irq = (KVM_ARM_IRQ_TYPE_SPI << KVM_ARM_IRQ_TYPE_SHIFT)
            | ((spi + 32) & KVM_ARM_IRQ_NUM_MASK);
        loop {
            match self.vm.set_irq_line(irq, active) {
                Ok(()) => break,
                Err(e) if e.errno() == libc::EINTR => continue,
                Err(_) => break,
            }
        }
    }
}

#[cfg(target_os = "linux")]
struct ShmMapState {
    gpa: Option<u64>,
    dirty_log_enabled: bool,
    dirty_bitmap: Vec<u64>,
}

#[cfg(target_os = "linux")]
pub struct KvmShmMapper {
    vm: Arc<VmFd>,
    slot: u32,
    backing: Arc<ShmBacking>,
    host_page_size: usize,
    manual_dirty_clear: bool,
    allow_dirty_log: bool,
    dma_coherent: bool,
    state: Mutex<ShmMapState>,
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[inline]
fn arm64_dcache_line_size() -> usize {
    static LINE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let cached = LINE.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    let ctr: u64;
    unsafe {
        std::arch::asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags));
    }
    let dmin = (ctr >> 16) & 0xf;
    let mut line = 4usize << dmin;
    if !(16..=256).contains(&line) {
        line = 64;
    }
    LINE.store(line, Ordering::Relaxed);
    line
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[inline]
fn arm64_clean_inv_dcache_range_no_dsb(ptr: *const u8, len: usize, line: usize) {
    if len == 0 {
        return;
    }
    let mut cur = (ptr as usize) & !(line - 1);
    let end = (ptr as usize).saturating_add(len);
    while cur < end {
        unsafe {
            std::arch::asm!("dc civac, {}", in(reg) cur, options(nostack, preserves_flags));
        }
        cur += line;
    }
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[inline]
fn arm64_dsb_sy() {
    unsafe {
        std::arch::asm!("dsb sy", options(nostack, preserves_flags));
    }
}

#[cfg(target_os = "linux")]
impl KvmShmMapper {
    fn flush_full_shm_to_poc(&self) {
        if self.dma_coherent {
            return;
        }
        #[cfg(target_arch = "aarch64")]
        {
            let size = self.backing.size() as usize;
            if size > 0 {
                let line = arm64_dcache_line_size();
                arm64_clean_inv_dcache_range_no_dsb(self.backing.host_ptr(), size, line);
                arm64_dsb_sy();
            }
        }
    }
    fn set_region_retry(&self, region: kvm_userspace_memory_region) -> Result<(), String> {
        loop {
            match unsafe { self.vm.set_user_memory_region(region) } {
                Ok(()) => return Ok(()),
                Err(e) if e.errno() == libc::EINTR => continue,
                Err(e) => {
                    return Err(format!(
                        "KVM_SET_USER_MEMORY_REGION(slot={}, gpa={:#x}, size={:#x}): {e}",
                        region.slot, region.guest_phys_addr, region.memory_size
                    ));
                }
            }
        }
    }

    fn ioctl_get_dirty_log(&self, bitmap: &mut [u64]) -> bool {
        let log = KvmDirtyLog {
            slot: self.slot,
            padding1: 0,
            dirty_bitmap: bitmap.as_mut_ptr() as *mut libc::c_void,
        };
        loop {
            let rc = unsafe { libc::ioctl(self.vm.as_raw_fd(), KVM_GET_DIRTY_LOG, &log) };
            if rc == 0 {
                return true;
            }
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
    }

    fn ioctl_clear_dirty_log(&self, first_page: u64, num_pages: u32, sub_bitmap: &mut [u64]) -> bool {
        let mut clear = KvmClearDirtyLog {
            slot: self.slot,
            num_pages,
            first_page,
            dirty_bitmap: sub_bitmap.as_mut_ptr() as *mut libc::c_void,
        };
        loop {
            let rc = unsafe { libc::ioctl(self.vm.as_raw_fd(), KVM_CLEAR_DIRTY_LOG, &mut clear) };
            if rc == 0 {
                return true;
            }
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return false;
        }
    }
}

#[cfg(target_os = "linux")]
impl ShmRegionMapper for KvmShmMapper {
    fn map(&self, gpa: u64) -> Result<(), String> {
        let mut st = self.state.lock().unwrap();
        if st.gpa == Some(gpa) {
            return Ok(());
        }
        if let Some(old_gpa) = st.gpa {
            let unmap = kvm_userspace_memory_region {
                slot: self.slot,
                flags: 0,
                guest_phys_addr: old_gpa,
                memory_size: 0,
                userspace_addr: 0,
            };
            self.set_region_retry(unmap)?;
            // Deleting the memslot destroys its KVM dirty bitmap; flush any guest-dirtied
            // cache lines to PoC now that Stage-2 mappings are torn down.
            self.flush_full_shm_to_poc();
            st.gpa = None;
            st.dirty_log_enabled = false;
        }
        let shm_size = self.backing.size();
        let can_track = self.allow_dirty_log
            && self.host_page_size > 0
            && (shm_size as usize).is_multiple_of(self.host_page_size);
        let mut dirty_enabled = false;
        if can_track {
            let region = kvm_userspace_memory_region {
                slot: self.slot,
                flags: KVM_MEM_LOG_DIRTY_PAGES,
                guest_phys_addr: gpa,
                memory_size: shm_size,
                userspace_addr: self.backing.host_ptr() as u64,
            };
            if self.set_region_retry(region).is_ok() {
                dirty_enabled = true;
            }
        }
        if !dirty_enabled {
            let region = kvm_userspace_memory_region {
                slot: self.slot,
                flags: 0,
                guest_phys_addr: gpa,
                memory_size: shm_size,
                userspace_addr: self.backing.host_ptr() as u64,
            };
            self.set_region_retry(region)?;
        }
        if dirty_enabled {
            let total_pages = (shm_size as usize) / self.host_page_size;
            let n_words = total_pages.div_ceil(64);
            st.dirty_bitmap.clear();
            st.dirty_bitmap.resize(n_words, 0);
        } else {
            st.dirty_bitmap.clear();
        }
        st.dirty_log_enabled = dirty_enabled;
        st.gpa = Some(gpa);
        eprintln!(
            "kido-vmm: virtio-metal SHM mapped at gpa={gpa:#x} size={} MiB dirty_log={dirty_enabled} manual_clear={}",
            shm_size >> 20,
            self.manual_dirty_clear
        );
        Ok(())
    }

    fn unmap(&self) {
        let mut st = self.state.lock().unwrap();
        if let Some(old_gpa) = st.gpa {
            let unmap = kvm_userspace_memory_region {
                slot: self.slot,
                flags: 0,
                guest_phys_addr: old_gpa,
                memory_size: 0,
                userspace_addr: 0,
            };
            match self.set_region_retry(unmap) {
                Ok(()) => {
                    self.flush_full_shm_to_poc();
                    st.gpa = None;
                    st.dirty_log_enabled = false;
                }
                Err(e) => eprintln!("kido-vmm: {e}"),
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl ShmDirtySync for KvmShmMapper {
    fn sync_dirty_to_poc(&self) -> bool {
        #[cfg(not(target_arch = "aarch64"))]
        {
            return false;
        }
        #[cfg(target_arch = "aarch64")]
        {
            let mut st = self.state.lock().unwrap();
            if st.gpa.is_none() || !st.dirty_log_enabled {
                return false;
            }
            let total_pages = (self.backing.size() as usize) / self.host_page_size;
            let n_words = total_pages.div_ceil(64);
            if total_pages == 0 || st.dirty_bitmap.len() != n_words {
                return false;
            }
            if !self.ioctl_get_dirty_log(&mut st.dirty_bitmap) {
                return false;
            }

            let mut first_nz: Option<usize> = None;
            let mut last_nz: usize = 0;
            for (idx, &word) in st.dirty_bitmap.iter().enumerate() {
                if word != 0 {
                    if first_nz.is_none() {
                        first_nz = Some(idx);
                    }
                    last_nz = idx;
                }
            }
            let Some(first_w) = first_nz else {
                return true;
            };

            // Clear dirty log & write-protect dirty Stage-2 PTEs BEFORE dc civac so any
            // concurrent guest store after Stage-2 TLBI sets a fresh dirty bit for the next commit.
            if self.manual_dirty_clear {
                let first_page = (first_w * 64) as u64;
                let max_pages = ((last_nz + 1 - first_w) * 64).min(total_pages - first_w * 64);
                let Ok(max_pages_u32) = u32::try_from(max_pages) else {
                    return false;
                };
                if !self.ioctl_clear_dirty_log(
                    first_page,
                    max_pages_u32,
                    &mut st.dirty_bitmap[first_w..=last_nz],
                ) {
                    return false;
                }
            }

            let base = self.backing.host_ptr();
            let page_sz = self.host_page_size;
            let line = arm64_dcache_line_size();
            let mut span_start: Option<usize> = None;
            let mut span_end: usize = 0;

            for (rel_idx, &bitmap_word) in st.dirty_bitmap[first_w..=last_nz].iter().enumerate() {
                let w_idx = first_w + rel_idx;
                let mut word = bitmap_word;
                if word == 0 {
                    if let Some(s) = span_start.take() {
                        let off = s * page_sz;
                        let len = (span_end - s) * page_sz;
                        arm64_clean_inv_dcache_range_no_dsb(unsafe { base.add(off) }, len, line);
                    }
                    continue;
                }
                while word != 0 {
                    let tz = word.trailing_zeros() as usize;
                    let page = w_idx * 64 + tz;
                    if page >= total_pages {
                        break;
                    }
                    let shifted = word >> tz;
                    let run = (shifted.trailing_ones() as usize).min(total_pages - page);
                    let run_end = page + run;
                    match span_start {
                        Some(_) if span_end == page => {
                            span_end = run_end;
                        }
                        Some(s) => {
                            let off = s * page_sz;
                            let len = (span_end - s) * page_sz;
                            arm64_clean_inv_dcache_range_no_dsb(unsafe { base.add(off) }, len, line);
                            span_start = Some(page);
                            span_end = run_end;
                        }
                        None => {
                            span_start = Some(page);
                            span_end = run_end;
                        }
                    }
                    if tz + run >= 64 {
                        word = 0;
                    } else {
                        word &= !(((1u64 << run) - 1) << tz);
                    }
                }
            }
            if let Some(s) = span_start {
                let off = s * page_sz;
                let len = (span_end - s) * page_sz;
                arm64_clean_inv_dcache_range_no_dsb(unsafe { base.add(off) }, len, line);
            }
            arm64_dsb_sy();
            true
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for KvmShmMapper {
    fn drop(&mut self) {
        self.unmap();
    }
}

#[cfg(target_os = "linux")]
struct Bar4SliceEntry {
    bar4_offset: u64,
    mapper: Arc<KvmShmMapper>,
}

#[cfg(target_os = "linux")]
struct Bar4MapState {
    bar4_gpa: Option<u64>,
    slices: BTreeMap<u32, Bar4SliceEntry>,
}

/// Dynamic per-slice KVM BAR4 mapper. Registers zero KVM memslots while dormant
/// (0 bytes RAM/bitmap overhead) and maps/unmaps individual GPU shared slices on demand.
#[cfg(target_os = "linux")]
pub struct KvmBar4Mapper {
    vm: Arc<VmFd>,
    host_page_size: usize,
    manual_dirty_clear: bool,
    state: Mutex<Bar4MapState>,
}

#[cfg(target_os = "linux")]
impl ShmRegionMapper for KvmBar4Mapper {
    fn map(&self, gpa: u64) -> Result<(), String> {
        let mut st = self.state.lock().unwrap();
        if st.bar4_gpa == Some(gpa) {
            return Ok(());
        }
        st.bar4_gpa = Some(gpa);
        for entry in st.slices.values() {
            let slice_gpa = gpa
                .checked_add(entry.bar4_offset)
                .ok_or_else(|| "BAR4 slice GPA overflow".to_string())?;
            entry.mapper.map(slice_gpa)?;
        }
        Ok(())
    }

    fn unmap(&self) {
        let mut st = self.state.lock().unwrap();
        st.bar4_gpa = None;
        for entry in st.slices.values() {
            entry.mapper.unmap();
        }
    }
}

#[cfg(target_os = "linux")]
impl Bar4SliceMapper for KvmBar4Mapper {
    fn map_slice(
        &self,
        slice_id: u32,
        bar4_offset: u64,
        backing: Arc<ShmBacking>,
        dma_coherent: bool,
    ) -> Result<Option<Arc<dyn ShmDirtySync>>, String> {
        let allow_dirty_log =
            !dma_coherent && std::env::var_os("KIDO_VMM_NO_DIRTY_LOG").is_none();
        let kvm_slot = 1u32
            .checked_add(slice_id)
            .ok_or_else(|| format!("KVM memslot overflow for slice_id {slice_id}"))?;
        let mapper = Arc::new(KvmShmMapper {
            vm: Arc::clone(&self.vm),
            slot: kvm_slot,
            backing,
            host_page_size: self.host_page_size,
            manual_dirty_clear: self.manual_dirty_clear,
            allow_dirty_log,
            dma_coherent,
            state: Mutex::new(ShmMapState {
                gpa: None,
                dirty_log_enabled: false,
                dirty_bitmap: Vec::new(),
            }),
        });
        let mut st = self.state.lock().unwrap();
        if let Some(base) = st.bar4_gpa {
            let slice_gpa = base
                .checked_add(bar4_offset)
                .ok_or_else(|| "BAR4 slice GPA overflow".to_string())?;
            mapper.map(slice_gpa)?;
        }
        let dirty_sync = if dma_coherent {
            None
        } else {
            Some(Arc::clone(&mapper) as Arc<dyn ShmDirtySync>)
        };
        st.slices.insert(
            slice_id,
            Bar4SliceEntry {
                bar4_offset,
                mapper,
            },
        );
        Ok(dirty_sync)
    }

    fn unmap_slice(&self, slice_id: u32) {
        let removed = {
            let mut st = self.state.lock().unwrap();
            st.slices.remove(&slice_id)
        };
        if let Some(entry) = removed {
            entry.mapper.unmap();
        }
    }

    fn bar4_gpa(&self) -> Option<u64> {
        self.state.lock().unwrap().bar4_gpa
    }
}

#[cfg(target_os = "linux")]
impl Drop for KvmBar4Mapper {
    fn drop(&mut self) {
        let slices = {
            let mut st = self.state.lock().unwrap();
            st.bar4_gpa = None;
            std::mem::take(&mut st.slices)
        };
        for (_, entry) in slices {
            entry.mapper.unmap();
        }
    }
}

#[cfg(target_os = "linux")]
pub struct SnapshotContext {
    pub control_sock: Option<PathBuf>,
    pub ctrl_listener: Option<UnixListener>,
    pub ctrl_stream: Option<UnixStream>,
    pub control_peer_pid: Option<libc::pid_t>,
    pub allow_snapshot: bool,
    pub mem: Arc<GuestMemory>,
    pub parent_ram: Option<(PathBuf, Option<crate::memory::FileIdentity>)>,
    pub ecam: EcamLayout,
    pub net_pause: Arc<crate::net::NetPauseControl>,
    pub disk_sizes: Vec<u64>,
    pub root_blk: Option<Arc<VirtioBlk>>,
    pub spi_mux: Arc<SpiMux>,
    pub pl011: Arc<Pl011>,
    pub pl031: Arc<Pl031>,
    pub pci_bus: Arc<PciBus>,
    pub ready_msg: &'static str,
    pub metal: Option<Arc<VirtioMetal>>,
    pub vsock: Option<Arc<VirtioVsock>>,
}

#[cfg(target_os = "linux")]
struct PauseState {
    paused: bool,
    nisv_active: bool,
    parked: usize,
    capture_epoch: u64,
    captured: usize,
    vcpu_snaps: Vec<Option<Result<VcpuSnapshot, String>>>,
    paused_at: Option<Instant>,
    vcpu0_paused_cntvct: Option<u64>,
    vcpu0_cntfrq: Option<u64>,
    resume_clock_epoch: u64,
    resume_vcpu0_done_epoch: u64,
    resume_cntvct_target: Option<u64>,
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn kvm_max_vcpus(kvm: &Kvm) -> usize {
    let max = unsafe { libc::ioctl(kvm.as_raw_fd(), KVM_CHECK_EXTENSION, KVM_CAP_MAX_VCPUS) };
    let probed = if max > 0 {
        max as usize
    } else {
        let nr = unsafe { libc::ioctl(kvm.as_raw_fd(), KVM_CHECK_EXTENSION, KVM_CAP_NR_VCPUS) };
        if nr > 0 {
            nr as usize
        } else {
            GICR_MAX_HIGH_CPUS
        }
    };
    probed.clamp(1, GICR_MAX_HIGH_CPUS)
}

/// Probes the maximum vCPU count supported by host ARM64 KVM (`KVM_CAP_MAX_VCPUS`,
/// falling back to `KVM_CAP_NR_VCPUS`), clamped by the GICv3 redistributor window.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub fn max_vcpus() -> usize {
    match Kvm::new() {
        Ok(kvm) => kvm_max_vcpus(&kvm),
        Err(_) => GICR_MAX_HIGH_CPUS,
    }
}

/// Probes the maximum IPA bit width supported by host ARM64 KVM (`<= 48`), falling back to 40.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub fn max_ipa_bits() -> u32 {
    if let Ok(kvm) = Kvm::new() {
        let host_ipa = kvm.get_host_ipa_limit();
        if host_ipa > 0 {
            return (host_ipa as u32).min(48);
        }
    }
    40
}

#[cfg(target_os = "linux")]
struct GuestDirtyTrackState {
    enabled: bool,
    slot_bitmaps: Vec<Vec<u64>>,
    vsock: Option<Arc<VirtioVsock>>,
}

/// Manages KVM guest RAM dirty-page logging (`KVM_MEM_LOG_DIRTY_PAGES`,
/// `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` + `KVM_GET_DIRTY_LOG` + `KVM_CLEAR_DIRTY_LOG`)
/// merged atomically with `GuestMemory`'s lock-free `DmaDirtyTracker`.
#[cfg(target_os = "linux")]
pub struct KvmGuestDirtyTracker {
    vm: Arc<VmFd>,
    mem: Arc<GuestMemory>,
    host_page_size: usize,
    manual_dirty_clear: bool,
    state: Mutex<GuestDirtyTrackState>,
}

#[cfg(target_os = "linux")]
impl KvmGuestDirtyTracker {
    pub fn new(vm: Arc<VmFd>, mem: Arc<GuestMemory>, manual_dirty_clear: bool) -> Self {
        Self {
            vm,
            mem,
            host_page_size: host_page_size(),
            manual_dirty_clear,
            state: Mutex::new(GuestDirtyTrackState {
                enabled: false,
                slot_bitmaps: Vec::new(),
                vsock: None,
            }),
        }
    }

    pub fn attach_vsock(&self, vsock: Option<Arc<VirtioVsock>>) {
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

    /// Enables KVM dirty-page logging on all guest RAM memslots and activates
    /// `GuestMemory`'s host-side `DmaDirtyTracker`. Returns `true` when
    /// `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` incremental clearing is active.
    pub fn enable_dirty_tracking(&self) -> Result<bool, String> {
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

    /// Harvests and clears KVM dirty logs (using `KVM_CLEAR_DIRTY_LOG` when
    /// `KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2` is enabled, or automatic clear via
    /// `KVM_GET_DIRTY_LOG` fallback) and atomically merges `DmaDirtyTracker::swap_dirty_pages()`.
    /// Must be called strictly BEFORE reading guest RAM pages for a pre-copy round.
    pub fn harvest_dirty_bitmap(&self) -> Result<Vec<u64>, String> {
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

        // Swap host DMA dirty bits strictly before returning so concurrent host writes
        // during the upcoming RAM read set fresh bits for the next round.
        let dma_dirty = self.mem.swap_dma_dirty_pages();
        merge_dirty_bitmaps(&mut merged, &dma_dirty);
        if let Some(ref vsock) = st.vsock {
            vsock.harvest_dirty_into_ram_bitmap(&self.mem, self.host_page_size, &mut merged);
        }
        Ok(merged)
    }

    /// Disables KVM dirty-page logging on all guest RAM memslots and turns off
    /// `DmaDirtyTracker` and `vhost-vsock` dirty logging. Safe to call when already disabled.
    pub fn disable_dirty_tracking(&self) -> Result<(), String> {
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

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub struct KvmVm {
    vcpus: Vec<VcpuFd>,
    gic: DeviceFd,
    gic_version: GicVersion,
    gicr_base: u64,
    gicr_size: u64,
    vm: Arc<VmFd>,
    _kvm: Kvm,
    _mem: Option<Arc<GuestMemory>>,
    mpidrs: Vec<u64>,
    midr_el1: u64,
    id_aa64mmfr0_el1: u64,
    ipa_bits: u32,
    manual_dirty_clear: bool,
    dirty_tracker: Option<Arc<KvmGuestDirtyTracker>>,
}

#[cfg(target_os = "linux")]
impl KvmVm {
    pub fn create(mem: Arc<GuestMemory>, num_cpus: usize) -> Result<Self, String> {
        Self::create_inner(Some(mem), num_cpus, true, None, None)
    }

    pub fn create_for_restore(
        mem: Arc<GuestMemory>,
        num_cpus: usize,
        expected_gic: GicVersion,
        expected_ipa_bits: u32,
    ) -> Result<Self, String> {
        Self::create_inner(
            Some(mem),
            num_cpus,
            false,
            Some(expected_gic),
            Some(expected_ipa_bits),
        )
    }

    /// Creates a tenant-agnostic empty KVM VM shell (only `/dev/kvm`, empty `KVM_CREATE_VM`,
    /// empty vCPUs, and empty initialized GICv3/v2, with NO guest RAM memslot attached yet).
    /// Used by `kido-vmm --slot-wait` for one-shot Mode B pre-warmed slot pooling.
    pub fn create_empty_slot(num_cpus: usize) -> Result<Self, String> {
        Self::create_inner(None, num_cpus, false, None, None)
    }

    /// Attaches mapped `GuestMemory` to slot 0 of an empty pre-warmed KVM VM.
    pub fn attach_memory(&mut self, mem: Arc<GuestMemory>) -> Result<(), String> {
        if self._mem.is_some() {
            return Err("KVM slot 0 guest RAM is already attached".to_string());
        }
        let max_ipa = 1u64.checked_shl(self.ipa_bits).unwrap_or(u64::MAX);
        if mem.end() > max_ipa {
            return Err(format!(
                "guest RAM end {:#x} exceeds KVM IPA limit {max_ipa:#x} ({}-bit)",
                mem.end(),
                self.ipa_bits
            ));
        }
        let mem_region = kvm_userspace_memory_region {
            slot: 0,
            flags: 0,
            guest_phys_addr: mem.base(),
            memory_size: mem.len() as u64,
            userspace_addr: mem.host_ptr() as u64,
        };
        unsafe {
            self.vm
                .set_user_memory_region(mem_region)
                .map_err(|e| format!("KVM_SET_USER_MEMORY_REGION: {e}"))?;
        }
        self.dirty_tracker = Some(Arc::new(KvmGuestDirtyTracker::new(
            Arc::clone(&self.vm),
            Arc::clone(&mem),
            self.manual_dirty_clear,
        )));
        self._mem = Some(mem);
        Ok(())
    }

    #[allow(dead_code)]
    pub fn enable_dirty_tracking(&self) -> Result<bool, String> {
        let tracker = self
            .dirty_tracker
            .as_ref()
            .ok_or_else(|| "KVM guest RAM is not attached".to_string())?;
        tracker.enable_dirty_tracking()
    }

    #[allow(dead_code)]
    pub fn harvest_dirty_bitmap(&self) -> Result<Vec<u64>, String> {
        let tracker = self
            .dirty_tracker
            .as_ref()
            .ok_or_else(|| "KVM guest RAM is not attached".to_string())?;
        tracker.harvest_dirty_bitmap()
    }

    #[allow(dead_code)]
    pub fn disable_dirty_tracking(&self) -> Result<(), String> {
        let tracker = self
            .dirty_tracker
            .as_ref()
            .ok_or_else(|| "KVM guest RAM is not attached".to_string())?;
        tracker.disable_dirty_tracking()
    }

    /// Batch-populates KVM second-level page table mappings for a bounded prefix
    /// (`<= max_bytes`) of working-set hot extents via `KVM_PRE_FAULT_MEMORY`
    /// (Linux 6.12+ ARM64). Gracefully returns 0 on kernels without support.
    pub fn prefault_hotset_bounded(&self, hotset: &HotSet, max_bytes: usize) -> usize {
        if hotset.extents.is_empty() || max_bytes == 0 {
            return 0;
        }
        let Some(ref mem) = self._mem else {
            return 0;
        };
        let Some(vcpu0) = self.vcpus.first() else {
            return 0;
        };
        let cap = unsafe {
            libc::ioctl(
                self.vm.as_raw_fd(),
                KVM_CHECK_EXTENSION,
                KVM_CAP_PRE_FAULT_MEMORY,
            )
        };
        if cap <= 0 {
            return 0;
        }
        let (sync_extents, _tail) =
            clamp_hot_extents(&hotset.extents, max_bytes, mem.len(), host_page_size());
        let mut prefaulted_extents = 0usize;
        for ext in &sync_extents {
            let Some(gpa) = mem.base().checked_add(ext.offset) else {
                continue;
            };
            let Some(end) = gpa.checked_add(ext.len) else {
                continue;
            };
            if end > mem.end() {
                continue;
            }
            let mut req = KvmPreFaultMemory {
                gpa,
                size: ext.len,
                flags: 0,
                padding: [0u64; 5],
            };
            while req.size > 0 {
                let rc = unsafe { libc::ioctl(vcpu0.as_raw_fd(), KVM_PRE_FAULT_MEMORY, &mut req) };
                if rc == 0 {
                    continue;
                }
                let err = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EINVAL);
                if err == libc::EINTR || err == libc::EAGAIN {
                    continue;
                }
                if matches!(err, libc::ENOSYS | libc::ENOTTY | libc::EOPNOTSUPP | libc::EINVAL) {
                    return prefaulted_extents;
                }
                break;
            }
            if req.size == 0 {
                prefaulted_extents += 1;
            }
        }
        prefaulted_extents
    }

    fn create_inner(
        mem: Option<Arc<GuestMemory>>,
        num_cpus: usize,
        power_off_secondaries: bool,
        expected_gic: Option<GicVersion>,
        expected_ipa_bits: Option<u32>,
    ) -> Result<Self, String> {
        let kvm = Kvm::new().map_err(|e| format!("open /dev/kvm: {e}"))?;
        let api = kvm.get_api_version();
        if api != KVM_API_VERSION {
            return Err(format!(
                "unsupported KVM API version {api} (expected {KVM_API_VERSION})"
            ));
        }
        let hw_max = kvm_max_vcpus(&kvm);
        if num_cpus == 0 || num_cpus > hw_max {
            return Err(format!(
                "invalid vCPU count {num_cpus} (host KVM supports 1..={hw_max})"
            ));
        }

        let host_ipa = kvm.get_host_ipa_limit();
        let (vm, ipa_bits) = if host_ipa > 0 {
            let max_supported = (host_ipa as u32).min(48);
            let target_ipa = match expected_ipa_bits {
                Some(want) if want > 0 => {
                    if want > max_supported {
                        return Err(format!(
                            "snapshot requires {want}-bit KVM IPA, host supports at most {max_supported}-bit"
                        ));
                    }
                    want
                }
                _ => max_supported,
            };
            match kvm.create_vm_with_ipa_size(target_ipa) {
                Ok(vm) => (vm, target_ipa),
                Err(_) if expected_ipa_bits.is_none() && target_ipa > 40 => {
                    let vm = kvm
                        .create_vm_with_ipa_size(40)
                        .map_err(|e| format!("KVM_CREATE_VM (ipa=40): {e}"))?;
                    (vm, 40)
                }
                Err(e) => return Err(format!("KVM_CREATE_VM (ipa={target_ipa}): {e}")),
            }
        } else {
            let vm = kvm
                .create_vm()
                .map_err(|e| format!("KVM_CREATE_VM: {e}"))?;
            (vm, 40u32)
        };
        let max_ipa = 1u64.checked_shl(ipa_bits).unwrap_or(u64::MAX);
        if let Some(ref m) = mem {
            if m.end() > max_ipa {
                return Err(format!(
                    "guest RAM end {:#x} exceeds KVM IPA limit {max_ipa:#x} ({ipa_bits}-bit)",
                    m.end()
                ));
            }
        }
        let vm = Arc::new(vm);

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

        // Route ARM64 ISV=0 (NISV) MMIO data aborts (e.g. -O2 post-index GIC stores) to userspace.
        let nisv_cap = unsafe {
            libc::ioctl(
                vm.as_raw_fd(),
                KVM_CHECK_EXTENSION,
                KVM_CAP_ARM_NISV_TO_USER,
            )
        };
        if nisv_cap > 0 {
            let enable = KvmEnableCap {
                cap: KVM_CAP_ARM_NISV_TO_USER as u32,
                flags: 0,
                args: [0; 4],
                pad: [0u8; 64],
            };
            let _ = unsafe { libc::ioctl(vm.as_raw_fd(), KVM_ENABLE_CAP, &enable) };
        }

        if let Some(ref m) = mem {
            let mem_region = kvm_userspace_memory_region {
                slot: 0,
                flags: 0,
                guest_phys_addr: m.base(),
                memory_size: m.len() as u64,
                userspace_addr: m.host_ptr() as u64,
            };
            unsafe {
                vm.set_user_memory_region(mem_region)
                    .map_err(|e| format!("KVM_SET_USER_MEMORY_REGION: {e}"))?;
            }
        }

        let mut preferred = kvm_vcpu_init::default();
        vm.get_preferred_target(&mut preferred)
            .map_err(|e| format!("KVM_ARM_PREFERRED_TARGET: {e}"))?;

        let mut vcpus = Vec::with_capacity(num_cpus);
        let mut mpidrs = Vec::with_capacity(num_cpus);
        let mut midr_el1 = 0u64;
        let mut id_aa64mmfr0_el1 = 0u64;

        for idx in 0..num_cpus {
            let vcpu = vm
                .create_vcpu(idx as u64)
                .map_err(|e| format!("KVM_CREATE_VCPU({idx}): {e}"))?;
            let mut kvi = preferred;
            kvi.features[0] |= 1 << KVM_ARM_VCPU_PSCI_0_2;
            if power_off_secondaries && idx > 0 {
                kvi.features[0] |= 1 << KVM_ARM_VCPU_POWER_OFF;
            }
            vcpu.vcpu_init(&kvi)
                .map_err(|e| format!("KVM_ARM_VCPU_INIT({idx}): {e}"))?;

            let mpidr = get_reg_u64(&vcpu, SYSREG_MPIDR_EL1)
                .map_err(|e| format!("read vcpu{idx} MPIDR_EL1: {e}"))?;
            mpidrs.push(mpidr);

            if idx == 0 {
                midr_el1 = get_reg_u64(&vcpu, SYSREG_MIDR_EL1)
                    .map_err(|e| format!("read vcpu0 MIDR_EL1: {e}"))?;
                id_aa64mmfr0_el1 = get_reg_u64(&vcpu, SYSREG_ID_AA64MMFR0_EL1)
                    .map_err(|e| format!("read vcpu0 ID_AA64MMFR0_EL1: {e}"))?;
            }
            vcpus.push(vcpu);
        }

        let (gicr_base, gicr_size) = kvm_gicr_layout(num_cpus);
        let (gic, gic_version) = Self::init_vgic(&vm, num_cpus, gicr_base)?;
        if let Some(want) = expected_gic {
            if gic_version != want {
                return Err(format!(
                    "snapshot requires {want:?}, but host KVM created {gic_version:?}"
                ));
            }
        }

        let dirty_tracker = mem.as_ref().map(|m| {
            Arc::new(KvmGuestDirtyTracker::new(
                Arc::clone(&vm),
                Arc::clone(m),
                manual_dirty_clear,
            ))
        });

        Ok(Self {
            vcpus,
            gic,
            gic_version,
            gicr_base,
            gicr_size,
            vm,
            _kvm: kvm,
            _mem: mem,
            mpidrs,
            midr_el1,
            id_aa64mmfr0_el1,
            ipa_bits,
            manual_dirty_clear,
            dirty_tracker,
        })
    }

    fn init_vgic(vm: &VmFd, num_cpus: usize, gicr_base: u64) -> Result<(DeviceFd, GicVersion), String> {
        let mut dev_v3 = kvm_create_device {
            type_: kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_V3,
            fd: 0,
            flags: 0,
        };
        match vm.create_device(&mut dev_v3) {
            Ok(gic) => {
                Self::configure_vgic_v3(&gic, gicr_base)?;
                Ok((gic, GicVersion::V3))
            }
            Err(e)
                if matches!(
                    e.errno(),
                    libc::ENODEV | libc::ENXIO | libc::EOPNOTSUPP
                ) =>
            {
                if num_cpus > 8 {
                    return Err(format!(
                        "GICv2 host supports at most 8 vCPUs (requested {num_cpus})"
                    ));
                }
                let mut dev_v2 = kvm_create_device {
                    type_: kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_V2,
                    fd: 0,
                    flags: 0,
                };
                let gic = vm
                    .create_device(&mut dev_v2)
                    .map_err(|e2| format!("KVM_CREATE_DEVICE(VGIC_V2): {e2}"))?;
                Self::configure_vgic_v2(&gic)?;
                Ok((gic, GicVersion::V2))
            }
            Err(e) => Err(format!("KVM_CREATE_DEVICE(VGIC_V3): {e}")),
        }
    }

    fn configure_vgic_v3(gic: &DeviceFd, redist_addr: u64) -> Result<(), String> {
        let nr_irqs = VGIC_NR_IRQS;
        gic.set_device_attr(&kvm_device_attr {
            flags: 0,
            group: KVM_DEV_ARM_VGIC_GRP_NR_IRQS,
            attr: 0,
            addr: (&nr_irqs as *const u32) as u64,
        })
        .map_err(|e| format!("VGIC_V3 NR_IRQS={nr_irqs}: {e}"))?;

        let dist_addr = GICD_BASE;
        gic.set_device_attr(&kvm_device_attr {
            flags: 0,
            group: KVM_DEV_ARM_VGIC_GRP_ADDR,
            attr: KVM_VGIC_V3_ADDR_TYPE_DIST as u64,
            addr: (&dist_addr as *const u64) as u64,
        })
        .map_err(|e| format!("VGIC_V3 DIST={dist_addr:#x}: {e}"))?;

        gic.set_device_attr(&kvm_device_attr {
            flags: 0,
            group: KVM_DEV_ARM_VGIC_GRP_ADDR,
            attr: KVM_VGIC_V3_ADDR_TYPE_REDIST as u64,
            addr: (&redist_addr as *const u64) as u64,
        })
        .map_err(|e| format!("VGIC_V3 REDIST={redist_addr:#x}: {e}"))?;

        gic.set_device_attr(&kvm_device_attr {
            flags: 0,
            group: KVM_DEV_ARM_VGIC_GRP_CTRL,
            attr: KVM_DEV_ARM_VGIC_CTRL_INIT as u64,
            addr: 0,
        })
        .map_err(|e| format!("VGIC_V3 CTRL_INIT: {e}"))?;

        Ok(())
    }

    fn configure_vgic_v2(gic: &DeviceFd) -> Result<(), String> {
        let nr_irqs = VGIC_NR_IRQS;
        gic.set_device_attr(&kvm_device_attr {
            flags: 0,
            group: KVM_DEV_ARM_VGIC_GRP_NR_IRQS,
            attr: 0,
            addr: (&nr_irqs as *const u32) as u64,
        })
        .map_err(|e| format!("VGIC_V2 NR_IRQS={nr_irqs}: {e}"))?;

        let dist_addr = GICD_BASE;
        gic.set_device_attr(&kvm_device_attr {
            flags: 0,
            group: KVM_DEV_ARM_VGIC_GRP_ADDR,
            attr: KVM_VGIC_V2_ADDR_TYPE_DIST as u64,
            addr: (&dist_addr as *const u64) as u64,
        })
        .map_err(|e| format!("VGIC_V2 DIST={dist_addr:#x}: {e}"))?;

        let cpu_addr = GICC_BASE;
        gic.set_device_attr(&kvm_device_attr {
            flags: 0,
            group: KVM_DEV_ARM_VGIC_GRP_ADDR,
            attr: KVM_VGIC_V2_ADDR_TYPE_CPU as u64,
            addr: (&cpu_addr as *const u64) as u64,
        })
        .map_err(|e| format!("VGIC_V2 CPU={cpu_addr:#x}: {e}"))?;

        gic.set_device_attr(&kvm_device_attr {
            flags: 0,
            group: KVM_DEV_ARM_VGIC_GRP_CTRL,
            attr: KVM_DEV_ARM_VGIC_CTRL_INIT as u64,
            addr: 0,
        })
        .map_err(|e| format!("VGIC_V2 CTRL_INIT: {e}"))?;

        Ok(())
    }

    pub fn gic_version(&self) -> GicVersion {
        self.gic_version
    }

    pub fn spi_backend(&self) -> Arc<dyn SpiBackend> {
        Arc::new(KvmSpiBackend {
            vm: Arc::clone(&self.vm),
        })
    }

    #[allow(dead_code)]
    pub fn shm_mapper(
        &self,
        slot: u32,
        backing: Arc<ShmBacking>,
        dma_coherent: bool,
    ) -> Arc<KvmShmMapper> {
        let host_page_size = current_host_page_size() as usize;
        let allow_dirty_log =
            !dma_coherent && std::env::var_os("KIDO_VMM_NO_DIRTY_LOG").is_none();
        Arc::new(KvmShmMapper {
            vm: Arc::clone(&self.vm),
            slot,
            backing,
            host_page_size,
            manual_dirty_clear: self.manual_dirty_clear,
            allow_dirty_log,
            dma_coherent,
            state: Mutex::new(ShmMapState {
                gpa: None,
                dirty_log_enabled: false,
                dirty_bitmap: Vec::new(),
            }),
        })
    }

    pub fn bar4_mapper(&self) -> Arc<KvmBar4Mapper> {
        let host_page_size = current_host_page_size() as usize;
        Arc::new(KvmBar4Mapper {
            vm: Arc::clone(&self.vm),
            host_page_size,
            manual_dirty_clear: self.manual_dirty_clear,
            state: Mutex::new(Bar4MapState {
                bar4_gpa: None,
                slices: BTreeMap::new(),
            }),
        })
    }

    pub fn mpidrs(&self) -> &[u64] {
        &self.mpidrs
    }

    pub fn id_aa64mmfr0_el1(&self) -> u64 {
        self.id_aa64mmfr0_el1
    }

    pub fn ipa_bits(&self) -> u32 {
        self.ipa_bits
    }

    pub fn gicr_base(&self) -> u64 {
        self.gicr_base
    }

    pub fn gicr_size(&self) -> u64 {
        self.gicr_size
    }

    pub fn configure_vcpu0_boot(&self, kernel_gpa: u64) -> Result<(), String> {
        let vcpu0 = self
            .vcpus
            .first()
            .ok_or_else(|| "no vcpu0 available".to_string())?;
        set_reg_u64(vcpu0, REG_PSTATE, PSTATE_EL1H_MASKED)
            .map_err(|e| format!("set vcpu0 PSTATE: {e}"))?;
        set_reg_u64(vcpu0, REG_PC, kernel_gpa).map_err(|e| format!("set vcpu0 PC: {e}"))?;
        set_reg_u64(vcpu0, REG_X0, FDT_GPA).map_err(|e| format!("set vcpu0 x0: {e}"))?;
        set_reg_u64(vcpu0, REG_X1, 0).map_err(|e| format!("set vcpu0 x1: {e}"))?;
        set_reg_u64(vcpu0, REG_X2, 0).map_err(|e| format!("set vcpu0 x2: {e}"))?;
        set_reg_u64(vcpu0, REG_X3, 0).map_err(|e| format!("set vcpu0 x3: {e}"))?;
        Ok(())
    }

    pub fn restore_state(&self, snap: &VmSnapshot) -> Result<(), String> {
        if snap.meta.arch_id != ARCH_AARCH64 {
            return Err(format!(
                "snapshot arch_id {} is not Linux KVM ARM64 ({ARCH_AARCH64})",
                snap.meta.arch_id
            ));
        }
        if snap.vcpus.len() != self.vcpus.len() {
            return Err(format!(
                "snapshot has {} vCPUs, VM has {}",
                snap.vcpus.len(),
                self.vcpus.len()
            ));
        }
        if snap.vgic.gic_version != self.gic_version {
            return Err(format!(
                "snapshot GIC {:?} does not match host {:?}",
                snap.vgic.gic_version, self.gic_version
            ));
        }
        let seed = read_urandom_seed()?;
        let jitter = u64::from_le_bytes(seed[0..8].try_into().unwrap());
        let vcpu0_snap = snap.vcpus.first();
        let vcpu0_timer_cnt = vcpu0_snap
            .and_then(|v| v.regs.iter().find(|r| r.id == REG_TIMER_CNTVCT_EL0))
            .and_then(|r| <[u8; 8]>::try_from(r.data.as_slice()).ok())
            .map(u64::from_le_bytes)
            .map(|saved| compute_fork_cntvct(saved, jitter));

        let snap_midr = vcpu0_snap
            .and_then(|v| v.regs.iter().find(|r| r.id == SYSREG_MIDR_EL1))
            .and_then(|r| <[u8; 8]>::try_from(r.data.as_slice()).ok())
            .map(u64::from_le_bytes);
        let snap_mmfr0 = vcpu0_snap
            .and_then(|v| v.regs.iter().find(|r| r.id == SYSREG_ID_AA64MMFR0_EL1))
            .and_then(|r| <[u8; 8]>::try_from(r.data.as_slice()).ok())
            .map(u64::from_le_bytes);
        let same_host_cpu =
            snap_midr == Some(self.midr_el1) && snap_mmfr0 == Some(self.id_aa64mmfr0_el1);
        let vcpu0_regs = vcpu0_snap.map(|v| v.regs.as_slice());

        for (idx, (vcpu, v_snap)) in self.vcpus.iter().zip(snap.vcpus.iter()).enumerate() {
            restore_vcpu_state(
                vcpu,
                v_snap,
                idx,
                self.mpidrs[idx],
                same_host_cpu,
                if idx > 0 { vcpu0_regs } else { None },
                vcpu0_timer_cnt,
            )?;
        }
        restore_vgic_state(&self.gic, self.gic_version, &self.mpidrs, &snap.vgic)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run<FP, FR>(
        self,
        mmio: Arc<MmioBus>,
        pin_cpus: &[usize],
        sig_fd: &OwnedFd,
        snap_ctx: SnapshotContext,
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
        let gic = Arc::new(self.gic);
        let gic_version = self.gic_version;
        let mpidrs: Arc<[u64]> = Arc::from(self.mpidrs);
        let ipa_bits = self.ipa_bits;
        let dirty_tracker = self.dirty_tracker.unwrap_or_else(|| {
            Arc::new(KvmGuestDirtyTracker::new(
                Arc::clone(&self.vm),
                Arc::clone(&snap_ctx.mem),
                self.manual_dirty_clear,
            ))
        });
        dirty_tracker.attach_vsock(snap_ctx.vsock.clone());
        let shutdown = Arc::new(AtomicBool::new(false));
        let paused = Arc::new(AtomicBool::new(false));
        let pause_sync = Arc::new((
            Mutex::new(PauseState {
                paused: false,
                nisv_active: false,
                parked: 0,
                capture_epoch: 0,
                captured: 0,
                vcpu_snaps: (0..num_vcpus).map(|_| None).collect(),
                paused_at: None,
                vcpu0_paused_cntvct: None,
                vcpu0_cntfrq: None,
                resume_clock_epoch: 0,
                resume_vcpu0_done_epoch: 0,
                resume_cntvct_target: None,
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
            let t_mmio = Arc::clone(&mmio);
            let t_mem = Arc::clone(&snap_ctx.mem);
            let t_gic = Arc::clone(&gic);
            let t_mpidrs = Arc::clone(&mpidrs);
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
                                st.vcpu0_paused_cntvct =
                                    get_reg_u64(&vcpu, REG_TIMER_CNTVCT_EL0).ok();
                                if st.vcpu0_cntfrq.is_none() {
                                    st.vcpu0_cntfrq =
                                        get_reg_u64(&vcpu, REG_TIMER_CNTFRQ_EL0).ok();
                                }
                            }
                            st.parked += 1;
                            cv.notify_all();
                            while st.paused && !t_shutdown.load(Ordering::Acquire) {
                                if st.capture_epoch != last_capture_epoch {
                                    last_capture_epoch = st.capture_epoch;
                                    drop(st);
                                    let cap = capture_vcpu_state(&vcpu);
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
                                    let target_cntvct = st.resume_cntvct_target;
                                    drop(st);
                                    if let Some(cnt) = target_cntvct {
                                        let _ = set_one_reg_retry(
                                            &vcpu,
                                            REG_TIMER_CNTVCT_EL0,
                                            &cnt.to_le_bytes(),
                                        );
                                    }
                                    st = mu.lock().unwrap();
                                    st.resume_vcpu0_done_epoch = target_resume_epoch;
                                    cv.notify_all();
                                } else {
                                    while st.resume_vcpu0_done_epoch < target_resume_epoch
                                        && !t_shutdown.load(Ordering::Acquire)
                                    {
                                        st = cv.wait(st).unwrap();
                                    }
                                }
                            }
                            st.parked = st.parked.saturating_sub(1);
                            cv.notify_all();
                            drop(st);
                            drain_pending_kick_sig();
                            continue;
                        }

                        match vcpu.run() {
                            Ok(VcpuExit::MmioRead(addr, data)) => {
                                t_mmio.read(addr, data);
                            }
                            Ok(VcpuExit::MmioWrite(addr, data)) => {
                                t_mmio.write(addr, data);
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
                            Ok(VcpuExit::Shutdown) | Ok(VcpuExit::Hlt) => {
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
                            Ok(VcpuExit::Unsupported(KVM_EXIT_ARM_NISV)) => {
                                let ctx = NisvRuntimeCtx {
                                    cpu_idx,
                                    my_tid,
                                    gic: &t_gic,
                                    gic_version,
                                    mpidrs: &t_mpidrs,
                                    mem: &t_mem,
                                    mmio: &t_mmio,
                                    shutdown: &t_shutdown,
                                    paused: &t_paused,
                                    pause_sync: &t_pause_sync,
                                    tids: &t_tids,
                                    alive: &t_alive,
                                    last_capture_epoch: &mut last_capture_epoch,
                                };
                                if let Err(msg) = handle_arm_nisv_exit(&mut vcpu, ctx) {
                                    let mut slot = t_first_err.lock().unwrap();
                                    if slot.is_none() {
                                        *slot = Some(format!("vcpu{cpu_idx} ARM NISV: {msg}"));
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

        // All vCPU threads and network/control sockets are live: wake parent immediately.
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
            while st.nisv_active && !shutdown.load(Ordering::Acquire) {
                let (g, _) = cv.wait_timeout(st, Duration::from_millis(5)).unwrap();
                st = g;
            }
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
                        if let Some(saved_cntvct) = st.vcpu0_paused_cntvct.take() {
                            let cntfrq_hz = st.vcpu0_cntfrq.filter(|&f| f > 0).unwrap_or(24_000_000);
                            let target_cntvct = compute_resumed_cntvct(
                                saved_cntvct,
                                elapsed_ns,
                                cntfrq_hz,
                                MAX_RESUME_CLOCK_ADVANCE_NS,
                            );
                            st.resume_cntvct_target = Some(target_cntvct);
                            st.resume_clock_epoch = st.resume_clock_epoch.wrapping_add(1).max(1);
                        }
                    } else {
                        st.vcpu0_paused_cntvct = None;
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
            let (dir_str, explicit_parent) = crate::parse_snapshot_cmd(cmd_arg)?;
            let dir = validate_snapshot_dir(dir_str)?;
            if let Some(ref metal) = snap_ctx.metal {
                metal.drain_prewarmed_pool();
                metal.quiesce_for_snapshot()?;
            }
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

            let vgic_snap = capture_vgic_state(&gic, gic_version, &mpidrs)?;
            let pci_snap = snap_ctx.pci_bus.snapshot()?;
            let devices = DevicesSnapshot {
                spi_sources: snap_ctx.spi_mux.snapshot(),
                pl011: snap_ctx.pl011.snapshot(),
                pl031: snap_ctx.pl031.snapshot(),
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

            if let Some(ref metal) = snap_ctx.metal {
                if let Err(e) = metal.checkpoint_to_dir(&dir) {
                    let _ = std::fs::remove_file(&ram_path);
                    let _ = std::fs::remove_file(&hotset_path);
                    return Err(format!("checkpoint live GPU state: {e}"));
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
                            let _ = std::fs::remove_file(dir.join(crate::virtio::metal::KMST_FILE_NAME));
                            let _ = std::fs::remove_file(dir.join(crate::virtio::metal::KMST_BAR4_FILE_NAME));
                            return Err(format!("commit KIDOCOW3 root disk snapshot: {e}"));
                        }
                    }
                } else if blk.is_ephemeral() {
                    let cow_dst = dir.join("disk.cow");
                    if let Err(e) = blk.promote_to_cow2(&cow_dst) {
                        let _ = std::fs::remove_file(&ram_path);
                        let _ = std::fs::remove_file(&hotset_path);
                        let _ = std::fs::remove_file(dir.join(crate::virtio::metal::KMST_FILE_NAME));
                        let _ = std::fs::remove_file(dir.join(crate::virtio::metal::KMST_BAR4_FILE_NAME));
                        return Err(format!("promote ephemeral root disk: {e}"));
                    }
                }
            }

            let vm_snap = VmSnapshot {
                meta: SnapshotMeta {
                    arch_id: ARCH_AARCH64,
                    gic_version,
                    host_page_size: current_host_page_size(),
                    ipa_bits,
                    ecam_base: snap_ctx.ecam.base,
                    ecam_size: snap_ctx.ecam.size,
                    ram_base: snap_ctx.mem.base(),
                    ram_size: snap_ctx.mem.len() as u64,
                    ram_nonzero_pages: nonzero_pages,
                    num_cpus: num_vcpus as u32,
                    guest_mac: snap_ctx.net_pause.guest_mac(),
                    disk_sizes: snap_ctx.disk_sizes.clone(),
                },
                vcpus: vcpu_snaps,
                vgic: vgic_snap,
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
                let _ = std::fs::remove_file(dir.join(crate::virtio::metal::KMST_FILE_NAME));
                let _ = std::fs::remove_file(dir.join(crate::virtio::metal::KMST_BAR4_FILE_NAME));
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
                // Clear dirty logs BEFORE reading round-0 full sparse RAM so concurrent
                // guest/DMA writes during this stream are captured in round 1.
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
            if let Some(ref metal) = snap_ctx.metal {
                metal.drain_prewarmed_pool();
                metal.quiesce_for_snapshot()?;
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

            let vgic_snap = capture_vgic_state(&gic, gic_version, &mpidrs)?;
            let pci_snap = snap_ctx.pci_bus.snapshot()?;
            let devices = DevicesSnapshot {
                spi_sources: snap_ctx.spi_mux.snapshot(),
                pl011: snap_ctx.pl011.snapshot(),
                pl031: snap_ctx.pl031.snapshot(),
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

            let vm_snap = VmSnapshot {
                meta: SnapshotMeta {
                    arch_id: ARCH_AARCH64,
                    gic_version,
                    host_page_size: current_host_page_size(),
                    ipa_bits,
                    ecam_base: snap_ctx.ecam.base,
                    ecam_size: snap_ctx.ecam.size,
                    ram_base: snap_ctx.mem.base(),
                    ram_size: snap_ctx.mem.len() as u64,
                    ram_nonzero_pages: final_stats.data_pages,
                    num_cpus: num_vcpus as u32,
                    guest_mac: snap_ctx.net_pause.guest_mac(),
                    disk_sizes: snap_ctx.disk_sizes.clone(),
                },
                vcpus: vcpu_snaps,
                vgic: vgic_snap,
                devices,
            };
            // State is embedded in migration.kmig with state_sha256 (extracted by apply-ram
            // --state-out); do not emit a redundant loose state.bin file in the bundle directory.
            let state_blob = vm_snap.encode()?;

            let irqchip = match gic_version {
                GicVersion::V3 => IrqchipKind::GicV3,
                GicVersion::V2 => IrqchipKind::GicV2,
            };
            let host = probe_local_host_profile(irqchip, ipa_bits, 0, false);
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
                if let Some(ref metal) = snap_ctx.metal {
                    metal.drain_prewarmed_pool();
                    metal.quiesce_for_snapshot()?;
                }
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
                let vgic_snap = capture_vgic_state(&gic, gic_version, &mpidrs)?;
                let pci_snap = snap_ctx.pci_bus.snapshot()?;
                let devices = DevicesSnapshot {
                    spi_sources: snap_ctx.spi_mux.snapshot(),
                    pl011: snap_ctx.pl011.snapshot(),
                    pl031: snap_ctx.pl031.snapshot(),
                    pci: pci_snap,
                    domain_ip_cache: snap_ctx.net_pause.domain_ip_cache_snapshot(),
                };
                let vm_snap = VmSnapshot {
                    meta: SnapshotMeta {
                        arch_id: ARCH_AARCH64,
                        gic_version,
                        host_page_size: current_host_page_size(),
                        ipa_bits,
                        ecam_base: snap_ctx.ecam.base,
                        ecam_size: snap_ctx.ecam.size,
                        ram_base: snap_ctx.mem.base(),
                        ram_size: snap_ctx.mem.len() as u64,
                        ram_nonzero_pages: dirty_pages,
                        num_cpus: num_vcpus as u32,
                        guest_mac: snap_ctx.net_pause.guest_mac(),
                        disk_sizes: snap_ctx.disk_sizes.clone(),
                    },
                    vcpus: vcpu_snaps,
                    vgic: vgic_snap,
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
                let handlers = ControlHandlers {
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
                    metal: snap_ctx.metal.as_ref(),
                };
                if let Some(ref mut ch) = ctrl_channel {
                    let (lines, mut eof) = ch.drain_lines();
                    for item in lines {
                        let (reply, timeout) = dispatch_control_fd_line(
                            item,
                            &mut is_paused,
                            &mut vm_clock,
                            &handlers,
                        );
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

#[cfg(target_os = "linux")]
pub(crate) fn bind_control_socket(path: &Path) -> Result<UnixListener, String> {
    crate::net::bind_private_unix_socket(path, "control socket")
}

#[cfg(target_os = "linux")]
const MAX_CONCURRENT_GPU_CTRL: usize = 4;
#[cfg(target_os = "linux")]
static ACTIVE_GPU_CTRL: AtomicUsize = AtomicUsize::new(0);

#[cfg(target_os = "linux")]
struct GpuCtrlGuard;

#[cfg(target_os = "linux")]
impl GpuCtrlGuard {
    fn try_acquire() -> Option<Self> {
        let mut cur = ACTIVE_GPU_CTRL.load(Ordering::Acquire);
        loop {
            if cur >= MAX_CONCURRENT_GPU_CTRL {
                return None;
            }
            match ACTIVE_GPU_CTRL.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(Self),
                Err(next) => cur = next,
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for GpuCtrlGuard {
    fn drop(&mut self) {
        ACTIVE_GPU_CTRL.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(target_os = "linux")]
fn dispatch_control_command_sync(
    trimmed: &str,
    is_paused: &mut bool,
    vm_clock: &mut crate::metrics::VmRuntimeClock,
    h: &ControlHandlers<'_>,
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
        match h.metal {
            Some(m) => format!("OK {}\n", m.list_slots_json()),
            None => "OK []\n".to_string(),
        }
    } else if trimmed.starts_with("GPU_ATTACH") || trimmed.starts_with("GPU_DETACH") {
        timeout = Duration::from_secs(300);
        match h.metal {
            None => "ERR virtio-metal device is not available on this VM\n".to_string(),
            Some(m) => match GpuCtrlGuard::try_acquire() {
                None => "ERR too many concurrent GPU control requests\n".to_string(),
                Some(_guard) => match m.handle_control_command(trimmed) {
                    Ok(json) => format!("OK {json}\n"),
                    Err(e) => format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
                },
            },
        }
    } else {
        "ERR unknown command\n".to_string()
    };
    (reply, timeout)
}

#[cfg(target_os = "linux")]
fn dispatch_control_fd_line(
    item: crate::ControlFdLine,
    is_paused: &mut bool,
    vm_clock: &mut crate::metrics::VmRuntimeClock,
    h: &ControlHandlers<'_>,
) -> (String, Duration) {
    match item {
        crate::ControlFdLine::Invalid => {
            ("ERR invalid command\n".to_string(), Duration::from_secs(5))
        }
        crate::ControlFdLine::TooLong => {
            ("ERR command too long\n".to_string(), Duration::from_secs(5))
        }
        crate::ControlFdLine::Command(line) => {
            let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
            dispatch_control_command_sync(trimmed, is_paused, vm_clock, h)
        }
    }
}

#[cfg(target_os = "linux")]
struct ControlHandlers<'a> {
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
    metal: Option<&'a Arc<VirtioMetal>>,
}

#[cfg(target_os = "linux")]
fn handle_control_client(
    mut stream: UnixStream,
    expected_peer_pid: Option<libc::pid_t>,
    is_paused: &mut bool,
    vm_clock: &mut crate::metrics::VmRuntimeClock,
    h: &ControlHandlers<'_>,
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
        if trimmed.starts_with("GPU_ATTACH") || trimmed.starts_with("GPU_DETACH") {
            let Some(m) = h.metal else {
                let _ = stream.write_all(b"ERR virtio-metal device is not available on this VM\n");
                let _ = stream.flush();
                return;
            };
            let Some(guard) = GpuCtrlGuard::try_acquire() else {
                let _ = stream.write_all(b"ERR too many concurrent GPU control requests\n");
                let _ = stream.flush();
                return;
            };
            let m_clone = Arc::clone(m);
            let cmd = trimmed.to_string();
            let _ = stream.set_write_timeout(Some(Duration::from_secs(300)));
            let spawn_res = thread::Builder::new()
                .name("gpu-ctrl".to_string())
                .spawn(move || {
                    let _guard = guard;
                    let out = match m_clone.handle_control_command(&cmd) {
                        Ok(json) => format!("OK {json}\n"),
                        Err(e) => format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
                    };
                    let _ = stream.write_all(out.as_bytes());
                    let _ = stream.flush();
                });
            if spawn_res.is_err() {
                // Stream and guard were moved into the closure and drop cleanly.
            }
            return;
        }
        let (reply, timeout) = dispatch_control_command_sync(trimmed, is_paused, vm_clock, h);
        let _ = stream.set_write_timeout(Some(timeout));
        reply
    };
    let _ = stream.write_all(reply.as_bytes());
    let _ = stream.flush();
}

#[cfg(target_os = "linux")]
fn reg_byte_len(reg_id: u64) -> Result<usize, String> {
    let shift = ((reg_id & KVM_REG_SIZE_MASK) >> KVM_REG_SIZE_SHIFT) as u32;
    if shift > 8 {
        return Err(format!("unsupported KVM register size shift {shift} for {reg_id:#x}"));
    }
    Ok(1usize << shift)
}

#[cfg(target_os = "linux")]
fn get_one_reg_retry(vcpu: &VcpuFd, reg_id: u64, dst: &mut [u8]) -> Result<(), kvm_ioctls::Error> {
    loop {
        match vcpu.get_one_reg(reg_id, dst) {
            Ok(_) => return Ok(()),
            Err(e) if e.errno() == libc::EINTR => continue,
            Err(e) => return Err(e),
        }
    }
}

#[cfg(target_os = "linux")]
fn set_one_reg_retry(vcpu: &VcpuFd, reg_id: u64, src: &[u8]) -> Result<(), kvm_ioctls::Error> {
    loop {
        match vcpu.set_one_reg(reg_id, src) {
            Ok(_) => return Ok(()),
            Err(e) if e.errno() == libc::EINTR => continue,
            Err(e) => return Err(e),
        }
    }
}

#[cfg(target_os = "linux")]
fn capture_vcpu_state(vcpu: &VcpuFd) -> Result<VcpuSnapshot, String> {
    let mp_state = vcpu
        .get_mp_state()
        .map_err(|e| format!("KVM_GET_MP_STATE: {e}"))?
        .mp_state;
    let mpidr = get_reg_u64(vcpu, SYSREG_MPIDR_EL1)
        .map_err(|e| format!("read MPIDR_EL1: {e}"))?;

    let mut reg_list = RegList::new(0).map_err(|e| format!("RegList::new(0): {e:?}"))?;
    match vcpu.get_reg_list(&mut reg_list) {
        Ok(()) => {}
        Err(e) if e.errno() == libc::E2BIG => {
            let count = reg_list.as_fam_struct_ref().n as usize;
            reg_list =
                RegList::new(count).map_err(|e| format!("RegList::new({count}): {e:?}"))?;
            vcpu.get_reg_list(&mut reg_list)
                .map_err(|e| format!("KVM_GET_REG_LIST({count}): {e}"))?;
        }
        Err(e) => return Err(format!("KVM_GET_REG_LIST: {e}")),
    }

    let mut ids: Vec<u64> = reg_list.as_slice().to_vec();
    for extra in [
        REG_TIMER_CNTVCT_EL0,
        REG_TIMER_CNTV_CVAL_EL0,
        REG_TIMER_CNTV_CTL_EL0,
    ] {
        if !ids.contains(&extra) {
            ids.push(extra);
        }
    }

    let mut regs = Vec::with_capacity(ids.len());
    for reg_id in ids {
        let len = reg_byte_len(reg_id)?;
        let mut data = vec![0u8; len];
        get_one_reg_retry(vcpu, reg_id, &mut data)
            .map_err(|e| format!("KVM_GET_ONE_REG({reg_id:#x}): {e}"))?;
        regs.push(VcpuReg { id: reg_id, data });
    }
    Ok(VcpuSnapshot {
        mp_state,
        mpidr,
        regs,
    })
}

#[cfg(target_os = "linux")]
fn is_id_or_fw_reg(reg_id: u64) -> bool {
    let coproc = (reg_id as u32) & KVM_REG_ARM_COPROC_MASK;
    if coproc == KVM_REG_ARM_FW || coproc == KVM_REG_ARM_FW_FEAT_BMAP || coproc == KVM_REG_ARM_DEMUX {
        return true;
    }
    if coproc == KVM_REG_ARM64_SYSREG {
        let op0 = (reg_id & (KVM_REG_ARM64_SYSREG_OP0_MASK as u64)) >> KVM_REG_ARM64_SYSREG_OP0_SHIFT;
        let op1 = (reg_id & (KVM_REG_ARM64_SYSREG_OP1_MASK as u64)) >> KVM_REG_ARM64_SYSREG_OP1_SHIFT;
        let crn = (reg_id & (KVM_REG_ARM64_SYSREG_CRN_MASK as u64)) >> KVM_REG_ARM64_SYSREG_CRN_SHIFT;
        return op0 == 3 && op1 == 0 && crn == 0;
    }
    false
}

#[cfg(target_os = "linux")]
fn is_timer_reg(reg_id: u64) -> bool {
    let coproc = (reg_id as u32) & KVM_REG_ARM_COPROC_MASK;
    if coproc != KVM_REG_ARM64_SYSREG {
        return false;
    }
    let op0 = (reg_id & (KVM_REG_ARM64_SYSREG_OP0_MASK as u64)) >> KVM_REG_ARM64_SYSREG_OP0_SHIFT;
    let op1 = (reg_id & (KVM_REG_ARM64_SYSREG_OP1_MASK as u64)) >> KVM_REG_ARM64_SYSREG_OP1_SHIFT;
    let crn = (reg_id & (KVM_REG_ARM64_SYSREG_CRN_MASK as u64)) >> KVM_REG_ARM64_SYSREG_CRN_SHIFT;
    op0 == 3 && op1 == 3 && crn == 14
}

#[cfg(target_os = "linux")]
fn set_reg_or_verify_invariant(
    vcpu: &VcpuFd,
    reg_id: u64,
    data: &[u8],
    allow_invariant_match: bool,
) -> Result<(), String> {
    match set_one_reg_retry(vcpu, reg_id, data) {
        Ok(()) => Ok(()),
        Err(e) if allow_invariant_match => {
            let mut cur = vec![0u8; data.len()];
            if get_one_reg_retry(vcpu, reg_id, &mut cur).is_ok() && cur == data {
                Ok(())
            } else {
                Err(format!("KVM_SET_ONE_REG({reg_id:#x}): {e}"))
            }
        }
        Err(e) => Err(format!("KVM_SET_ONE_REG({reg_id:#x}): {e}")),
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn restore_vcpu_state(
    vcpu: &VcpuFd,
    snap: &VcpuSnapshot,
    cpu_idx: usize,
    expected_mpidr: u64,
    same_host_cpu: bool,
    vcpu0_regs: Option<&[VcpuReg]>,
    vcpu0_timer_cnt: Option<u64>,
) -> Result<(), String> {
    // Pass 1: firmware, demux, and ID/invariant sysregs.
    for reg in &snap.regs {
        if is_id_or_fw_reg(reg.id) {
            if arm64_kvm_restore::should_skip_reg_restore(
                reg.id,
                &reg.data,
                cpu_idx,
                expected_mpidr,
                same_host_cpu,
                vcpu0_regs,
            ) {
                continue;
            }
            set_reg_or_verify_invariant(vcpu, reg.id, &reg.data, true)
                .map_err(|e| format!("vcpu{cpu_idx} pass1: {e}"))?;
        }
    }

    // Pass 2: core, FP/SIMD, and general system registers (excluding timers).
    for reg in &snap.regs {
        if !is_id_or_fw_reg(reg.id) && !is_timer_reg(reg.id) {
            if arm64_kvm_restore::should_skip_reg_restore(
                reg.id,
                &reg.data,
                cpu_idx,
                expected_mpidr,
                same_host_cpu,
                vcpu0_regs,
            ) {
                continue;
            }
            set_reg_or_verify_invariant(vcpu, reg.id, &reg.data, true)
                .map_err(|e| format!("vcpu{cpu_idx} pass2: {e}"))?;
        }
    }

    // Pass 3: ARM generic timer registers.
    // Set CNTVCT_EL0 once on vcpu0 so the VM-wide virtual counter offset (cntvoff)
    // does not jitter backwards across secondary vCPUs.
    if cpu_idx == 0 {
        if let Some(cnt) = vcpu0_timer_cnt {
            set_one_reg_retry(vcpu, REG_TIMER_CNTVCT_EL0, &cnt.to_le_bytes())
                .map_err(|e| format!("vcpu0 set CNTVCT_EL0: {e}"))?;
        }
    }
    // Restore CVAL and non-CTL timer regs before CTL so timers do not spuriously fire early.
    for reg in &snap.regs {
        if is_timer_reg(reg.id)
            && reg.id != REG_TIMER_CNTVCT_EL0
            && reg.id != REG_TIMER_CNTV_CTL_EL0
            && reg.id != REG_TIMER_CNTP_CTL_EL0
        {
            set_reg_or_verify_invariant(vcpu, reg.id, &reg.data, true)
                .map_err(|e| format!("vcpu{cpu_idx} timer cval: {e}"))?;
        }
    }
    for reg in &snap.regs {
        if reg.id == REG_TIMER_CNTV_CTL_EL0 || reg.id == REG_TIMER_CNTP_CTL_EL0 {
            set_reg_or_verify_invariant(vcpu, reg.id, &reg.data, false)
                .map_err(|e| format!("vcpu{cpu_idx} timer ctl: {e}"))?;
        }
    }

    vcpu.set_mp_state(kvm_mp_state {
        mp_state: snap.mp_state,
    })
    .map_err(|e| format!("vcpu{cpu_idx} KVM_SET_MP_STATE({}): {e}", snap.mp_state))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn mpidr_to_vgic_v3_attr(mpidr: u64) -> u64 {
    let aff0 = mpidr & 0xff;
    let aff1 = (mpidr >> 8) & 0xff;
    let aff2 = (mpidr >> 16) & 0xff;
    let aff3 = (mpidr >> 32) & 0xff;
    let packed = (aff3 << 24) | (aff2 << 16) | (aff1 << 8) | aff0;
    packed << KVM_DEV_ARM_VGIC_V3_MPIDR_SHIFT
}

#[cfg(target_os = "linux")]
fn gic_get_u32(gic: &DeviceFd, group: u32, attr: u64) -> Result<u32, String> {
    let mut val = 0u32;
    let mut da = kvm_device_attr {
        flags: 0,
        group,
        attr,
        addr: (&mut val as *mut u32) as u64,
    };
    unsafe { gic.get_device_attr(&mut da) }
        .map_err(|e| format!("vgic get_attr(group={group}, attr={attr:#x}): {e}"))?;
    Ok(val)
}

#[cfg(target_os = "linux")]
fn gic_set_u32(gic: &DeviceFd, group: u32, attr: u64, val: u32) -> Result<(), String> {
    let da = kvm_device_attr {
        flags: 0,
        group,
        attr,
        addr: (&val as *const u32) as u64,
    };
    gic.set_device_attr(&da)
        .map_err(|e| format!("vgic set_attr(group={group}, attr={attr:#x}, val={val:#x}): {e}"))
}

#[cfg(target_os = "linux")]
fn gic_get_u64(gic: &DeviceFd, group: u32, attr: u64) -> Result<u64, String> {
    let mut val = 0u64;
    let mut da = kvm_device_attr {
        flags: 0,
        group,
        attr,
        addr: (&mut val as *mut u64) as u64,
    };
    unsafe { gic.get_device_attr(&mut da) }
        .map_err(|e| format!("vgic get_attr64(group={group}, attr={attr:#x}): {e}"))?;
    Ok(val)
}

#[cfg(target_os = "linux")]
fn gic_set_u64(gic: &DeviceFd, group: u32, attr: u64, val: u64) -> Result<(), String> {
    let da = kvm_device_attr {
        flags: 0,
        group,
        attr,
        addr: (&val as *const u64) as u64,
    };
    gic.set_device_attr(&da)
        .map_err(|e| format!("vgic set_attr64(group={group}, attr={attr:#x}, val={val:#x}): {e}"))
}

#[cfg(target_os = "linux")]
fn gic_get_u32_opt(gic: &DeviceFd, group: u32, attr: u64) -> Result<Option<u32>, String> {
    let mut val = 0u32;
    let mut da = kvm_device_attr {
        flags: 0,
        group,
        attr,
        addr: (&mut val as *mut u32) as u64,
    };
    match unsafe { gic.get_device_attr(&mut da) } {
        Ok(()) => Ok(Some(val)),
        Err(e) if matches!(e.errno(), libc::EINVAL | libc::ENOENT | libc::ENXIO) => Ok(None),
        Err(e) => Err(format!("vgic get_attr(group={group}, attr={attr:#x}): {e}")),
    }
}

#[cfg(target_os = "linux")]
fn gic_get_u64_opt(gic: &DeviceFd, group: u32, attr: u64) -> Result<Option<u64>, String> {
    let mut val = 0u64;
    let mut da = kvm_device_attr {
        flags: 0,
        group,
        attr,
        addr: (&mut val as *mut u64) as u64,
    };
    match unsafe { gic.get_device_attr(&mut da) } {
        Ok(()) => Ok(Some(val)),
        Err(e) if matches!(e.errno(), libc::EINVAL | libc::ENOENT | libc::ENXIO) => Ok(None),
        Err(e) => Err(format!(
            "vgic get_attr64(group={group}, attr={attr:#x}): {e}"
        )),
    }
}

#[cfg(target_os = "linux")]
fn gic_has_attr(gic: &DeviceFd, group: u32, attr: u64) -> bool {
    let da = kvm_device_attr {
        flags: 0,
        group,
        attr,
        addr: 0,
    };
    gic.has_device_attr(&da).is_ok()
}

#[cfg(target_os = "linux")]
const GICD_CTLR: u32 = 0x0000;
#[cfg(target_os = "linux")]
const GICD_STATUSR: u32 = 0x0010;
#[cfg(target_os = "linux")]
const GICD_IGROUPR: u32 = 0x0080;
#[cfg(target_os = "linux")]
const GICD_ISENABLER: u32 = 0x0100;
#[cfg(target_os = "linux")]
const GICD_ISPENDR: u32 = 0x0200;
#[cfg(target_os = "linux")]
const GICD_ISACTIVER: u32 = 0x0300;
#[cfg(target_os = "linux")]
const GICD_IPRIORITYR: u32 = 0x0400;
#[cfg(target_os = "linux")]
const GICD_ITARGETSR: u32 = 0x0800;
#[cfg(target_os = "linux")]
const GICD_ICFGR: u32 = 0x0c00;
#[cfg(target_os = "linux")]
const GICD_ICFGR_END: u32 = 0x0d00;
#[cfg(target_os = "linux")]
const GICD_SPENDSGIR: u32 = 0x0f20;
#[cfg(target_os = "linux")]
const GICD_SPENDSGIR_END: u32 = 0x0f30;
#[cfg(target_os = "linux")]
const GICD_IROUTER: u32 = 0x6100;

#[cfg(target_os = "linux")]
const GICR_CTLR: u32 = 0x0000;
#[cfg(target_os = "linux")]
const GICR_STATUSR: u32 = 0x0010;
#[cfg(target_os = "linux")]
const GICR_WAKER: u32 = 0x0014;
#[cfg(target_os = "linux")]
const GICR_PROPBASER: u32 = 0x0070;
#[cfg(target_os = "linux")]
const GICR_PENDBASER: u32 = 0x0078;
#[cfg(target_os = "linux")]
const GICR_SGI_BASE: u32 = 0x10000;

#[cfg(target_os = "linux")]
const GICC_CTLR: u32 = 0x0000;
#[cfg(target_os = "linux")]
const GICC_PMR: u32 = 0x0004;
#[cfg(target_os = "linux")]
const GICC_BPR: u32 = 0x0008;
#[cfg(target_os = "linux")]
const GICC_ABPR: u32 = 0x001c;
#[cfg(target_os = "linux")]
const GICC_APR0: u32 = 0x00d0;

#[cfg(target_os = "linux")]
const _: () = {
    assert!(arm64_kvm_restore::GICD_CTLR == GICD_CTLR);
    assert!(arm64_kvm_restore::GICD_STATUSR == GICD_STATUSR);
    assert!(arm64_kvm_restore::GICD_IGROUPR == GICD_IGROUPR);
    assert!(arm64_kvm_restore::GICD_ISENABLER == GICD_ISENABLER);
    assert!(arm64_kvm_restore::GICD_ISPENDR == GICD_ISPENDR);
    assert!(arm64_kvm_restore::GICD_ISACTIVER == GICD_ISACTIVER);
    assert!(arm64_kvm_restore::GICD_IPRIORITYR == GICD_IPRIORITYR);
    assert!(arm64_kvm_restore::GICD_ITARGETSR == GICD_ITARGETSR);
    assert!(arm64_kvm_restore::GICD_ICFGR == GICD_ICFGR);
    assert!(arm64_kvm_restore::GICD_ICFGR_END == GICD_ICFGR_END);
    assert!(arm64_kvm_restore::GICD_SPENDSGIR == GICD_SPENDSGIR);
    assert!(arm64_kvm_restore::GICD_SPENDSGIR_END == GICD_SPENDSGIR_END);
    assert!(arm64_kvm_restore::GICD_IROUTER == GICD_IROUTER);
    assert!(arm64_kvm_restore::GICR_CTLR == GICR_CTLR);
    assert!(arm64_kvm_restore::GICR_STATUSR == GICR_STATUSR);
    assert!(arm64_kvm_restore::GICR_WAKER == GICR_WAKER);
    assert!(arm64_kvm_restore::GICR_PROPBASER == GICR_PROPBASER);
    assert!(arm64_kvm_restore::GICR_PENDBASER == GICR_PENDBASER);
    assert!(arm64_kvm_restore::GICR_SGI_BASE == GICR_SGI_BASE);
    assert!(arm64_kvm_restore::GICC_CTLR == GICC_CTLR);
    assert!(arm64_kvm_restore::GICC_PMR == GICC_PMR);
    assert!(arm64_kvm_restore::GICC_BPR == GICC_BPR);
    assert!(arm64_kvm_restore::GICC_ABPR == GICC_ABPR);
    assert!(arm64_kvm_restore::GICC_APR0 == GICC_APR0);
};

#[cfg(target_os = "linux")]
fn capture_vgic_state(
    gic: &DeviceFd,
    gic_version: GicVersion,
    mpidrs: &[u64],
) -> Result<VgicSnapshot, String> {
    let nr_irqs = VGIC_NR_IRQS;
    let mut snap = VgicSnapshot {
        gic_version,
        nr_irqs,
        dist_u32: Vec::new(),
        dist_u64: Vec::new(),
        redist_u32: Vec::new(),
        redist_u64: Vec::new(),
        cpu_sysregs: Vec::new(),
        gicv2_banked_dist: Vec::new(),
        gicv2_cpu_regs: Vec::new(),
        level_ppi: Vec::new(),
        level_spi: Vec::new(),
        hvf_gic_state: Vec::new(),
    };

    match gic_version {
        GicVersion::V3 => {
            // Flush LPI pending tables if present (ENXIO/EOPNOTSUPP is expected when no ITS).
            let _ = gic.set_device_attr(&kvm_device_attr {
                flags: 0,
                group: KVM_DEV_ARM_VGIC_GRP_CTRL,
                attr: KVM_DEV_ARM_VGIC_SAVE_PENDING_TABLES as u64,
                addr: 0,
            });

            // Shared Distributor registers
            for off in [GICD_CTLR, GICD_STATUSR] {
                snap.dist_u32.push((
                    off,
                    gic_get_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64)?,
                ));
            }
            for i in 1..(nr_irqs / 32) {
                for base in [GICD_IGROUPR, GICD_ISENABLER, GICD_ISPENDR, GICD_ISACTIVER] {
                    let off = base + i * 4;
                    snap.dist_u32.push((
                        off,
                        gic_get_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64)?,
                    ));
                }
            }
            for i in 8..(nr_irqs / 4) {
                let off = GICD_IPRIORITYR + i * 4;
                snap.dist_u32.push((
                    off,
                    gic_get_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64)?,
                ));
            }
            for i in 2..(nr_irqs / 16) {
                let off = GICD_ICFGR + i * 4;
                snap.dist_u32.push((
                    off,
                    gic_get_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64)?,
                ));
            }
            for irq in 32..nr_irqs {
                let off = GICD_IROUTER + (irq - 32) * 8;
                snap.dist_u64.push((
                    off,
                    gic_get_u64(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64)?,
                ));
            }

            // Per-vCPU Redistributors + CPU interface sysregs + PPI line levels
            for (cpu_idx, &mpidr) in mpidrs.iter().enumerate() {
                let mpidr_attr = mpidr_to_vgic_v3_attr(mpidr);
                let cpu_u32 = cpu_idx as u32;
                let redist_u32_offs: &[u32] = &[
                    GICR_CTLR,
                    GICR_STATUSR,
                    GICR_WAKER,
                    GICR_SGI_BASE + GICD_IGROUPR,
                    GICR_SGI_BASE + GICD_ISENABLER,
                    GICR_SGI_BASE + GICD_ISPENDR,
                    GICR_SGI_BASE + GICD_ISACTIVER,
                    GICR_SGI_BASE + GICD_IPRIORITYR,
                    GICR_SGI_BASE + GICD_IPRIORITYR + 0x04,
                    GICR_SGI_BASE + GICD_IPRIORITYR + 0x08,
                    GICR_SGI_BASE + GICD_IPRIORITYR + 0x0c,
                    GICR_SGI_BASE + GICD_IPRIORITYR + 0x10,
                    GICR_SGI_BASE + GICD_IPRIORITYR + 0x14,
                    GICR_SGI_BASE + GICD_IPRIORITYR + 0x18,
                    GICR_SGI_BASE + GICD_IPRIORITYR + 0x1c,
                    GICR_SGI_BASE + GICD_ICFGR,
                    GICR_SGI_BASE + GICD_ICFGR + 0x04,
                ];
                for &off in redist_u32_offs {
                    let val = gic_get_u32(
                        gic,
                        KVM_DEV_ARM_VGIC_GRP_REDIST_REGS,
                        mpidr_attr | (off as u64),
                    )?;
                    snap.redist_u32.push((cpu_u32, off, val));
                }
                for &off in &[GICR_PROPBASER, GICR_PENDBASER] {
                    let val = gic_get_u64(
                        gic,
                        KVM_DEV_ARM_VGIC_GRP_REDIST_REGS,
                        mpidr_attr | (off as u64),
                    )?;
                    snap.redist_u64.push((cpu_u32, off, val));
                }
                for &enc in VGIC_V3_SYSREGS {
                    let attr = mpidr_attr | (enc as u64);
                    if gic_has_attr(gic, KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS, attr) {
                        if let Some(val) =
                            gic_get_u64_opt(gic, KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS, attr)?
                        {
                            snap.cpu_sysregs.push((cpu_u32, enc, val));
                        }
                    }
                }
                let ppi_lvl = gic_get_u32(gic, KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO, mpidr_attr)?;
                snap.level_ppi.push((cpu_u32, ppi_lvl));
            }

            // Shared SPI line levels
            for base in (32..nr_irqs).step_by(32) {
                let lvl = gic_get_u32(gic, KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO, base as u64)?;
                snap.level_spi.push((base, lvl));
            }
        }
        GicVersion::V2 => {
            // Shared Distributor registers
            snap.dist_u32.push((
                GICD_CTLR,
                gic_get_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, GICD_CTLR as u64)?,
            ));
            for i in 1..(nr_irqs / 32) {
                for base in [GICD_IGROUPR, GICD_ISENABLER, GICD_ISPENDR, GICD_ISACTIVER] {
                    let off = base + i * 4;
                    snap.dist_u32.push((
                        off,
                        gic_get_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64)?,
                    ));
                }
            }
            for i in 8..(nr_irqs / 4) {
                for base in [GICD_IPRIORITYR, GICD_ITARGETSR] {
                    let off = base + i * 4;
                    snap.dist_u32.push((
                        off,
                        gic_get_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64)?,
                    ));
                }
            }
            for i in 2..(nr_irqs / 16) {
                let off = GICD_ICFGR + i * 4;
                snap.dist_u32.push((
                    off,
                    gic_get_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64)?,
                ));
            }

            // Per-vCPU banked Distributor regs, CPU interface regs, and PPI levels
            let banked_offs: &[u32] = &[
                GICD_IGROUPR,
                GICD_ISENABLER,
                GICD_ISPENDR,
                GICD_ISACTIVER,
                GICD_IPRIORITYR,
                GICD_IPRIORITYR + 0x04,
                GICD_IPRIORITYR + 0x08,
                GICD_IPRIORITYR + 0x0c,
                GICD_IPRIORITYR + 0x10,
                GICD_IPRIORITYR + 0x14,
                GICD_IPRIORITYR + 0x18,
                GICD_IPRIORITYR + 0x1c,
                GICD_ICFGR,
                GICD_ICFGR + 0x04,
                GICD_SPENDSGIR,
                GICD_SPENDSGIR + 0x04,
                GICD_SPENDSGIR + 0x08,
                GICD_SPENDSGIR + 0x0c,
            ];
            let cpu_offs: &[u32] = &[
                GICC_CTLR,
                GICC_PMR,
                GICC_BPR,
                GICC_ABPR,
                GICC_APR0,
                GICC_APR0 + 0x04,
                GICC_APR0 + 0x08,
                GICC_APR0 + 0x0c,
            ];
            for cpu_idx in 0..mpidrs.len() {
                let cpu_u32 = cpu_idx as u32;
                let cpu_attr = (cpu_idx as u64) << KVM_DEV_ARM_VGIC_CPUID_SHIFT;
                for &off in banked_offs {
                    let val = gic_get_u32(
                        gic,
                        KVM_DEV_ARM_VGIC_GRP_DIST_REGS,
                        cpu_attr | (off as u64),
                    )?;
                    snap.gicv2_banked_dist.push((cpu_u32, off, val));
                }
                for &off in cpu_offs {
                    let attr = cpu_attr | (off as u64);
                    if gic_has_attr(gic, KVM_DEV_ARM_VGIC_GRP_CPU_REGS, attr) {
                        if let Some(val) = gic_get_u32_opt(gic, KVM_DEV_ARM_VGIC_GRP_CPU_REGS, attr)?
                        {
                            snap.gicv2_cpu_regs.push((cpu_u32, off, val));
                        }
                    }
                }
                if let Some(ppi_lvl) =
                    gic_get_u32_opt(gic, KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO, cpu_attr)?
                {
                    snap.level_ppi.push((cpu_u32, ppi_lvl));
                }
            }

            // Shared SPI line levels (optional on GICv2 kernels that return ENXIO for LEVEL_INFO)
            for base in (32..nr_irqs).step_by(32) {
                if let Some(lvl) =
                    gic_get_u32_opt(gic, KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO, base as u64)?
                {
                    snap.level_spi.push((base, lvl));
                }
            }
        }
    }

    Ok(snap)
}

#[cfg(target_os = "linux")]
fn is_gic_icfgr(off: u32) -> bool {
    (GICD_ICFGR..GICD_ICFGR_END).contains(&off)
        || (GICR_SGI_BASE + GICD_ICFGR..GICR_SGI_BASE + GICD_ICFGR_END).contains(&off)
}

#[cfg(target_os = "linux")]
fn is_gic_pend_or_active(off: u32) -> bool {
    (GICD_ISPENDR..GICD_IPRIORITYR).contains(&off)
        || (GICR_SGI_BASE + GICD_ISPENDR..GICR_SGI_BASE + GICD_IPRIORITYR).contains(&off)
        || (GICD_SPENDSGIR..GICD_SPENDSGIR_END).contains(&off)
}

#[cfg(target_os = "linux")]
fn restore_vgic_state(
    gic: &DeviceFd,
    gic_version: GicVersion,
    mpidrs: &[u64],
    snap: &VgicSnapshot,
) -> Result<(), String> {
    if snap.nr_irqs != VGIC_NR_IRQS {
        return Err(format!(
            "snapshot vGIC nr_irqs {} does not match {VGIC_NR_IRQS}",
            snap.nr_irqs
        ));
    }

    let mpidr_for = |cpu: u32| -> Result<u64, String> {
        mpidrs
            .get(cpu as usize)
            .copied()
            .ok_or_else(|| format!("snapshot vGIC references out-of-range vCPU {cpu}"))
    };
    let vcpu0_aff_is_zero = mpidrs
        .first()
        .is_some_and(|&m| mpidr_to_vgic_v3_attr(m) == 0);

    match gic_version {
        GicVersion::V3 => {
            // 1. ICFGR first so edge vs level sensitivity is set before LEVEL_INFO / ISPENDR.
            for &(off, val) in &snap.dist_u32 {
                if is_gic_icfgr(off)
                    && !arm64_kvm_restore::should_skip_vgic_dist_u32(GicVersion::V3, off, val)
                {
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64, val)?;
                }
            }
            for &(cpu, off, val) in &snap.redist_u32 {
                if is_gic_icfgr(off) {
                    let mpidr = mpidr_for(cpu)?;
                    if !arm64_kvm_restore::should_skip_vgic_redist_u32(off, val) {
                        let attr = mpidr_to_vgic_v3_attr(mpidr) | (off as u64);
                        gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_REDIST_REGS, attr, val)?;
                    }
                }
            }

            // 2. General Distributor & Redistributor config (excluding GICD_CTLR and pend/active).
            for &(off, val) in &snap.dist_u32 {
                if off != GICD_CTLR
                    && !is_gic_icfgr(off)
                    && !is_gic_pend_or_active(off)
                    && !arm64_kvm_restore::should_skip_vgic_dist_u32(GicVersion::V3, off, val)
                {
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64, val)?;
                }
            }
            for &(off, val) in &snap.dist_u64 {
                if !arm64_kvm_restore::should_skip_vgic_dist_u64(vcpu0_aff_is_zero, off, val) {
                    gic_set_u64(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64, val)?;
                }
            }
            for &(cpu, off, val) in &snap.redist_u64 {
                let mpidr = mpidr_for(cpu)?;
                if !arm64_kvm_restore::should_skip_vgic_redist_u64(off, val) {
                    let attr = mpidr_to_vgic_v3_attr(mpidr) | (off as u64);
                    gic_set_u64(gic, KVM_DEV_ARM_VGIC_GRP_REDIST_REGS, attr, val)?;
                }
            }
            for &(cpu, off, val) in &snap.redist_u32 {
                if !is_gic_icfgr(off) && !is_gic_pend_or_active(off) {
                    let mpidr = mpidr_for(cpu)?;
                    if !arm64_kvm_restore::should_skip_vgic_redist_u32(off, val) {
                        let attr = mpidr_to_vgic_v3_attr(mpidr) | (off as u64);
                        gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_REDIST_REGS, attr, val)?;
                    }
                }
            }

            // 3. Line levels (PPIs + SPIs).
            for &(cpu, lvl) in &snap.level_ppi {
                let mpidr = mpidr_for(cpu)?;
                if !arm64_kvm_restore::should_skip_vgic_level(lvl) {
                    let attr = mpidr_to_vgic_v3_attr(mpidr);
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO, attr, lvl)?;
                }
            }
            for &(base, lvl) in &snap.level_spi {
                if !arm64_kvm_restore::should_skip_vgic_level(lvl) {
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO, base as u64, lvl)?;
                }
            }

            // 4. Pending & active bits.
            for &(off, val) in &snap.dist_u32 {
                if is_gic_pend_or_active(off)
                    && !arm64_kvm_restore::should_skip_vgic_dist_u32(GicVersion::V3, off, val)
                {
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64, val)?;
                }
            }
            for &(cpu, off, val) in &snap.redist_u32 {
                if is_gic_pend_or_active(off) {
                    let mpidr = mpidr_for(cpu)?;
                    if !arm64_kvm_restore::should_skip_vgic_redist_u32(off, val) {
                        let attr = mpidr_to_vgic_v3_attr(mpidr) | (off as u64);
                        gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_REDIST_REGS, attr, val)?;
                    }
                }
            }

            // 5. GICD_CTLR last to enable distributor with full state in place.
            for &(off, val) in &snap.dist_u32 {
                if off == GICD_CTLR {
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, GICD_CTLR as u64, val)?;
                }
            }

            // 6. CPU interface sysregs (stored in VGIC_V3_SYSREGS order: SRE, CTLR first).
            for &(cpu, enc, val) in &snap.cpu_sysregs {
                let mpidr = mpidr_for(cpu)?;
                if !arm64_kvm_restore::should_skip_vgic_cpu_sysreg(enc, val) {
                    let attr = mpidr_to_vgic_v3_attr(mpidr) | (enc as u64);
                    gic_set_u64(gic, KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS, attr, val)?;
                }
            }
        }
        GicVersion::V2 => {
            // 1. ICFGR first.
            for &(off, val) in &snap.dist_u32 {
                if is_gic_icfgr(off)
                    && !arm64_kvm_restore::should_skip_vgic_dist_u32(GicVersion::V2, off, val)
                {
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64, val)?;
                }
            }
            for &(cpu, off, val) in &snap.gicv2_banked_dist {
                if is_gic_icfgr(off) {
                    let _ = mpidr_for(cpu)?;
                    if !arm64_kvm_restore::should_skip_vgic_v2_banked_dist(off, val) {
                        let attr = ((cpu as u64) << KVM_DEV_ARM_VGIC_CPUID_SHIFT) | (off as u64);
                        gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, attr, val)?;
                    }
                }
            }

            // 2. General Distributor registers (excluding GICD_CTLR and pend/active/SGIR).
            for &(off, val) in &snap.dist_u32 {
                if off != GICD_CTLR
                    && !is_gic_icfgr(off)
                    && !is_gic_pend_or_active(off)
                    && !arm64_kvm_restore::should_skip_vgic_dist_u32(GicVersion::V2, off, val)
                {
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64, val)?;
                }
            }
            for &(cpu, off, val) in &snap.gicv2_banked_dist {
                if !is_gic_icfgr(off) && !is_gic_pend_or_active(off) {
                    let _ = mpidr_for(cpu)?;
                    if !arm64_kvm_restore::should_skip_vgic_v2_banked_dist(off, val) {
                        let attr = ((cpu as u64) << KVM_DEV_ARM_VGIC_CPUID_SHIFT) | (off as u64);
                        gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, attr, val)?;
                    }
                }
            }

            // 3. Line levels.
            for &(cpu, lvl) in &snap.level_ppi {
                let _ = mpidr_for(cpu)?;
                if !arm64_kvm_restore::should_skip_vgic_level(lvl) {
                    let attr = (cpu as u64) << KVM_DEV_ARM_VGIC_CPUID_SHIFT;
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO, attr, lvl)?;
                }
            }
            for &(base, lvl) in &snap.level_spi {
                if !arm64_kvm_restore::should_skip_vgic_level(lvl) {
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO, base as u64, lvl)?;
                }
            }

            // 4. Pending, active, and SGI pending bits.
            for &(off, val) in &snap.dist_u32 {
                if is_gic_pend_or_active(off)
                    && !arm64_kvm_restore::should_skip_vgic_dist_u32(GicVersion::V2, off, val)
                {
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64, val)?;
                }
            }
            for &(cpu, off, val) in &snap.gicv2_banked_dist {
                if is_gic_pend_or_active(off) {
                    let _ = mpidr_for(cpu)?;
                    if !arm64_kvm_restore::should_skip_vgic_v2_banked_dist(off, val) {
                        let attr = ((cpu as u64) << KVM_DEV_ARM_VGIC_CPUID_SHIFT) | (off as u64);
                        gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, attr, val)?;
                    }
                }
            }

            // 5. GICD_CTLR.
            for &(off, val) in &snap.dist_u32 {
                if off == GICD_CTLR {
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, GICD_CTLR as u64, val)?;
                }
            }

            // 6. CPU interface registers.
            for &(cpu, off, val) in &snap.gicv2_cpu_regs {
                let _ = mpidr_for(cpu)?;
                if !arm64_kvm_restore::should_skip_vgic_v2_cpu_reg(off, val) {
                    let attr = ((cpu as u64) << KVM_DEV_ARM_VGIC_CPUID_SHIFT) | (off as u64);
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_CPU_REGS, attr, val)?;
                }
            }
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
pub fn setup_control_signalfd() -> Result<OwnedFd, String> {
    unsafe {
        let mut sfd_mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut sfd_mask);
        libc::sigaddset(&mut sfd_mask, libc::SIGTERM);
        libc::sigaddset(&mut sfd_mask, libc::SIGINT);
        libc::sigaddset(&mut sfd_mask, libc::SIGUSR1);
        libc::sigaddset(&mut sfd_mask, libc::SIGUSR2);

        let mut block_mask = sfd_mask;
        libc::sigaddset(&mut block_mask, vcpu_kick_sig());
        if libc::pthread_sigmask(libc::SIG_BLOCK, &block_mask, std::ptr::null_mut()) != 0 {
            return Err(format!(
                "pthread_sigmask failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let fd = libc::signalfd(-1, &sfd_mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
        if fd < 0 {
            return Err(format!(
                "signalfd failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

#[cfg(target_os = "linux")]
fn configure_vcpu_signal_mask(vcpu: &VcpuFd) -> Result<(), String> {
    let kick = vcpu_kick_sig();
    unsafe {
        let mut cur: libc::sigset_t = std::mem::zeroed();
        if libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut cur) != 0 {
            return Err(format!(
                "pthread_sigmask query failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        libc::sigdelset(&mut cur, kick);
        let mut kvm_mask = KvmSignalMask {
            len: 8,
            sigset: [0u8; 8],
        };
        std::ptr::copy_nonoverlapping(
            (&cur as *const libc::sigset_t).cast::<u8>(),
            kvm_mask.sigset.as_mut_ptr(),
            8,
        );
        let rc = libc::ioctl(
            vcpu.as_raw_fd(),
            KVM_SET_SIGNAL_MASK as _,
            &kvm_mask as *const KvmSignalMask,
        );
        if rc != 0 {
            return Err(format!(
                "KVM_SET_SIGNAL_MASK failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn drain_pending_kick_sig() {
    let kick = vcpu_kick_sig();
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, kick);
        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        while libc::sigtimedwait(&set, std::ptr::null_mut(), &ts) > 0 {}
    }
}

#[cfg(target_os = "linux")]
fn read_signalfd_sig(fd: libc::c_int) -> Option<libc::c_int> {
    let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
    let n = unsafe {
        libc::read(
            fd,
            (&mut info as *mut libc::signalfd_siginfo).cast::<libc::c_void>(),
            std::mem::size_of::<libc::signalfd_siginfo>(),
        )
    };
    if n as usize == std::mem::size_of::<libc::signalfd_siginfo>() {
        Some(info.ssi_signo as libc::c_int)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn set_reg_u64(vcpu: &VcpuFd, reg_id: u64, val: u64) -> Result<(), kvm_ioctls::Error> {
    vcpu.set_one_reg(reg_id, &val.to_ne_bytes()).map(|_| ())
}

#[cfg(target_os = "linux")]
fn get_reg_u64(vcpu: &VcpuFd, reg_id: u64) -> Result<u64, kvm_ioctls::Error> {
    let mut buf = [0u8; 8];
    vcpu.get_one_reg(reg_id, &mut buf)?;
    Ok(u64::from_ne_bytes(buf))
}

#[cfg(target_os = "linux")]
fn install_kick_signal_handler() {
    let kick = vcpu_kick_sig();
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = noop_sig_handler as *const () as usize;
        sa.sa_flags = 0;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(kick, &sa, std::ptr::null_mut());
    }
}

#[cfg(target_os = "linux")]
fn create_eventfd() -> Result<OwnedFd, String> {
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
    if fd < 0 {
        return Err(format!(
            "eventfd failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
fn current_kernel_tid() -> libc::pid_t {
    let raw = unsafe { libc::syscall(libc::SYS_gettid) };
    libc::pid_t::try_from(raw)
        .ok()
        .filter(|&tid| tid > 0)
        .unwrap_or(0)
}

#[cfg(target_os = "linux")]
fn kick_all_vcpus(tids: &Mutex<Vec<libc::pid_t>>, skip: Option<libc::pid_t>) {
    static LOGGED_TGKILL_ERR: AtomicBool = AtomicBool::new(false);
    let self_pid = unsafe { libc::getpid() };
    if self_pid <= 0 {
        return;
    }
    let kick = vcpu_kick_sig();
    let list = tids.lock().unwrap_or_else(|e| e.into_inner());
    for &tid in list.iter() {
        if tid <= 0 || skip == Some(tid) {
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
                kick as libc::c_long,
            )
        };
        if rc != 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno != libc::ESRCH && !LOGGED_TGKILL_ERR.swap(true, Ordering::Relaxed) {
                eprintln!(
                    "kido-vmm: vcpu tgkill(pid={self_pid}, tid={tid}, sig={kick}) failed: errno={errno}"
                );
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn signal_shutdown(
    shutdown: &AtomicBool,
    tids: &Mutex<Vec<libc::pid_t>>,
    wake_fd: libc::c_int,
    self_tid: libc::pid_t,
) {
    shutdown.store(true, Ordering::Release);
    kick_all_vcpus(tids, Some(self_tid));
    let val: u64 = 1;
    unsafe {
        libc::write(
            wake_fd,
            (&val as *const u64).cast::<libc::c_void>(),
            std::mem::size_of::<u64>(),
        );
    }
}

// ARM64 NISV (ISV=0) decoder and VA walker live in `crate::arm64_decode`.

#[cfg(target_os = "linux")]
struct NisvRuntimeCtx<'a> {
    cpu_idx: usize,
    my_tid: libc::pid_t,
    gic: &'a DeviceFd,
    gic_version: GicVersion,
    mpidrs: &'a [u64],
    mem: &'a GuestMemory,
    mmio: &'a MmioBus,
    shutdown: &'a AtomicBool,
    paused: &'a AtomicBool,
    pause_sync: &'a (Mutex<PauseState>, Condvar),
    tids: &'a Mutex<Vec<libc::pid_t>>,
    alive: &'a (Mutex<usize>, Condvar),
    last_capture_epoch: &'a mut u64,
}

#[cfg(target_os = "linux")]
const GICD_IGROUPR_END: u32 = 0x0100;
#[cfg(target_os = "linux")]
const GICD_IROUTER_END: u32 = 0x8000;
#[cfg(target_os = "linux")]
const GICR_TYPER_OFF: u32 = 0x0008;

#[cfg(target_os = "linux")]
fn vgic_attr_with_quiesce<F>(
    vcpu: &VcpuFd,
    ctx: &mut NisvRuntimeCtx<'_>,
    mut op: F,
) -> Result<(), kvm_ioctls::Error>
where
    F: FnMut() -> Result<(), kvm_ioctls::Error>,
{
    match op() {
        Err(e) if e.errno() == libc::EBUSY => {}
        other => return other,
    }

    let (mu, cv) = ctx.pause_sync;
    loop {
        if ctx.shutdown.load(Ordering::Acquire) {
            return Err(kvm_ioctls::Error::new(libc::ECANCELED));
        }
        let mut st = mu.lock().unwrap();
        if st.paused {
            st.parked += 1;
            cv.notify_all();
            while st.paused && !ctx.shutdown.load(Ordering::Acquire) {
                if st.capture_epoch != *ctx.last_capture_epoch {
                    *ctx.last_capture_epoch = st.capture_epoch;
                    drop(st);
                    let cap = capture_vcpu_state(vcpu);
                    st = mu.lock().unwrap();
                    st.vcpu_snaps[ctx.cpu_idx] = Some(cap);
                    st.captured += 1;
                    cv.notify_all();
                    continue;
                }
                st = cv.wait(st).unwrap();
            }
            st.parked = st.parked.saturating_sub(1);
            cv.notify_all();
            drop(st);
            drain_pending_kick_sig();
            match op() {
                Err(e) if e.errno() == libc::EBUSY => continue,
                other => return other,
            }
        }

        st.paused = true;
        st.nisv_active = true;
        ctx.paused.store(true, Ordering::Release);
        while !ctx.shutdown.load(Ordering::Acquire) {
            let need_parked = (*ctx.alive.0.lock().unwrap()).saturating_sub(1);
            if st.parked >= need_parked {
                break;
            }
            kick_all_vcpus(ctx.tids, Some(ctx.my_tid));
            let (g, _) = cv.wait_timeout(st, Duration::from_millis(2)).unwrap();
            st = g;
        }
        drop(st);

        let res = op();

        let mut st = mu.lock().unwrap();
        st.nisv_active = false;
        st.paused = false;
        ctx.paused.store(false, Ordering::Release);
        cv.notify_all();
        return res;
    }
}

#[cfg(target_os = "linux")]
fn vgic_nisv_mmio(
    vcpu: &VcpuFd,
    ctx: &mut NisvRuntimeCtx<'_>,
    ipa: u64,
    is_write: bool,
    buf: &mut [u8],
) -> Result<bool, String> {
    let width = buf.len();
    let (group, attr, is_64bit, reg_off) = if (GICD_BASE..GICD_BASE + GICD_SIZE).contains(&ipa) {
        let off = (ipa - GICD_BASE) as u32;
        let is_64 = ctx.gic_version == GicVersion::V3
            && (GICD_IROUTER..GICD_IROUTER_END).contains(&off);
        let aligned = if is_64 { off & !7 } else { off & !3 };
        let attr = match ctx.gic_version {
            GicVersion::V2 => {
                ((ctx.cpu_idx as u64) << KVM_DEV_ARM_VGIC_CPUID_SHIFT) | (aligned as u64)
            }
            GicVersion::V3 => aligned as u64,
        };
        (KVM_DEV_ARM_VGIC_GRP_DIST_REGS, attr, is_64, off)
    } else if ctx.gic_version == GicVersion::V2
        && (GICC_BASE..GICC_BASE + GICC_SIZE).contains(&ipa)
    {
        let off = (ipa - GICC_BASE) as u32;
        let aligned = off & !3;
        let attr = ((ctx.cpu_idx as u64) << KVM_DEV_ARM_VGIC_CPUID_SHIFT) | (aligned as u64);
        (KVM_DEV_ARM_VGIC_GRP_CPU_REGS, attr, false, off)
    } else if ctx.gic_version == GicVersion::V3 {
        let (gicr_base, gicr_size) = kvm_gicr_layout(ctx.mpidrs.len());
        if !(gicr_base..gicr_base + gicr_size).contains(&ipa) {
            return Ok(false);
        }
        let rel = ipa - gicr_base;
        let frame_idx = (rel / GICR_FRAME_SIZE) as usize;
        let off = (rel % GICR_FRAME_SIZE) as u32;
        let Some(&mpidr) = ctx.mpidrs.get(frame_idx) else {
            return Ok(false);
        };
        let is_64 = matches!(off & !7, GICR_TYPER_OFF | GICR_PROPBASER | GICR_PENDBASER);
        let aligned = if is_64 { off & !7 } else { off & !3 };
        let attr = mpidr_to_vgic_v3_attr(mpidr) | (aligned as u64);
        (KVM_DEV_ARM_VGIC_GRP_REDIST_REGS, attr, is_64, off)
    } else {
        return Ok(false);
    };

    let gic = ctx.gic;
    if is_64bit {
        let shift = ((reg_off & 7) as usize) * 8;
        if is_write {
            let mut val64 = if width == 8 && (reg_off & 7) == 0 {
                u64::from_le_bytes(buf.try_into().unwrap())
            } else {
                let mut cur = 0u64;
                vgic_attr_with_quiesce(vcpu, ctx, || {
                    let mut da = kvm_device_attr {
                        flags: 0,
                        group,
                        attr,
                        addr: (&mut cur as *mut u64) as u64,
                    };
                    unsafe { gic.get_device_attr(&mut da) }
                })
                .map_err(|e| format!("vgic nisv read64 {ipa:#x}: {e}"))?;
                let mask = if width >= 8 {
                    u64::MAX
                } else {
                    ((1u64 << (width * 8)) - 1) << shift
                };
                let mut raw = [0u8; 8];
                raw[..width].copy_from_slice(buf);
                (cur & !mask) | ((u64::from_le_bytes(raw) << shift) & mask)
            };
            vgic_attr_with_quiesce(vcpu, ctx, || {
                gic.set_device_attr(&kvm_device_attr {
                    flags: 0,
                    group,
                    attr,
                    addr: (&mut val64 as *mut u64) as u64,
                })
            })
            .map_err(|e| format!("vgic nisv write64 {ipa:#x}: {e}"))?;
        } else {
            let mut val64 = 0u64;
            vgic_attr_with_quiesce(vcpu, ctx, || {
                let mut da = kvm_device_attr {
                    flags: 0,
                    group,
                    attr,
                    addr: (&mut val64 as *mut u64) as u64,
                };
                unsafe { gic.get_device_attr(&mut da) }
            })
            .map_err(|e| format!("vgic nisv read64 {ipa:#x}: {e}"))?;
            let bytes = (val64 >> shift).to_le_bytes();
            buf.copy_from_slice(&bytes[..width]);
        }
        return Ok(true);
    }

    let shift = ((reg_off & 3) as usize) * 8;
    let is_v2_igroupr = ctx.gic_version == GicVersion::V2
        && group == KVM_DEV_ARM_VGIC_GRP_DIST_REGS
        && (GICD_IGROUPR..GICD_IGROUPR_END).contains(&reg_off);

    if is_write {
        let val32 = if width == 4 && (reg_off & 3) == 0 {
            u32::from_le_bytes(buf.try_into().unwrap())
        } else {
            let mut cur = 0u32;
            let r = vgic_attr_with_quiesce(vcpu, ctx, || {
                let mut da = kvm_device_attr {
                    flags: 0,
                    group,
                    attr,
                    addr: (&mut cur as *mut u32) as u64,
                };
                unsafe { gic.get_device_attr(&mut da) }
            });
            if let Err(e) = r {
                if is_v2_igroupr && matches!(e.errno(), libc::EINVAL | libc::ENXIO) {
                    return Ok(true);
                }
                return Err(format!("vgic nisv rmw read32 {ipa:#x}: {e}"));
            }
            let mask = if width >= 4 {
                u32::MAX
            } else {
                ((1u32 << (width * 8)) - 1) << shift
            };
            let mut raw = [0u8; 4];
            raw[..width].copy_from_slice(buf);
            (cur & !mask) | ((u32::from_le_bytes(raw) << shift) & mask)
        };
        let w = vgic_attr_with_quiesce(vcpu, ctx, || {
            gic.set_device_attr(&kvm_device_attr {
                flags: 0,
                group,
                attr,
                addr: (&val32 as *const u32) as u64,
            })
        });
        if let Err(e) = w {
            if is_v2_igroupr && matches!(e.errno(), libc::EINVAL | libc::ENXIO) {
                return Ok(true);
            }
            return Err(format!("vgic nisv write32 {ipa:#x}: {e}"));
        }
    } else {
        let mut val32 = 0u32;
        let r = vgic_attr_with_quiesce(vcpu, ctx, || {
            let mut da = kvm_device_attr {
                flags: 0,
                group,
                attr,
                addr: (&mut val32 as *mut u32) as u64,
            };
            unsafe { gic.get_device_attr(&mut da) }
        });
        if let Err(e) = r {
            if is_v2_igroupr && matches!(e.errno(), libc::EINVAL | libc::ENXIO) {
                buf.fill(0);
                return Ok(true);
            }
            return Err(format!("vgic nisv read32 {ipa:#x}: {e}"));
        }
        let bytes = (val32 >> shift).to_le_bytes();
        buf.copy_from_slice(&bytes[..width]);
    }
    Ok(true)
}

#[cfg(target_os = "linux")]
fn handle_arm_nisv_exit(vcpu: &mut VcpuFd, mut ctx: NisvRuntimeCtx<'_>) -> Result<(), String> {
    let (esr_iss, fault_ipa) = unsafe {
        let nisv = vcpu.get_kvm_run().__bindgen_anon_1.arm_nisv;
        (nisv.esr_iss, nisv.fault_ipa)
    };
    let pc = get_reg_u64(vcpu, REG_PC).map_err(|e| format!("read PC: {e}"))?;
    let sctlr = get_reg_u64(vcpu, SYSREG_SCTLR_EL1).map_err(|e| format!("read SCTLR_EL1: {e}"))?;
    let tcr = get_reg_u64(vcpu, SYSREG_TCR_EL1).map_err(|e| format!("read TCR_EL1: {e}"))?;
    let ttbr0 = get_reg_u64(vcpu, SYSREG_TTBR0_EL1).map_err(|e| format!("read TTBR0_EL1: {e}"))?;
    let ttbr1 = get_reg_u64(vcpu, SYSREG_TTBR1_EL1).map_err(|e| format!("read TTBR1_EL1: {e}"))?;

    let mem = ctx.mem;
    let pc_gpa = translate_arm64_va(pc, sctlr, tcr, ttbr0, ttbr1, |pa| {
        let mut b = [0u8; 8];
        mem.read_slice(pa, &mut b).ok()?;
        Some(u64::from_le_bytes(b))
    })
    .ok_or_else(|| {
        format!("cannot translate faulting PC {pc:#x} (ipa={fault_ipa:#x}, esr_iss={esr_iss:#x})")
    })?;

    let mut insn_bytes = [0u8; 4];
    mem.read_slice(pc_gpa, &mut insn_bytes)
        .map_err(|e| format!("read insn at pc_gpa={pc_gpa:#x}: {e}"))?;
    let insn = u32::from_le_bytes(insn_bytes);
    let dec = decode_arm64_nisv_insn(insn).ok_or_else(|| {
        format!(
            "unsupported insn {insn:#010x} at PC={pc:#x} (ipa={fault_ipa:#x}, esr_iss={esr_iss:#x})"
        )
    })?;

    let width = dec.width as usize;
    let mut regs_to_op = [dec.rt, 0u8];
    let n_ops = if let Some(rt2) = dec.rt2 {
        regs_to_op[1] = rt2;
        2usize
    } else {
        1usize
    };

    for (idx, &rt) in regs_to_op.iter().enumerate().take(n_ops) {
        let ipa = fault_ipa
            .checked_add((idx * width) as u64)
            .ok_or_else(|| format!("NISV IPA overflow at {fault_ipa:#x}"))?;
        let mut data = [0u8; 8];
        match dec.kind {
            NisvKind::Store => {
                let val = if rt == 31 {
                    0u64
                } else {
                    get_reg_u64(vcpu, arm64_x_reg(rt))
                        .map_err(|e| format!("read x{rt}: {e}"))?
                };
                data.copy_from_slice(&val.to_le_bytes());
                if !vgic_nisv_mmio(vcpu, &mut ctx, ipa, true, &mut data[..width])? {
                    ctx.mmio.write(ipa, &data[..width]);
                }
            }
            NisvKind::Load { sign_extend_bits } => {
                if !vgic_nisv_mmio(vcpu, &mut ctx, ipa, false, &mut data[..width])? {
                    ctx.mmio.read(ipa, &mut data[..width]);
                }
                if rt != 31 {
                    let raw = u64::from_le_bytes(data);
                    let extended = sign_extend_nisv(raw, dec.width, sign_extend_bits);
                    set_reg_u64(vcpu, arm64_x_reg(rt), extended)
                        .map_err(|e| format!("write x{rt}: {e}"))?;
                }
            }
        }
    }

    if let Some(delta) = dec.writeback {
        let rn_reg = if dec.rn == 31 {
            REG_SP
        } else {
            arm64_x_reg(dec.rn)
        };
        let rn_val = get_reg_u64(vcpu, rn_reg).map_err(|e| format!("read rn x{}: {e}", dec.rn))?;
        let next_rn = rn_val.wrapping_add(delta as u64);
        set_reg_u64(vcpu, rn_reg, next_rn).map_err(|e| format!("write rn x{}: {e}", dec.rn))?;
    }

    set_reg_u64(vcpu, REG_PC, pc.wrapping_add(4)).map_err(|e| format!("advance PC: {e}"))?;
    Ok(())
}
