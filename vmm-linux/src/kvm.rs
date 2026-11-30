#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::io::{BufRead, BufReader, Write};
#[cfg(target_os = "linux")]
use std::mem::offset_of;
#[cfg(target_os = "linux")]
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
#[cfg(target_os = "linux")]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "linux")]
use std::sync::{Arc, Condvar, Mutex};
#[cfg(target_os = "linux")]
use std::thread;
#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(target_os = "linux")]
use kvm_bindings::{
    kvm_create_device, kvm_device_attr, kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_V2,
    kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_V3, kvm_mp_state, kvm_regs,
    kvm_userspace_memory_region, kvm_vcpu_init, user_pt_regs, RegList, KVM_ARM_IRQ_NUM_MASK,
    KVM_ARM_IRQ_TYPE_SHIFT, KVM_ARM_IRQ_TYPE_SPI, KVM_ARM_VCPU_POWER_OFF, KVM_ARM_VCPU_PSCI_0_2,
    KVM_DEV_ARM_VGIC_CPUID_SHIFT, KVM_DEV_ARM_VGIC_CTRL_INIT, KVM_DEV_ARM_VGIC_GRP_ADDR,
    KVM_DEV_ARM_VGIC_GRP_CPU_REGS, KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS, KVM_DEV_ARM_VGIC_GRP_CTRL,
    KVM_DEV_ARM_VGIC_GRP_DIST_REGS, KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO,
    KVM_DEV_ARM_VGIC_GRP_NR_IRQS, KVM_DEV_ARM_VGIC_GRP_REDIST_REGS,
    KVM_DEV_ARM_VGIC_SAVE_PENDING_TABLES, KVM_DEV_ARM_VGIC_V3_MPIDR_SHIFT, KVM_REG_ARM64,
    KVM_REG_ARM64_SYSREG, KVM_REG_ARM64_SYSREG_CRM_MASK, KVM_REG_ARM64_SYSREG_CRM_SHIFT,
    KVM_REG_ARM64_SYSREG_CRN_MASK, KVM_REG_ARM64_SYSREG_CRN_SHIFT,
    KVM_REG_ARM64_SYSREG_OP0_MASK, KVM_REG_ARM64_SYSREG_OP0_SHIFT,
    KVM_REG_ARM64_SYSREG_OP1_MASK, KVM_REG_ARM64_SYSREG_OP1_SHIFT,
    KVM_REG_ARM64_SYSREG_OP2_MASK, KVM_REG_ARM64_SYSREG_OP2_SHIFT, KVM_REG_ARM_COPROC_MASK,
    KVM_REG_ARM_CORE, KVM_REG_ARM_DEMUX, KVM_REG_ARM_FW, KVM_REG_ARM_FW_FEAT_BMAP,
    KVM_REG_SIZE_MASK, KVM_REG_SIZE_SHIFT, KVM_REG_SIZE_U64, KVM_SYSTEM_EVENT_RESET,
    KVM_SYSTEM_EVENT_SHUTDOWN, KVM_VGIC_V2_ADDR_TYPE_CPU, KVM_VGIC_V2_ADDR_TYPE_DIST,
    KVM_VGIC_V3_ADDR_TYPE_DIST, KVM_VGIC_V3_ADDR_TYPE_REDIST,
};
#[cfg(target_os = "linux")]
use kvm_ioctls::{DeviceFd, Kvm, VcpuExit, VcpuFd, VmFd};

#[cfg(target_os = "linux")]
use crate::affinity::pin_current_thread;
#[cfg(target_os = "linux")]
use crate::boot::{
    read_urandom_seed, EcamLayout, GicVersion, FDT_GPA, GICC_BASE, GICC_SIZE, GICD_BASE, GICD_SIZE,
    GICR_BASE, GICR_SIZE,
};
#[cfg(target_os = "linux")]
use crate::irq::{SpiBackend, SpiMux};
#[cfg(target_os = "linux")]
use crate::memory::GuestMemory;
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
    compute_fork_cntvct, current_host_page_size, validate_snapshot_dir, DevicesSnapshot, HotSet,
    SnapshotMeta, VcpuReg, VcpuSnapshot, VgicSnapshot, VmSnapshot, ARCH_AARCH64,
    DEFAULT_HOTSET_MAX_BYTES, HOTSET_FILE_NAME, MAX_HOTSET_EXTENTS, RAM_FILE_NAME, STATE_FILE_NAME,
};
#[cfg(target_os = "linux")]
use crate::virtio::blk::VirtioBlk;
#[cfg(target_os = "linux")]
use crate::virtio::metal::{Bar4SliceMapper, ShmBacking, ShmDirtySync, VirtioMetal};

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
const SYSREG_MPIDR_EL1: u64 = arm64_sys_reg(3, 0, 0, 0, 5);
#[cfg(target_os = "linux")]
const SYSREG_ID_AA64MMFR0_EL1: u64 = arm64_sys_reg(3, 0, 0, 7, 0);
#[cfg(target_os = "linux")]
const SYSREG_SCTLR_EL1: u64 = arm64_sys_reg(3, 0, 1, 0, 0);
#[cfg(target_os = "linux")]
const SYSREG_TTBR0_EL1: u64 = arm64_sys_reg(3, 0, 2, 0, 0);
#[cfg(target_os = "linux")]
const SYSREG_TTBR1_EL1: u64 = arm64_sys_reg(3, 0, 2, 0, 1);
#[cfg(target_os = "linux")]
const SYSREG_TCR_EL1: u64 = arm64_sys_reg(3, 0, 2, 0, 2);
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
    pub allow_snapshot: bool,
    pub mem: Arc<GuestMemory>,
    pub ecam: EcamLayout,
    pub guest_mac: [u8; 6],
    pub disk_sizes: Vec<u64>,
    pub root_blk: Option<Arc<VirtioBlk>>,
    pub spi_mux: Arc<SpiMux>,
    pub pl011: Arc<Pl011>,
    pub pl031: Arc<Pl031>,
    pub pci_bus: Arc<PciBus>,
    pub ready_fd: Option<OwnedFd>,
    pub ready_msg: &'static str,
    pub metal: Option<Arc<VirtioMetal>>,
}

#[cfg(target_os = "linux")]
struct PauseState {
    paused: bool,
    nisv_active: bool,
    parked: usize,
    capture_epoch: u64,
    captured: usize,
    vcpu_snaps: Vec<Option<Result<VcpuSnapshot, String>>>,
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub struct KvmVm {
    vcpus: Vec<VcpuFd>,
    gic: DeviceFd,
    gic_version: GicVersion,
    vm: Arc<VmFd>,
    _kvm: Kvm,
    _mem: Option<Arc<GuestMemory>>,
    mpidrs: Vec<u64>,
    id_aa64mmfr0_el1: u64,
    ipa_bits: u32,
    manual_dirty_clear: bool,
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
        self._mem = Some(mem);
        Ok(())
    }

    /// Batch-populates KVM Stage-2 mappings for working-set hot extents via `KVM_PRE_FAULT_MEMORY`
    /// (Linux 6.12+ ARM64). Gracefully returns 0 on kernels without support.
    pub fn prefault_hotset(&self, hotset: &HotSet) -> usize {
        if hotset.extents.is_empty() {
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
        let mut prefaulted_extents = 0usize;
        for ext in &hotset.extents {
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
        if num_cpus == 0 || num_cpus > 32 {
            return Err(format!("invalid vCPU count {num_cpus} (must be 1..=32)"));
        }

        let kvm = Kvm::new().map_err(|e| format!("open /dev/kvm: {e}"))?;
        let api = kvm.get_api_version();
        if api != KVM_API_VERSION {
            return Err(format!(
                "unsupported KVM API version {api} (expected {KVM_API_VERSION})"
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
                id_aa64mmfr0_el1 = get_reg_u64(&vcpu, SYSREG_ID_AA64MMFR0_EL1)
                    .map_err(|e| format!("read vcpu0 ID_AA64MMFR0_EL1: {e}"))?;
            }
            vcpus.push(vcpu);
        }

        let (gic, gic_version) = Self::init_vgic(&vm, num_cpus)?;
        if let Some(want) = expected_gic {
            if gic_version != want {
                return Err(format!(
                    "snapshot requires {want:?}, but host KVM created {gic_version:?}"
                ));
            }
        }

        Ok(Self {
            vcpus,
            gic,
            gic_version,
            vm,
            _kvm: kvm,
            _mem: mem,
            mpidrs,
            id_aa64mmfr0_el1,
            ipa_bits,
            manual_dirty_clear,
        })
    }

    fn init_vgic(vm: &VmFd, num_cpus: usize) -> Result<(DeviceFd, GicVersion), String> {
        let mut dev_v3 = kvm_create_device {
            type_: kvm_device_type_KVM_DEV_TYPE_ARM_VGIC_V3,
            fd: 0,
            flags: 0,
        };
        match vm.create_device(&mut dev_v3) {
            Ok(gic) => {
                Self::configure_vgic_v3(&gic)?;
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

    fn configure_vgic_v3(gic: &DeviceFd) -> Result<(), String> {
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

        let redist_addr = GICR_BASE;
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
        let vcpu0_timer_cnt = snap
            .vcpus
            .first()
            .and_then(|v| v.regs.iter().find(|r| r.id == REG_TIMER_CNTVCT_EL0))
            .and_then(|r| <[u8; 8]>::try_from(r.data.as_slice()).ok())
            .map(u64::from_le_bytes)
            .map(|saved| compute_fork_cntvct(saved, jitter));

        for (idx, (vcpu, v_snap)) in self.vcpus.iter().zip(snap.vcpus.iter()).enumerate() {
            restore_vcpu_state(vcpu, v_snap, idx, vcpu0_timer_cnt)?;
        }
        restore_vgic_state(&self.gic, self.gic_version, &self.mpidrs, &snap.vgic)?;
        Ok(())
    }

    pub fn run<FP, FR>(
        self,
        mmio: Arc<MmioBus>,
        pin_cpus: &[usize],
        sig_fd: &OwnedFd,
        snap_ctx: SnapshotContext,
        on_pause: FP,
        on_resume: FR,
    ) -> Result<(), String>
    where
        FP: Fn(),
        FR: Fn(),
    {
        install_kick_signal_handler();
        let wake_fd = Arc::new(create_eventfd()?);
        let mut ready_fd = snap_ctx.ready_fd;
        let ctrl_listener = match snap_ctx.control_sock {
            Some(ref p) => Some(bind_control_socket(p)?),
            None => None,
        };
        struct SockCleanup(Option<PathBuf>);
        impl Drop for SockCleanup {
            fn drop(&mut self) {
                if let Some(ref p) = self.0 {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
        let _sock_cleanup = SockCleanup(snap_ctx.control_sock.clone());

        let num_vcpus = self.vcpus.len();
        let gic = Arc::new(self.gic);
        let gic_version = self.gic_version;
        let mpidrs: Arc<[u64]> = Arc::from(self.mpidrs);
        let ipa_bits = self.ipa_bits;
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
            }),
            Condvar::new(),
        ));
        let tids: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::with_capacity(num_vcpus)));
        let alive = Arc::new((Mutex::new(0usize), Condvar::new()));
        let first_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

        struct TidGuard {
            tid: usize,
            tids: Arc<Mutex<Vec<usize>>>,
            alive: Arc<(Mutex<usize>, Condvar)>,
        }
        impl Drop for TidGuard {
            fn drop(&mut self) {
                self.tids.lock().unwrap().retain(|&t| t != self.tid);
                let mut count = self.alive.0.lock().unwrap();
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.alive.1.notify_all();
                }
            }
        }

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
            let pin_target = if pin_cpus.is_empty() {
                None
            } else {
                Some(pin_cpus[cpu_idx % pin_cpus.len()])
            };

            *alive.0.lock().unwrap() += 1;
            let spawn_res = thread::Builder::new()
                .name(format!("vcpu-{cpu_idx}"))
                .spawn(move || {
                    if let Some(host_cpu) = pin_target {
                        let _ = pin_current_thread(&[host_cpu]);
                    }
                    let my_tid = unsafe { libc::pthread_self() as usize };
                    t_tids.lock().unwrap().push(my_tid);
                    let _guard = TidGuard {
                        tid: my_tid,
                        tids: Arc::clone(&t_tids),
                        alive: Arc::clone(&t_alive),
                    };

                    if let Err(msg) = configure_vcpu_signal_mask(&vcpu) {
                        let mut slot = t_first_err.lock().unwrap();
                        if slot.is_none() {
                            *slot = Some(format!("vcpu{cpu_idx}: {msg}"));
                        }
                        signal_shutdown(&t_shutdown, &t_tids, wake_fd_thread.as_raw_fd(), my_tid);
                        return;
                    }

                    let mut last_capture_epoch = 0u64;
                    while !t_shutdown.load(Ordering::Acquire) {
                        if t_paused.load(Ordering::Acquire) {
                            let (mu, cv) = &*t_pause_sync;
                            let mut st = mu.lock().unwrap();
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
                    signal_ready_fd(ready_fd.take(), &format!("ERR spawn vcpu-{cpu_idx}: {e}\n"));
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
        let do_pause = |is_paused: &mut bool| {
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
            drop(st);
            if !shutdown.load(Ordering::Acquire) {
                on_pause();
                *is_paused = true;
            }
        };
        let do_resume = |is_paused: &mut bool| {
            if !*is_paused {
                return;
            }
            if !shutdown.load(Ordering::Acquire) {
                on_resume();
            }
            paused.store(false, Ordering::Release);
            let (mu, cv) = &*pause_sync;
            let mut st = mu.lock().unwrap();
            st.paused = false;
            cv.notify_all();
            drop(st);
            *is_paused = false;
        };

        let do_snapshot = |dir_str: &str, is_paused: bool| -> Result<(), String> {
            if !snap_ctx.allow_snapshot {
                return Err("cannot snapshot VM with live virtio-fs shares".to_string());
            }
            if !is_paused {
                return Err("VM must be paused before snapshot".to_string());
            }
            if shutdown.load(Ordering::Acquire) {
                return Err("VM is shutting down".to_string());
            }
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
            };

            let ram_path = dir.join(RAM_FILE_NAME);
            let state_path = dir.join(STATE_FILE_NAME);
            let hotset_path = dir.join(HOTSET_FILE_NAME);
            let hot_extents = snap_ctx
                .mem
                .collect_hot_extents(DEFAULT_HOTSET_MAX_BYTES, MAX_HOTSET_EXTENTS);
            let nonzero_pages = snap_ctx.mem.save_sparse(&ram_path)?;

            if let Some(ref blk) = snap_ctx.root_blk {
                if blk.is_ephemeral() {
                    let cow_dst = dir.join("disk.cow");
                    if let Err(e) = blk.promote_to_cow2(&cow_dst) {
                        let _ = std::fs::remove_file(&ram_path);
                        return Err(format!("promote ephemeral root disk: {e}"));
                    }
                }
            }

            if !hot_extents.is_empty() {
                let hotset = HotSet {
                    extents: hot_extents,
                };
                if let Err(e) = hotset.write_to_file(&hotset_path) {
                    let _ = std::fs::remove_file(&ram_path);
                    let _ = std::fs::remove_file(dir.join("disk.cow"));
                    return Err(e);
                }
            }

            if let Some(ref metal) = snap_ctx.metal {
                if let Err(e) = metal.checkpoint_to_dir(&dir) {
                    let _ = std::fs::remove_file(&ram_path);
                    let _ = std::fs::remove_file(&hotset_path);
                    let _ = std::fs::remove_file(dir.join("disk.cow"));
                    return Err(format!("checkpoint live GPU state: {e}"));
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
                    guest_mac: snap_ctx.guest_mac,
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
            if dst_str.is_empty() || dst_str.contains('\0') || dst_str.contains('\n') || dst_str.contains('\r') {
                return Err("invalid promote disk destination path".to_string());
            }
            let p = Path::new(dst_str);
            if !p.is_absolute() {
                return Err("promote disk destination must be absolute".to_string());
            }
            for comp in p.components() {
                if matches!(comp, std::path::Component::ParentDir) {
                    return Err("promote disk destination must not contain '..'".to_string());
                }
            }
            let Some(ref blk) = snap_ctx.root_blk else {
                return Err("VM has no root disk attached".to_string());
            };
            blk.promote_to_cow2(p)?;
            Ok(())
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
        if let Some(ref listener) = ctrl_listener {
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
                        libc::SIGUSR1 => do_pause(&mut is_paused),
                        libc::SIGUSR2 => do_resume(&mut is_paused),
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
            if fds.len() > 2 && (fds[2].revents & libc::POLLIN) != 0 {
                if let Some(ref listener) = ctrl_listener {
                    loop {
                        match listener.accept() {
                            Ok((stream, _)) => {
                                handle_control_client(
                                    stream,
                                    &mut is_paused,
                                    &do_pause,
                                    &do_resume,
                                    &do_snapshot,
                                    &do_promote_disk,
                                    snap_ctx.metal.as_ref(),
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
fn bind_control_socket(path: &Path) -> Result<UnixListener, String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_socket() {
            let _ = std::fs::remove_file(path);
        } else {
            return Err(format!(
                "control socket path '{}' exists and is not a socket",
                path.display()
            ));
        }
    }
    let old_mask = unsafe { libc::umask(0o177) };
    let bind_res = UnixListener::bind(path);
    unsafe {
        libc::umask(old_mask);
    }
    let listener =
        bind_res.map_err(|e| format!("bind control socket '{}': {e}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod control socket '{}': {e}", path.display()))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set control socket nonblocking: {e}"))?;
    Ok(listener)
}

#[cfg(target_os = "linux")]
fn check_peer_uid(stream: &UnixStream) -> bool {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    rc == 0 && len as usize == std::mem::size_of::<libc::ucred>() && cred.uid == unsafe { libc::geteuid() }
}

#[cfg(target_os = "linux")]
fn handle_control_client<FP, FR, FS, FD>(
    mut stream: UnixStream,
    is_paused: &mut bool,
    do_pause: &FP,
    do_resume: &FR,
    do_snapshot: &FS,
    do_promote_disk: &FD,
    metal: Option<&Arc<VirtioMetal>>,
) where
    FP: Fn(&mut bool),
    FR: Fn(&mut bool),
    FS: Fn(&str, bool) -> Result<(), String>,
    FD: Fn(&str, bool) -> Result<(), String>,
{
    if !check_peer_uid(&stream) {
        return;
    }
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let Ok(reader_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(std::io::Read::take(reader_stream, 16384));
    let mut line = String::new();
    let Ok(n) = reader.read_line(&mut line) else {
        return;
    };
    if n == 0 {
        return;
    }
    let reply = if line.contains('\0') {
        "ERR invalid command\n".to_string()
    } else if n >= 16384 && !line.ends_with('\n') {
        "ERR command too long\n".to_string()
    } else {
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed == "PAUSE" {
            do_pause(is_paused);
            if *is_paused {
                "OK\n".to_string()
            } else {
                "ERR failed to pause VM\n".to_string()
            }
        } else if trimmed == "RESUME" {
            do_resume(is_paused);
            "OK\n".to_string()
        } else if trimmed == "STATUS" {
            if *is_paused {
                "OK paused\n".to_string()
            } else {
                "OK running\n".to_string()
            }
        } else if let Some(dir) = trimmed.strip_prefix("SNAPSHOT ") {
            match do_snapshot(dir, *is_paused) {
                Ok(()) => "OK\n".to_string(),
                Err(e) => format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
            }
        } else if let Some(dst) = trimmed.strip_prefix("PROMOTE_DISK ") {
            match do_promote_disk(dst, *is_paused) {
                Ok(()) => "OK\n".to_string(),
                Err(e) => format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
            }
        } else if trimmed == "GPU_LS" {
            match metal {
                Some(m) => format!("OK {}\n", m.list_slots_json()),
                None => "OK []\n".to_string(),
            }
        } else if trimmed.starts_with("GPU_ATTACH") || trimmed.starts_with("GPU_DETACH") {
            let Some(m) = metal else {
                let _ = stream.write_all(b"ERR virtio-metal device is not available on this VM\n");
                let _ = stream.flush();
                return;
            };
            let m_clone = Arc::clone(m);
            let cmd = trimmed.to_string();
            let _ = stream.set_write_timeout(Some(Duration::from_secs(300)));
            let spawn_res = thread::Builder::new()
                .name("gpu-ctrl".to_string())
                .spawn(move || {
                    let out = match m_clone.handle_control_command(&cmd) {
                        Ok(json) => format!("OK {json}\n"),
                        Err(e) => format!("ERR {}\n", e.replace(['\r', '\n'], " ")),
                    };
                    let _ = stream.write_all(out.as_bytes());
                    let _ = stream.flush();
                });
            if spawn_res.is_err() {
                // Stream already moved into closure on spawn; nothing left to write.
            }
            return;
        } else {
            "ERR unknown command\n".to_string()
        }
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
fn restore_vcpu_state(
    vcpu: &VcpuFd,
    snap: &VcpuSnapshot,
    cpu_idx: usize,
    vcpu0_timer_cnt: Option<u64>,
) -> Result<(), String> {
    // Pass 1: firmware, demux, and ID/invariant sysregs.
    for reg in &snap.regs {
        if is_id_or_fw_reg(reg.id) {
            set_reg_or_verify_invariant(vcpu, reg.id, &reg.data, true)
                .map_err(|e| format!("vcpu{cpu_idx} pass1: {e}"))?;
        }
    }

    // Pass 2: core, FP/SIMD, and general system registers (excluding timers).
    for reg in &snap.regs {
        if !is_id_or_fw_reg(reg.id) && !is_timer_reg(reg.id) {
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

    match gic_version {
        GicVersion::V3 => {
            // 1. ICFGR first so edge vs level sensitivity is set before LEVEL_INFO / ISPENDR.
            for &(off, val) in &snap.dist_u32 {
                if is_gic_icfgr(off) {
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64, val)?;
                }
            }
            for &(cpu, off, val) in &snap.redist_u32 {
                if is_gic_icfgr(off) {
                    let attr = mpidr_to_vgic_v3_attr(mpidr_for(cpu)?) | (off as u64);
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_REDIST_REGS, attr, val)?;
                }
            }

            // 2. General Distributor & Redistributor config (excluding GICD_CTLR and pend/active).
            for &(off, val) in &snap.dist_u32 {
                if off != GICD_CTLR && !is_gic_icfgr(off) && !is_gic_pend_or_active(off) {
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64, val)?;
                }
            }
            for &(off, val) in &snap.dist_u64 {
                gic_set_u64(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64, val)?;
            }
            for &(cpu, off, val) in &snap.redist_u64 {
                let attr = mpidr_to_vgic_v3_attr(mpidr_for(cpu)?) | (off as u64);
                gic_set_u64(gic, KVM_DEV_ARM_VGIC_GRP_REDIST_REGS, attr, val)?;
            }
            for &(cpu, off, val) in &snap.redist_u32 {
                if !is_gic_icfgr(off) && !is_gic_pend_or_active(off) {
                    let attr = mpidr_to_vgic_v3_attr(mpidr_for(cpu)?) | (off as u64);
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_REDIST_REGS, attr, val)?;
                }
            }

            // 3. Line levels (PPIs + SPIs).
            for &(cpu, lvl) in &snap.level_ppi {
                let attr = mpidr_to_vgic_v3_attr(mpidr_for(cpu)?);
                gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO, attr, lvl)?;
            }
            for &(base, lvl) in &snap.level_spi {
                gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO, base as u64, lvl)?;
            }

            // 4. Pending & active bits.
            for &(off, val) in &snap.dist_u32 {
                if is_gic_pend_or_active(off) {
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64, val)?;
                }
            }
            for &(cpu, off, val) in &snap.redist_u32 {
                if is_gic_pend_or_active(off) {
                    let attr = mpidr_to_vgic_v3_attr(mpidr_for(cpu)?) | (off as u64);
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_REDIST_REGS, attr, val)?;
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
                let attr = mpidr_to_vgic_v3_attr(mpidr_for(cpu)?) | (enc as u64);
                gic_set_u64(gic, KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS, attr, val)?;
            }
        }
        GicVersion::V2 => {
            // 1. ICFGR first.
            for &(off, val) in &snap.dist_u32 {
                if is_gic_icfgr(off) {
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64, val)?;
                }
            }
            for &(cpu, off, val) in &snap.gicv2_banked_dist {
                if is_gic_icfgr(off) {
                    let attr = ((cpu as u64) << KVM_DEV_ARM_VGIC_CPUID_SHIFT) | (off as u64);
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, attr, val)?;
                }
            }

            // 2. General Distributor registers (excluding GICD_CTLR and pend/active/SGIR).
            for &(off, val) in &snap.dist_u32 {
                if off != GICD_CTLR && !is_gic_icfgr(off) && !is_gic_pend_or_active(off) {
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64, val)?;
                }
            }
            for &(cpu, off, val) in &snap.gicv2_banked_dist {
                if !is_gic_icfgr(off) && !is_gic_pend_or_active(off) {
                    let attr = ((cpu as u64) << KVM_DEV_ARM_VGIC_CPUID_SHIFT) | (off as u64);
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, attr, val)?;
                }
            }

            // 3. Line levels.
            for &(cpu, lvl) in &snap.level_ppi {
                let attr = (cpu as u64) << KVM_DEV_ARM_VGIC_CPUID_SHIFT;
                gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO, attr, lvl)?;
            }
            for &(base, lvl) in &snap.level_spi {
                gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO, base as u64, lvl)?;
            }

            // 4. Pending, active, and SGI pending bits.
            for &(off, val) in &snap.dist_u32 {
                if is_gic_pend_or_active(off) {
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64, val)?;
                }
            }
            for &(cpu, off, val) in &snap.gicv2_banked_dist {
                if is_gic_pend_or_active(off) {
                    let attr = ((cpu as u64) << KVM_DEV_ARM_VGIC_CPUID_SHIFT) | (off as u64);
                    gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, attr, val)?;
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
                let attr = ((cpu as u64) << KVM_DEV_ARM_VGIC_CPUID_SHIFT) | (off as u64);
                gic_set_u32(gic, KVM_DEV_ARM_VGIC_GRP_CPU_REGS, attr, val)?;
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
fn kick_all_vcpus(tids: &Mutex<Vec<usize>>, skip: Option<usize>) {
    let kick = vcpu_kick_sig();
    let list = tids.lock().unwrap();
    for &tid in list.iter() {
        if skip == Some(tid) {
            continue;
        }
        unsafe {
            libc::pthread_kill(tid as libc::pthread_t, kick);
        }
    }
}

#[cfg(target_os = "linux")]
fn signal_shutdown(
    shutdown: &AtomicBool,
    tids: &Mutex<Vec<usize>>,
    wake_fd: libc::c_int,
    self_tid: usize,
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

// ============================================================================
// ARM64 NISV (ISV=0) MMIO Instruction Decoder & Stage-1 Page-Table Walker
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NisvKind {
    Load { sign_extend_bits: Option<u8> },
    Store,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NisvInsn {
    pub kind: NisvKind,
    pub width: u8,
    pub rt: u8,
    pub rt2: Option<u8>,
    pub rn: u8,
    pub writeback: Option<i64>,
}

#[allow(dead_code)]
pub(crate) fn decode_arm64_nisv_insn(insn: u32) -> Option<NisvInsn> {
    let op29_27 = (insn >> 27) & 0x7;
    let v_bit = (insn >> 26) & 0x1;
    if v_bit != 0 {
        return None;
    }

    // Class 1: Load/Store single register (post-index, pre-index, unscaled, unpriv, reg, unsigned)
    if op29_27 == 0b111 {
        let size = ((insn >> 30) & 0x3) as u8;
        let width = 1u8 << size;
        let op25_24 = (insn >> 24) & 0x3;
        let opc = ((insn >> 22) & 0x3) as u8;
        let kind = match (size, opc) {
            (_, 0) => NisvKind::Store,
            (_, 1) => NisvKind::Load {
                sign_extend_bits: None,
            },
            (0..=2, 2) => NisvKind::Load {
                sign_extend_bits: Some(64),
            },
            (0..=1, 3) => NisvKind::Load {
                sign_extend_bits: Some(32),
            },
            _ => return None,
        };
        let rn = ((insn >> 5) & 0x1f) as u8;
        let rt = (insn & 0x1f) as u8;
        let writeback = match op25_24 {
            0b00 => {
                if ((insn >> 21) & 1) == 0 {
                    let imm9_raw = ((insn >> 12) & 0x1ff) as i16;
                    let imm9 = ((imm9_raw << 7) >> 7) as i64;
                    match (insn >> 10) & 0x3 {
                        0b01 | 0b11 => Some(imm9),
                        0b00 | 0b10 => None,
                        _ => unreachable!(),
                    }
                } else if ((insn >> 10) & 0x3) == 0b10 {
                    None
                } else {
                    return None;
                }
            }
            0b01 => None,
            _ => return None,
        };
        return Some(NisvInsn {
            kind,
            width,
            rt,
            rt2: None,
            rn,
            writeback,
        });
    }

    // Class 2: Load/Store register pair (LDP/STP/LDNP/STNP/LDPSW)
    if op29_27 == 0b101 {
        let opc = ((insn >> 30) & 0x3) as u8;
        let l_bit = (insn >> 22) & 0x1;
        let (width, kind) = match (opc, l_bit) {
            (0b00, 0) => (4u8, NisvKind::Store),
            (0b00, 1) => (
                4u8,
                NisvKind::Load {
                    sign_extend_bits: None,
                },
            ),
            (0b01, 1) => (
                4u8,
                NisvKind::Load {
                    sign_extend_bits: Some(64),
                },
            ),
            (0b10, 0) => (8u8, NisvKind::Store),
            (0b10, 1) => (
                8u8,
                NisvKind::Load {
                    sign_extend_bits: None,
                },
            ),
            _ => return None,
        };
        let mode = (insn >> 23) & 0x7;
        let writeback = match mode {
            0b000 | 0b010 => None,
            0b001 | 0b011 => {
                let imm7_raw = ((insn >> 15) & 0x7f) as i8;
                let imm7 = ((imm7_raw << 1) >> 1) as i64;
                Some(imm7 * (width as i64))
            }
            _ => return None,
        };
        let rt2 = ((insn >> 10) & 0x1f) as u8;
        let rn = ((insn >> 5) & 0x1f) as u8;
        let rt = (insn & 0x1f) as u8;
        return Some(NisvInsn {
            kind,
            width,
            rt,
            rt2: Some(rt2),
            rn,
            writeback,
        });
    }

    None
}

#[allow(dead_code)]
pub(crate) fn sign_extend_nisv(val: u64, width: u8, sign_extend_bits: Option<u8>) -> u64 {
    let bits = (width as u32) * 8;
    let masked = if bits >= 64 {
        val
    } else {
        val & ((1u64 << bits) - 1)
    };
    match sign_extend_bits {
        None => masked,
        Some(64) => {
            if bits >= 64 {
                masked
            } else {
                let shift = 64 - bits;
                ((masked << shift) as i64 >> shift) as u64
            }
        }
        Some(32) => {
            let shift = 32 - bits.min(32);
            let s32 = ((masked as u32) << shift) as i32 >> shift;
            (s32 as u32) as u64
        }
        _ => masked,
    }
}

#[allow(dead_code)]
pub(crate) fn translate_arm64_va<F>(
    va: u64,
    sctlr_el1: u64,
    tcr_el1: u64,
    ttbr0_el1: u64,
    ttbr1_el1: u64,
    mut read_u64: F,
) -> Option<u64>
where
    F: FnMut(u64) -> Option<u64>,
{
    if (sctlr_el1 & 1) == 0 {
        return Some(va);
    }

    let is_upper = ((va >> 55) & 1) != 0;
    let (ttbr, txsz, granule_shift) = if is_upper {
        let t1sz = ((tcr_el1 >> 16) & 0x3f) as u32;
        let tg1 = (tcr_el1 >> 30) & 0x3;
        let gs = match tg1 {
            1 => 14u32, // 16 KiB
            2 => 12u32, // 4 KiB
            3 => 16u32, // 64 KiB
            _ => return None,
        };
        (ttbr1_el1, t1sz, gs)
    } else {
        let t0sz = (tcr_el1 & 0x3f) as u32;
        let tg0 = (tcr_el1 >> 14) & 0x3;
        let gs = match tg0 {
            0 => 12u32, // 4 KiB
            1 => 16u32, // 64 KiB
            2 => 14u32, // 16 KiB
            _ => return None,
        };
        (ttbr0_el1, t0sz, gs)
    };

    if !(16..=48).contains(&txsz) {
        return None;
    }
    let ia_bits = 64 - txsz;
    if ia_bits <= granule_shift {
        return None;
    }
    let bits_per_level = granule_shift - 3;
    let levels_needed = (ia_bits - granule_shift).div_ceil(bits_per_level);
    if levels_needed == 0 || levels_needed > 4 {
        return None;
    }
    let start_level = 4 - levels_needed;

    const PA_MASK: u64 = 0x0000_ffff_ffff_ffff;
    let page_mask = (1u64 << granule_shift) - 1;
    let first_shift = granule_shift + (3 - start_level) * bits_per_level;
    let top_bits = ia_bits.saturating_sub(first_shift);
    let top_align = ((1u64 << top_bits) * 8).max(64);
    let mut table_pa = (ttbr & PA_MASK) & !(top_align - 1);

    for lvl in start_level..=3 {
        let shift = granule_shift + (3 - lvl) * bits_per_level;
        let idx_bits = if lvl == start_level {
            top_bits
        } else {
            bits_per_level
        };
        let idx = (va >> shift) & ((1u64 << idx_bits) - 1);
        let desc = read_u64(table_pa.checked_add(idx * 8)?)?;
        let desc_type = desc & 0x3;
        if lvl < 3 {
            match desc_type {
                0b01 => {
                    let block_mask = (1u64 << shift) - 1;
                    let out_pa = (desc & PA_MASK) & !block_mask;
                    return Some(out_pa | (va & block_mask));
                }
                0b11 => {
                    table_pa = (desc & PA_MASK) & !page_mask;
                }
                _ => return None,
            }
        } else {
            if desc_type != 0b11 {
                return None;
            }
            let out_pa = (desc & PA_MASK) & !page_mask;
            return Some(out_pa | (va & page_mask));
        }
    }
    None
}

#[cfg(target_os = "linux")]
struct NisvRuntimeCtx<'a> {
    cpu_idx: usize,
    my_tid: usize,
    gic: &'a DeviceFd,
    gic_version: GicVersion,
    mpidrs: &'a [u64],
    mem: &'a GuestMemory,
    mmio: &'a MmioBus,
    shutdown: &'a AtomicBool,
    paused: &'a AtomicBool,
    pause_sync: &'a (Mutex<PauseState>, Condvar),
    tids: &'a Mutex<Vec<usize>>,
    alive: &'a (Mutex<usize>, Condvar),
    last_capture_epoch: &'a mut u64,
}

#[cfg(target_os = "linux")]
const GICR_FRAME_SIZE: u64 = 0x20000;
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
    } else if ctx.gic_version == GicVersion::V3
        && (GICR_BASE..GICR_BASE + GICR_SIZE).contains(&ipa)
    {
        let rel = ipa - GICR_BASE;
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

#[cfg(test)]
mod nisv_tests {
    use super::*;

    #[test]
    fn decode_darwin_o2_gic_post_index_store() {
        // Real hardware crash instruction from Darwin -O2 PDArmGICController::initGIC:
        // str w10, [x8], #4  -> 0xb800450a
        let dec = decode_arm64_nisv_insn(0xb800_450a).expect("decode str w10, [x8], #4");
        assert_eq!(
            dec,
            NisvInsn {
                kind: NisvKind::Store,
                width: 4,
                rt: 10,
                rt2: None,
                rn: 8,
                writeback: Some(4),
            }
        );

        // Pre-index negative store: str x3, [x9, #-8]! -> 0xf81f8d23
        let pre = decode_arm64_nisv_insn(0xf81f_8d23).expect("decode str x3, [x9, #-8]!");
        assert_eq!(pre.kind, NisvKind::Store);
        assert_eq!(pre.width, 8);
        assert_eq!(pre.rt, 3);
        assert_eq!(pre.rn, 9);
        assert_eq!(pre.writeback, Some(-8));

        // Post-index byte load: ldrb w1, [x2], #1 -> 0x38401441
        let ldrb = decode_arm64_nisv_insn(0x3840_1441).expect("decode ldrb w1, [x2], #1");
        assert_eq!(
            ldrb,
            NisvInsn {
                kind: NisvKind::Load {
                    sign_extend_bits: None
                },
                width: 1,
                rt: 1,
                rt2: None,
                rn: 2,
                writeback: Some(1),
            }
        );

        // Post-index signed halfword load into 64-bit reg: ldrsh x4, [x5], #2 -> 0x788024a4
        let ldrsh = decode_arm64_nisv_insn(0x7880_24a4).expect("decode ldrsh x4, [x5], #2");
        assert_eq!(
            ldrsh.kind,
            NisvKind::Load {
                sign_extend_bits: Some(64)
            }
        );
        assert_eq!(ldrsh.width, 2);
        assert_eq!(ldrsh.writeback, Some(2));
        assert_eq!(sign_extend_nisv(0xfffe, 2, Some(64)), (-2i64) as u64);
        assert_eq!(sign_extend_nisv(0xfffe, 2, Some(32)), 0xffff_fffe);

        // Post-index store pair: stp w0, w1, [x2], #8 -> 0x28810440
        let stp = decode_arm64_nisv_insn(0x2881_0440).expect("decode stp w0, w1, [x2], #8");
        assert_eq!(stp.kind, NisvKind::Store);
        assert_eq!(stp.width, 4);
        assert_eq!(stp.rt, 0);
        assert_eq!(stp.rt2, Some(1));
        assert_eq!(stp.rn, 2);
        assert_eq!(stp.writeback, Some(8));
    }

    #[test]
    fn translate_va_16k_darwin_ttbr1_and_4k_ttbr0() {
        // MMU disabled returns identity VA
        assert_eq!(translate_arm64_va(0x4020_0000, 0, 0, 0, 0, |_| None), Some(0x4020_0000));

        // 16 KiB granule, T1SZ=17 (47-bit VA, Darwin kernel TTBR1_EL1):
        // start_level=1 (bits 46..36), L2 (bits 35..25), L3 (bits 24..14), off (bits 13..0)
        let va: u64 = 0xffff_fe00_060f_4c78;
        let t1sz: u64 = 17;
        let tg1_16k: u64 = 1;
        let tcr = (t1sz << 16) | (tg1_16k << 30);
        let l1_pa: u64 = 0x4100_0000;
        let l2_pa: u64 = 0x4100_4000;
        let l3_pa: u64 = 0x4100_8000;
        let page_pa: u64 = 0x4200_4000;

        let l1_idx = (va >> 36) & 0x7ff;
        let l2_idx = (va >> 25) & 0x7ff;
        let l3_idx = (va >> 14) & 0x7ff;

        let pa = translate_arm64_va(va, 1, tcr, 0, l1_pa, |addr| {
            if addr == l1_pa + l1_idx * 8 {
                Some(l2_pa | 0x3)
            } else if addr == l2_pa + l2_idx * 8 {
                Some(l3_pa | 0x3)
            } else if addr == l3_pa + l3_idx * 8 {
                Some(page_pa | 0x3)
            } else {
                None
            }
        });
        assert_eq!(pa, Some(page_pa | (va & 0x3fff)));

        // 4 KiB granule, T0SZ=25 (39-bit VA), 2 MiB L2 block descriptor
        let va4k: u64 = 0x0000_0000_4030_1234;
        let tcr4k = 25u64; // TG0=0 (4K), T0SZ=25 -> L1(38..30), L2(29..21)
        let l1_4k: u64 = 0x5000_0000;
        let l2_4k: u64 = 0x5000_1000;
        let blk_pa: u64 = 0x6020_0000;
        let pa4k = translate_arm64_va(va4k, 1, tcr4k, l1_4k, 0, |addr| {
            if addr == l1_4k + ((va4k >> 30) & 0x1ff) * 8 {
                Some(l2_4k | 0x3)
            } else if addr == l2_4k + ((va4k >> 21) & 0x1ff) * 8 {
                Some(blk_pa | 0x1)
            } else {
                None
            }
        });
        assert_eq!(pa4k, Some(blk_pa | (va4k & ((1u64 << 21) - 1))));
    }
}
