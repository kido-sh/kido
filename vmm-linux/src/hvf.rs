#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use std::collections::BTreeMap;
#[cfg(test)]
use std::io::{BufRead, BufReader};
use std::io::Write;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::arm64_decode::{
    decode_arm64_nisv_insn, sign_extend_nisv, translate_arm64_va, NisvKind,
};
use crate::boot::{
    mpidr_to_dt_affinity, read_urandom_seed, EcamLayout, GicVersion, FDT_GPA, GICD_BASE, GICD_SIZE,
    GICR_FRAME_SIZE, HVF_GICR_BASE, HVF_GICR_SIZE, PCIE_MMIO32_BASE,
};
use crate::cli::IpaGranule;
use crate::hvf_sys::{
    hv_check, hv_gic_config_create, hv_gic_config_set_distributor_base,
    hv_gic_config_set_redistributor_base, hv_gic_create, hv_gic_get_distributor_reg,
    hv_gic_get_distributor_size, hv_gic_get_icc_reg, hv_gic_get_redistributor_base,
    hv_gic_get_redistributor_reg, hv_gic_get_redistributor_region_size,
    hv_gic_get_redistributor_size, hv_gic_set_distributor_reg, hv_gic_set_icc_reg,
    hv_gic_set_redistributor_reg, hv_gic_set_spi, hv_gic_set_state, hv_gic_state_create,
    hv_gic_state_get_data, hv_gic_state_get_size, hv_vcpu_config_create, hv_vcpu_create,
    hv_vcpu_destroy, hv_vcpu_get_reg, hv_vcpu_get_simd_fp_reg, hv_vcpu_get_sys_reg,
    hv_vcpu_get_vtimer_mask, hv_vcpu_get_vtimer_offset, hv_vcpu_invalidate_tlb, hv_vcpu_run,
    hv_vcpu_set_reg, hv_vcpu_set_simd_fp_reg, hv_vcpu_set_sys_reg, hv_vcpu_set_vtimer_mask,
    hv_vcpu_set_vtimer_offset, hv_vcpus_exit, hv_vm_config_create,
    hv_vm_config_get_default_ipa_granule, hv_vm_config_get_default_ipa_size,
    hv_vm_config_get_ipa_granule, hv_vm_config_get_max_ipa_size, hv_vm_config_set_ipa_granule,
    hv_vm_config_set_ipa_size, hv_vm_create, hv_vm_destroy, hv_vm_get_max_vcpu_count, hv_vm_map,
    hv_vm_protect, hv_vm_unmap, mach_absolute_time, os_release, probe_sysctl_ipa_bits,
    supports_ipa_granule_api, supports_vcpu_invalidate_tlb, HvIpaGranule, HvMemoryFlags, HvTlbiOp,
    HvVcpu, HvVcpuExit, HV_ACTLR_ENTSO, HV_EXIT_CANCELED, HV_EXIT_EXCEPTION, HV_EXIT_VTIMER,
    HV_GIC_ICC_AP0R0, HV_GIC_ICC_AP1R0, HV_GIC_ICC_BPR0, HV_GIC_ICC_BPR1, HV_GIC_ICC_CTLR,
    HV_GIC_ICC_IGRPEN0, HV_GIC_ICC_IGRPEN1, HV_GIC_ICC_PMR, HV_GIC_ICC_SRE, HV_IPA_GRANULE_16KB,
    HV_IPA_GRANULE_4KB, HV_MEMORY_EXEC, HV_MEMORY_READ, HV_MEMORY_WRITE, HV_REG_CPSR, HV_REG_FPCR,
    HV_REG_FPSR, HV_REG_PC, HV_REG_X0, HV_REG_X30, HV_SIMD_Q0, HV_SIMD_Q31, HV_SUCCESS,
    HV_SYS_ACTLR, HV_SYS_AFSR0, HV_SYS_AFSR1, HV_SYS_AMAIR_EL1, HV_SYS_APDAKEYHI, HV_SYS_APDAKEYLO,
    HV_SYS_APDBKEYHI, HV_SYS_APDBKEYLO, HV_SYS_APGAKEYHI, HV_SYS_APGAKEYLO, HV_SYS_APIAKEYHI,
    HV_SYS_APIAKEYLO, HV_SYS_APIBKEYHI, HV_SYS_APIBKEYLO, HV_SYS_CNTKCTL, HV_SYS_CNTP_CTL,
    HV_SYS_CNTP_CVAL, HV_SYS_CNTV_CTL, HV_SYS_CNTV_CVAL, HV_SYS_CONTEXTIDR, HV_SYS_CPACR,
    HV_SYS_CSSELR, HV_SYS_DBGBCR0, HV_SYS_DBGBVR0, HV_SYS_DBGWCR0, HV_SYS_DBGWVR0, HV_SYS_ELR_EL1,
    HV_SYS_ESR_EL1, HV_SYS_FAR_EL1, HV_SYS_ID_MMFR0, HV_SYS_MAIR_EL1, HV_SYS_MDCCINT, HV_SYS_MDSCR,
    HV_SYS_MPIDR, HV_SYS_PAR_EL1, HV_SYS_SCTLR, HV_SYS_SCXTNUM_EL0, HV_SYS_SCXTNUM_EL1,
    HV_SYS_SMCR, HV_SYS_SMPRI, HV_SYS_SPSR_EL1, HV_SYS_SP_EL0, HV_SYS_SP_EL1, HV_SYS_TCR,
    HV_SYS_TPIDR2_EL0, HV_SYS_TPIDRRO_EL0, HV_SYS_TPIDR_EL0, HV_SYS_TPIDR_EL1, HV_SYS_TTBR0,
    HV_SYS_TTBR1, HV_SYS_VBAR_EL1, HV_UNSUPPORTED,
};
use crate::irq::{SpiBackend, SpiMux};
use crate::memory::GuestMemory;
use crate::mmio::MmioBus;
use crate::pci::{PciBus, ShmRegionMapper};
use crate::pl011::Pl011;
use crate::pl031::Pl031;
use crate::virtio::metal::{Bar4SliceMapper, ShmBacking, ShmDirtySync, VirtioMetal};
use crate::slot::signal_ready_fd;
use crate::snapshot::{
    compute_fork_cntvct, compute_resumed_cntvct, current_host_page_size, validate_snapshot_dir,
    DevicesSnapshot, HvfMetaSnapshot, SnapshotMeta, VcpuReg, VcpuSnapshot, VgicSnapshot,
    VmSnapshot, ARCH_HVF_AARCH64, HVF_META_FLAG_TSO_POLICY, MAX_HVF_GIC_BLOB,
    MAX_RESUME_CLOCK_ADVANCE_NS,
};
use crate::virtio::blk::VirtioBlk;

const PSTATE_EL1H_MASKED: u64 = 0x3c5;
const SCTLR_EL1_VMA2_BOOT: u64 = 0x30d0_0800;
const CPACR_EL1_FPEN_FULL: u64 = 3 << 20;
const APPLE_PV_HVC_MASK: u32 = 0xffff_0000;
const APPLE_PV_HVC_PREFIX: u32 = 0xc100_0000;
const HVF_VGIC_NR_IRQS: u32 = 128;

// Tagged VcpuReg.id classes inside ARCH_HVF_AARCH64 state.bin.
const REG_TAG_SHIFT: u32 = 32;
const REG_TAG_CORE: u64 = 1;
const REG_TAG_SIMD: u64 = 2;
const REG_TAG_SYS: u64 = 3;
const REG_TAG_ICC: u64 = 4;
const REG_TAG_TIMER: u64 = 5;
const TIMER_KEY_CNTVCT: u64 = 0;
const TIMER_KEY_MASKED: u64 = 1;

// ARM64 Exception Classes (ESR_EL2.EC) and Data Abort ISS bits.
const EC_WF_TRAP: u64 = 0x01;
const EC_HVC64: u64 = 0x16;
const EC_SMC64: u64 = 0x17;
const EC_SYSREG: u64 = 0x18;
const EC_DABT_LOW: u64 = 0x24;
const DABT_ISS_S1PTW: u64 = 1 << 7;
const DABT_ISS_CM: u64 = 1 << 8;

// Trapped MSR/MRS system register ISS identifier mask (Op0, Op2, Op1, CRn, CRm).
const SYSREG_ISS_ID_MASK: u64 = 0x003f_fc1e;

const fn encode_sysreg_iss_id(op0: u64, op1: u64, crn: u64, crm: u64, op2: u64) -> u64 {
    ((op0 & 0x3) << 20)
        | ((op2 & 0x7) << 17)
        | ((op1 & 0x7) << 14)
        | ((crn & 0xf) << 10)
        | ((crm & 0xf) << 1)
}

// ACTLR_EL1 = S3_0_C1_C0_1 (Op0=3, Op1=0, CRn=1, CRm=0, Op2=1).
const SYSREG_ISS_ACTLR_EL1: u64 = encode_sysreg_iss_id(3, 0, 1, 0, 1);

// Byte-accessible GICv3 IPRIORITYR register windows (ARM IHI 0069).
const GICD_IPRIORITYR_START: u16 = 0x0400;
const GICD_IPRIORITYR_END: u16 = 0x0800;
const GICR_IPRIORITYR_START: u32 = 0x10400;
const GICR_IPRIORITYR_END: u32 = 0x10420;

// PSCI 1.0 / SMCCC 1.1 function IDs.
const SMCCC_VERSION: u32 = 0x8000_0000;
const SMCCC_ARCH_FEATURES: u32 = 0x8000_0001;
const PSCI_VERSION: u32 = 0x8400_0000;
const PSCI_CPU_SUSPEND32: u32 = 0x8400_0001;
const PSCI_CPU_SUSPEND64: u32 = 0xc400_0001;
const PSCI_CPU_OFF: u32 = 0x8400_0002;
const PSCI_CPU_ON32: u32 = 0x8400_0003;
const PSCI_CPU_ON64: u32 = 0xc400_0003;
const PSCI_AFFINITY32: u32 = 0x8400_0004;
const PSCI_AFFINITY64: u32 = 0xc400_0004;
const PSCI_MIGRATE_TYPE: u32 = 0x8400_0006;
const PSCI_SYSTEM_OFF: u32 = 0x8400_0008;
const PSCI_SYSTEM_RESET: u32 = 0x8400_0009;
const PSCI_FEATURES: u32 = 0x8400_000a;
const PSCI_SYS_RESET2_32: u32 = 0x8400_0012;
const PSCI_SYS_RESET2_64: u32 = 0xc400_0012;

const PSCI_RET_SUCCESS: u64 = 0;
const PSCI_RET_NOT_SUPP: u64 = (-1i64) as u64;
const PSCI_RET_INVALID: u64 = (-2i64) as u64;
const PSCI_RET_ALREADY_ON: u64 = (-4i64) as u64;
const PSCI_RET_INVALID_ADDR: u64 = (-9i64) as u64;
const PSCI_AFF64_MASK: u64 = 0x0000_00ff_00ff_ffff;
const PSCI_AFF32_MASK: u64 = 0x00ff_ffff;

const HVF_SYSREGS_SAVE: &[u16] = &[
    HV_SYS_SCTLR,
    HV_SYS_ACTLR,
    HV_SYS_CPACR,
    HV_SYS_SMPRI,
    HV_SYS_SMCR,
    HV_SYS_TTBR0,
    HV_SYS_TTBR1,
    HV_SYS_TCR,
    HV_SYS_APIAKEYLO,
    HV_SYS_APIAKEYHI,
    HV_SYS_APIBKEYLO,
    HV_SYS_APIBKEYHI,
    HV_SYS_APDAKEYLO,
    HV_SYS_APDAKEYHI,
    HV_SYS_APDBKEYLO,
    HV_SYS_APDBKEYHI,
    HV_SYS_APGAKEYLO,
    HV_SYS_APGAKEYHI,
    HV_SYS_SPSR_EL1,
    HV_SYS_ELR_EL1,
    HV_SYS_SP_EL0,
    HV_SYS_SP_EL1,
    HV_SYS_AFSR0,
    HV_SYS_AFSR1,
    HV_SYS_ESR_EL1,
    HV_SYS_FAR_EL1,
    HV_SYS_PAR_EL1,
    HV_SYS_MAIR_EL1,
    HV_SYS_AMAIR_EL1,
    HV_SYS_VBAR_EL1,
    HV_SYS_CONTEXTIDR,
    HV_SYS_TPIDR_EL1,
    HV_SYS_SCXTNUM_EL1,
    HV_SYS_CNTKCTL,
    HV_SYS_CSSELR,
    HV_SYS_TPIDR_EL0,
    HV_SYS_TPIDRRO_EL0,
    HV_SYS_TPIDR2_EL0,
    HV_SYS_SCXTNUM_EL0,
    // Restore CVAL before CTL so timer enable observes exact compare value.
    HV_SYS_CNTV_CVAL,
    HV_SYS_CNTV_CTL,
    HV_SYS_CNTP_CVAL,
    HV_SYS_CNTP_CTL,
    HV_SYS_MDCCINT,
    HV_SYS_MDSCR,
];

// Order matters: SRE and CTLR must precede BPR/AP/IGRPEN on restore.
const HVF_ICC_REGS_SAVE: &[u16] = &[
    HV_GIC_ICC_SRE,
    HV_GIC_ICC_CTLR,
    HV_GIC_ICC_PMR,
    HV_GIC_ICC_BPR0,
    HV_GIC_ICC_BPR1,
    HV_GIC_ICC_AP0R0,
    HV_GIC_ICC_AP1R0,
    HV_GIC_ICC_IGRPEN0,
    HV_GIC_ICC_IGRPEN1,
];

// Global self-pipe write fd for async-signal-safe macOS signal delivery.
static SIGNAL_PIPE_WR: AtomicI32 = AtomicI32::new(-1);

extern "C" fn macos_sig_handler(sig: libc::c_int) {
    let fd = SIGNAL_PIPE_WR.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte = (sig & 0xff) as u8;
        unsafe {
            let _ = libc::write(fd, (&byte as *const u8).cast::<libc::c_void>(), 1);
        }
    }
}

pub struct SignalPipe {
    read_fd: OwnedFd,
    write_fd: OwnedFd,
}

impl SignalPipe {
    pub fn as_raw_fd(&self) -> libc::c_int {
        self.read_fd.as_raw_fd()
    }

    pub fn read_sig(&self) -> Option<libc::c_int> {
        let mut b = 0u8;
        loop {
            let n = unsafe {
                libc::read(
                    self.read_fd.as_raw_fd(),
                    (&mut b as *mut u8).cast::<libc::c_void>(),
                    1,
                )
            };
            if n == 1 {
                return Some(b as libc::c_int);
            }
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
            }
            return None;
        }
    }
}

impl Drop for SignalPipe {
    fn drop(&mut self) {
        let _ = SIGNAL_PIPE_WR.compare_exchange(
            self.write_fd.as_raw_fd(),
            -1,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }
}

fn create_nonblock_pipe() -> Result<(OwnedFd, OwnedFd), String> {
    let mut fds = [-1i32; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(format!("pipe: {}", std::io::Error::last_os_error()));
    }
    let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    for fd in [r.as_raw_fd(), w.as_raw_fd()] {
        unsafe {
            let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
    }
    Ok((r, w))
}

pub fn setup_control_signal_pipe() -> Result<SignalPipe, String> {
    let (read_fd, write_fd) = create_nonblock_pipe()?;
    SIGNAL_PIPE_WR.store(write_fd.as_raw_fd(), Ordering::SeqCst);

    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = macos_sig_handler as *const () as usize;
        sa.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut sa.sa_mask);
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGUSR1, libc::SIGUSR2] {
            if libc::sigaction(sig, &sa, std::ptr::null_mut()) != 0 {
                return Err(format!(
                    "sigaction({sig}): {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
    }

    Ok(SignalPipe { read_fd, write_fd })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotWaitEvent {
    CtrlReady,
    Shutdown,
}

/// Polls `ctrl_fd` alongside `sig_pipe` so `SIGTERM`/`SIGINT` cleanly wakes an idle
/// warm slot instead of letting `SA_RESTART` restart blocking `recvmsg` forever.
pub fn wait_hvf_slot_ctrl_or_signal(
    ctrl_fd: libc::c_int,
    sig_pipe: &SignalPipe,
) -> Result<SlotWaitEvent, String> {
    let err_mask = libc::POLLERR | libc::POLLHUP | libc::POLLNVAL;
    loop {
        let mut pfds = [
            libc::pollfd {
                fd: ctrl_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: sig_pipe.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("poll idle HVF slot fds: {err}"));
        }
        if (pfds[1].revents & (libc::POLLIN | err_mask)) != 0 {
            let mut should_stop = (pfds[1].revents & err_mask) != 0;
            while let Some(sig) = sig_pipe.read_sig() {
                if sig == libc::SIGTERM || sig == libc::SIGINT {
                    should_stop = true;
                }
            }
            if should_stop {
                return Ok(SlotWaitEvent::Shutdown);
            }
        }
        if (pfds[0].revents & (libc::POLLIN | err_mask)) != 0 {
            return Ok(SlotWaitEvent::CtrlReady);
        }
    }
}

pub struct HvfSpiBackend;

impl SpiBackend for HvfSpiBackend {
    fn set_spi_level(&self, spi: u32, active: bool) {
        let _ = unsafe { hv_gic_set_spi(32 + spi, active) };
    }
}

impl crate::pci_msi::MsiBackend for HvfSpiBackend {
    fn inject_msi_spi(&self, spi: u32) {
        // GICv2m MSIs are edge-triggered SPIs. Asserting high triggers an edge in HVF's
        // hardware GICv3 and clearing low is ignored for edge-configured SPIs while
        // preventing level-mode latching before guest configuration completes.
        let _ = unsafe { hv_gic_set_spi(32 + spi, true) };
        let _ = unsafe { hv_gic_set_spi(32 + spi, false) };
    }
}

impl crate::vmgenid::VmGenIdIrqBackend for HvfVm {
    fn inject_edge_spi(&self, spi: u32) -> Result<(), String> {
        let intid = 32 + spi;
        for active in [true, false] {
            let rc = unsafe { hv_gic_set_spi(intid, active) };
            if rc != HV_SUCCESS {
                return Err(format!(
                    "hv_gic_set_spi(INTID {intid}, active={active}) failed: {rc:#x}"
                ));
            }
        }
        Ok(())
    }
}

pub struct HvfSnapshotContext {
    pub control_listener: Option<UnixListener>,
    pub control_stream: Option<UnixStream>,
    pub control_peer_pid: Option<libc::pid_t>,
    pub snapshot_block_reason: Option<&'static str>,
    pub cold_only_reason: Option<&'static str>,
    pub mem: Arc<GuestMemory>,
    pub parent_ram: Option<(std::path::PathBuf, Option<crate::memory::FileIdentity>)>,
    pub ecam: EcamLayout,
    pub net_pause: Arc<crate::net::NetPauseControl>,
    pub disk_sizes: Vec<u64>,
    pub root_blk: Option<Arc<VirtioBlk>>,
    pub spi_mux: Arc<SpiMux>,
    pub pl011: Arc<Pl011>,
    pub pl031: Arc<Pl031>,
    pub pci_bus: Arc<PciBus>,
    pub ready_msg: &'static str,
    pub virtio_inputs: Vec<(u8, Arc<crate::virtio::input::VirtioInput>)>,
    pub virtio_sound: Option<(u8, Arc<crate::virtio::sound::VirtioSound>)>,
    pub vmgenid: Option<Arc<crate::vmgenid::VmGenId>>,
    pub metal: Option<Arc<VirtioMetal>>,
}

struct HvfBar4Slice {
    bar4_offset: u64,
    backing: Arc<ShmBacking>,
    mapped_gpa: Option<u64>,
}

struct HvfBar4State {
    vm_alive: bool,
    ipa_granule: ActiveIpaGranule,
    ipa_bits: u32,
    bar4_gpa: Option<u64>,
    slices: BTreeMap<u32, HvfBar4Slice>,
    quarantined: Vec<HvfBar4Slice>,
}

/// Dynamic per-slice HVF BAR4 mapper using `hv_vm_map`/`hv_vm_unmap`.
pub struct HvfBar4Mapper {
    state: Mutex<HvfBar4State>,
}

impl HvfBar4Mapper {
    fn new(ipa_granule: ActiveIpaGranule, ipa_bits: u32) -> Self {
        Self {
            state: Mutex::new(HvfBar4State {
                vm_alive: true,
                ipa_granule,
                ipa_bits,
                bar4_gpa: None,
                slices: BTreeMap::new(),
                quarantined: Vec::new(),
            }),
        }
    }

    fn invalidate_vm(&self) {
        let mut st = self.state.lock().unwrap();
        if !st.vm_alive {
            return;
        }
        for entry in st.slices.values_mut() {
            if let Err(e) = Self::unmap_slice_locked(true, entry) {
                eprintln!("kido-vmm-hvf: bar4 teardown unmap failed: {e}");
            }
        }
        for entry in &mut st.quarantined {
            if let Err(e) = Self::unmap_slice_locked(true, entry) {
                eprintln!("kido-vmm-hvf: bar4 quarantined teardown unmap failed: {e}");
            }
        }
        st.vm_alive = false;
        st.bar4_gpa = None;
        st.slices.clear();
        st.quarantined.clear();
    }

    fn map_slice_locked(
        vm_alive: bool,
        ipa_granule: ActiveIpaGranule,
        ipa_bits: u32,
        gpa: u64,
        entry: &mut HvfBar4Slice,
    ) -> Result<(), String> {
        if !vm_alive {
            return Err("HVF VM is no longer active".to_string());
        }
        let target_gpa = gpa
            .checked_add(entry.bar4_offset)
            .ok_or_else(|| "BAR4 slice GPA overflow".to_string())?;
        validate_ipa_region(
            entry.backing.host_ptr() as u64,
            target_gpa,
            entry.backing.size(),
            ipa_granule,
            ipa_bits,
        )?;
        if entry.mapped_gpa == Some(target_gpa) {
            return Ok(());
        }
        if entry.mapped_gpa.is_some() {
            Self::unmap_slice_locked(vm_alive, entry)?;
        }
        hv_check(
            unsafe {
                hv_vm_map(
                    entry.backing.host_ptr().cast(),
                    target_gpa,
                    entry.backing.size() as usize,
                    HV_MEMORY_READ | HV_MEMORY_WRITE,
                )
            },
            "hv_vm_map(bar4)",
        )?;
        entry.mapped_gpa = Some(target_gpa);
        Ok(())
    }

    fn unmap_slice_locked(vm_alive: bool, entry: &mut HvfBar4Slice) -> Result<(), String> {
        if let Some(old_gpa) = entry.mapped_gpa {
            if vm_alive {
                hv_check(
                    unsafe { hv_vm_unmap(old_gpa, entry.backing.size() as usize) },
                    "hv_vm_unmap(bar4)",
                )?;
            }
            entry.mapped_gpa = None;
        }
        Ok(())
    }
}

impl ShmRegionMapper for HvfBar4Mapper {
    fn map(&self, gpa: u64) -> Result<(), String> {
        let mut st = self.state.lock().unwrap();
        if !st.vm_alive {
            return Err("HVF VM is no longer active".to_string());
        }
        if st.bar4_gpa == Some(gpa) {
            return Ok(());
        }
        let alive = st.vm_alive;
        let ipa_granule = st.ipa_granule;
        let ipa_bits = st.ipa_bits;
        // Unmap any slices currently mapped at a previous BAR4 base before relocating.
        for entry in st.slices.values_mut() {
            Self::unmap_slice_locked(alive, entry)?;
        }
        st.bar4_gpa = Some(gpa);
        let mut map_err: Option<String> = None;
        for entry in st.slices.values_mut() {
            if let Err(e) = Self::map_slice_locked(alive, ipa_granule, ipa_bits, gpa, entry) {
                map_err = Some(e);
                break;
            }
        }
        if let Some(e) = map_err {
            for rollback in st.slices.values_mut() {
                if let Err(re) = Self::unmap_slice_locked(alive, rollback) {
                    eprintln!("kido-vmm-hvf: bar4 map rollback unmap failed: {re}");
                }
            }
            st.bar4_gpa = None;
            return Err(e);
        }
        Ok(())
    }

    fn unmap(&self) {
        let mut st = self.state.lock().unwrap();
        let alive = st.vm_alive;
        for entry in st.slices.values_mut() {
            if let Err(e) = Self::unmap_slice_locked(alive, entry) {
                eprintln!("kido-vmm-hvf: bar4 unmap failed: {e}");
            }
        }
        st.bar4_gpa = None;
    }
}

impl Bar4SliceMapper for HvfBar4Mapper {
    fn map_slice(
        &self,
        slice_id: u32,
        bar4_offset: u64,
        backing: Arc<ShmBacking>,
        _dma_coherent: bool,
    ) -> Result<Option<Arc<dyn ShmDirtySync>>, String> {
        let mut st = self.state.lock().unwrap();
        if !st.vm_alive {
            return Err("HVF VM is no longer active".to_string());
        }
        let alive = st.vm_alive;
        let ipa_granule = st.ipa_granule;
        let ipa_bits = st.ipa_bits;
        if let Some(mut old) = st.slices.remove(&slice_id) {
            if let Err(e) = Self::unmap_slice_locked(alive, &mut old) {
                st.quarantined.push(old);
                return Err(e);
            }
        }
        let mut entry = HvfBar4Slice {
            bar4_offset,
            backing,
            mapped_gpa: None,
        };
        if let Some(gpa) = st.bar4_gpa {
            Self::map_slice_locked(alive, ipa_granule, ipa_bits, gpa, &mut entry)?;
        }
        st.slices.insert(slice_id, entry);
        // Apple Silicon UMA is hardware cache-coherent between guest vCPUs and host Metal GPU.
        Ok(None)
    }

    fn unmap_slice(&self, slice_id: u32) -> Result<(), String> {
        let mut st = self.state.lock().unwrap();
        let alive = st.vm_alive;
        if let Some(mut old) = st.slices.remove(&slice_id) {
            if let Err(e) = Self::unmap_slice_locked(alive, &mut old) {
                st.quarantined.push(old);
                return Err(e);
            }
        }
        Ok(())
    }

    fn bar4_gpa(&self) -> Option<u64> {
        self.state.lock().unwrap().bar4_gpa
    }
}

impl Drop for HvfBar4Mapper {
    fn drop(&mut self) {
        self.unmap();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HvfVmOptions {
    pub tso: bool,
    pub ipa_granule: IpaGranule,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveIpaGranule {
    Granule4K,
    Granule16K,
}

impl ActiveIpaGranule {
    pub const fn bytes(self) -> u64 {
        match self {
            Self::Granule4K => 4096,
            Self::Granule16K => 16384,
        }
    }

    pub const fn hv_granule(self) -> HvIpaGranule {
        match self {
            Self::Granule4K => HV_IPA_GRANULE_4KB,
            Self::Granule16K => HV_IPA_GRANULE_16KB,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Granule4K => "4k",
            Self::Granule16K => "16k",
        }
    }
}

#[derive(Clone, Copy)]
struct BootStart {
    entry_pc: u64,
    x0: u64,
    vtimer_offset: u64,
    sctlr_override: Option<u64>,
    cpacr_override: Option<u64>,
    tso_enabled: bool,
}

struct RestoreJob {
    snap: Arc<VmSnapshot>,
    vtimer_offset: u64,
    force_tso: bool,
}

enum VcpuStage {
    WaitingInit,
    ConfigureColdBoot(BootStart),
    ConfigureRestore(Arc<RestoreJob>),
    InvalidateTlb(HvTlbiOp, u64),
    Running,
    Shutdown,
}

struct PsciCpuState {
    online: bool,
    pending_on: Option<(u64, u64)>,
}

struct SharedState {
    stage: VcpuStage,
    stage_epoch: u64,
    stage_done: usize,
    stage_err: Option<String>,

    created_count: usize,
    create_err: Option<String>,
    vcpu_ids: Vec<HvVcpu>,
    redist_bases: Vec<u64>,
    id_aa64mmfr0_el1: u64,
    ptrauth_enabled: bool,
    tso_supported: bool,
    tso_enabled: bool,
    apple_vma2: bool,

    paused: bool,
    parked: usize,
    current_vtimer_offset: Option<u64>,
    paused_at: Option<Instant>,
    paused_at_ticks: Option<u64>,
    resume_clock_epoch: u64,
    resume_clock_done: usize,
    resume_vtimer_offset: Option<u64>,
    tlbi_epoch: u64,
    tlbi_done: usize,
    tlbi_req: Option<(HvTlbiOp, u64)>,
    tlbi_err: Option<String>,
    capture_epoch: u64,
    capture_now: u64,
    captured: usize,
    vcpu_snaps: Vec<Option<Result<VcpuSnapshot, String>>>,

    psci: Vec<PsciCpuState>,
    runtime_mmio: Option<Arc<MmioBus>>,
    runtime_mem: Option<Arc<GuestMemory>>,
    wake_write_fd: libc::c_int,
    first_err: Option<String>,
}

pub struct HvfVm {
    num_cpus: usize,
    ipa_bits: u32,
    ipa_granule: ActiveIpaGranule,
    tso_requested: bool,
    gicr_base: u64,
    gicr_size: u64,
    mpidrs: Vec<u64>,
    mem: Option<Arc<GuestMemory>>,
    dispatch_mu: Mutex<()>,
    shared: Arc<(Mutex<SharedState>, Condvar)>,
    shutdown: Arc<AtomicBool>,
    paused_flag: Arc<AtomicBool>,
    handles: Vec<JoinHandle<()>>,
    vm_created: bool,
    bar4_mapper: Arc<HvfBar4Mapper>,
}

const HVF_MAX_GICR_CPUS: usize = (HVF_GICR_SIZE / GICR_FRAME_SIZE) as usize;
const HVF_MAX_IPA_BITS: u32 = 48;
const HVF_4K_DEFAULT_CEILING_BITS: u32 = 40;

/// Probes the maximum vCPU count supported by macOS Hypervisor.framework on this host,
/// clamped only by the hardware GICv3 redistributor window (`HVF_GICR_SIZE / GICR_FRAME_SIZE`).
pub fn max_vcpus() -> usize {
    let mut max = 0u32;
    let rc = unsafe { hv_vm_get_max_vcpu_count(&mut max) };
    let hw = if rc == HV_SUCCESS && max > 0 {
        max as usize
    } else {
        HVF_MAX_GICR_CPUS
    };
    hw.clamp(1, HVF_MAX_GICR_CPUS)
}

/// Probes the maximum IPA bit width supported by macOS Hypervisor.framework on this host,
/// clamped only to the 48-bit ARM64 Stage-2 / BAR4 compatibility ceiling.
pub fn max_ipa_bits() -> u32 {
    let mut max_ipa = 0u32;
    if unsafe { hv_vm_config_get_max_ipa_size(&mut max_ipa) } == HV_SUCCESS && max_ipa > 0 {
        return max_ipa.min(HVF_MAX_IPA_BITS);
    }
    let mut def_ipa = 0u32;
    if unsafe { hv_vm_config_get_default_ipa_size(&mut def_ipa) } == HV_SUCCESS && def_ipa > 0 {
        return def_ipa.min(HVF_MAX_IPA_BITS);
    }
    40
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ResolvedIpaPlan {
    granule: ActiveIpaGranule,
    set_granule: bool,
    ipa_bits: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostIpaCaps {
    granule_api_available: bool,
    default_granule: Option<HvIpaGranule>,
    host_page_size: usize,
    hv_max_ipa: u32,
    hv_def_ipa: u32,
    sysctl_4k_bits: Option<u32>,
    sysctl_16k_bits: Option<u32>,
}

fn resolve_ipa_granule_and_ceiling(
    requested: IpaGranule,
    expected_ipa: Option<u32>,
    caps: &HostIpaCaps,
) -> Result<ResolvedIpaPlan, String> {
    let (granule, set_granule) = match requested {
        IpaGranule::Granule4K => {
            if !caps.granule_api_available {
                return Err(
                    "--ipa-granule 4k requires macOS 26+ Hypervisor.framework (hv_vm_config_set_ipa_granule unavailable)"
                        .to_string(),
                );
            }
            (ActiveIpaGranule::Granule4K, true)
        }
        IpaGranule::Granule16K => {
            if caps.granule_api_available {
                (ActiveIpaGranule::Granule16K, true)
            } else if caps.host_page_size == 16384 {
                (ActiveIpaGranule::Granule16K, false)
            } else {
                return Err(
                    "--ipa-granule 16k requires macOS 26+ Hypervisor.framework or a 16 KiB host page size"
                        .to_string(),
                );
            }
        }
        IpaGranule::Auto => {
            let active = match caps.default_granule {
                Some(HV_IPA_GRANULE_4KB) => ActiveIpaGranule::Granule4K,
                Some(HV_IPA_GRANULE_16KB) => ActiveIpaGranule::Granule16K,
                _ if caps.host_page_size == 4096 => ActiveIpaGranule::Granule4K,
                _ => ActiveIpaGranule::Granule16K,
            };
            (active, false)
        }
    };

    let granule_ceiling = match granule {
        ActiveIpaGranule::Granule4K => caps
            .sysctl_4k_bits
            .unwrap_or(HVF_4K_DEFAULT_CEILING_BITS)
            .min(HVF_MAX_IPA_BITS),
        ActiveIpaGranule::Granule16K => caps
            .sysctl_16k_bits
            .unwrap_or(HVF_MAX_IPA_BITS)
            .min(HVF_MAX_IPA_BITS),
    };

    let raw_max = if caps.hv_max_ipa > 0 {
        caps.hv_max_ipa
    } else {
        caps.hv_def_ipa
    };
    if raw_max == 0 {
        return Err("hv_vm_config_get_max_ipa_size returned 0".to_string());
    }
    let effective_max = raw_max.min(granule_ceiling).min(HVF_MAX_IPA_BITS);
    let ipa_bits = match expected_ipa {
        Some(bits) => {
            if bits == 0 || bits > effective_max {
                return Err(format!(
                    "snapshot requires {bits}-bit IPA, but {} IPA granule ceiling is {effective_max}-bit (hv_max={raw_max}, granule_ceiling={granule_ceiling})",
                    granule.as_str()
                ));
            }
            bits
        }
        None => effective_max,
    };

    Ok(ResolvedIpaPlan {
        granule,
        set_granule,
        ipa_bits,
    })
}

/// Resolves the Stage-2 IPA granule to use when creating a fresh HVF VM for `--restore`.
/// - `Auto` inherits the snapshot's recorded granule from `hvf_meta` (or stays `Auto` for legacy snapshots).
/// - An explicit `--ipa-granule 4k|16k` must match `hvf_meta` when present; mismatches fail closed.
pub(crate) fn resolve_restore_hvf_ipa_granule(
    requested: IpaGranule,
    snap_hvf_meta: Option<HvfMetaSnapshot>,
) -> Result<IpaGranule, String> {
    let Some(meta) = snap_hvf_meta else {
        return Ok(requested);
    };
    meta.validate()?;
    let snap_granule = match meta.ipa_granule_bytes {
        4096 => IpaGranule::Granule4K,
        16384 => IpaGranule::Granule16K,
        other => {
            return Err(format!(
                "snapshot hvf_meta has unsupported ipa_granule_bytes {other}"
            ));
        }
    };
    match requested {
        IpaGranule::Auto => Ok(snap_granule),
        explicit if explicit == snap_granule => Ok(explicit),
        explicit => Err(format!(
            "snapshot requires {} Stage-2 IPA granule, incompatible with --ipa-granule {}",
            snap_granule.as_str(),
            explicit.as_str()
        )),
    }
}

/// Validates that a pre-warmed HVF slot's Stage-2 IPA granule matches the incoming snapshot.
/// - When `hvf_meta` is present, exact granule equality is required.
/// - Legacy snapshots without `hvf_meta` are accepted on 16 KiB slots and rejected on 4 KiB slots.
pub(crate) fn validate_slot_hvf_ipa_granule(
    slot_granule: ActiveIpaGranule,
    snap_hvf_meta: Option<HvfMetaSnapshot>,
) -> Result<(), String> {
    match snap_hvf_meta {
        Some(meta) => {
            meta.validate()?;
            if u64::from(meta.ipa_granule_bytes) != slot_granule.bytes() {
                return Err(format!(
                    "slot uses {} ({} bytes) Stage-2 IPA granule, snapshot requires {} bytes",
                    slot_granule.as_str(),
                    slot_granule.bytes(),
                    meta.ipa_granule_bytes
                ));
            }
            Ok(())
        }
        None => match slot_granule {
            ActiveIpaGranule::Granule16K => Ok(()),
            ActiveIpaGranule::Granule4K => Err(
                "slot uses 4k Stage-2 IPA granule, but legacy snapshot omits hvf_meta granule metadata"
                    .to_string(),
            ),
        },
    }
}

/// Validates host pointer, IPA base, mapping size alignment against `granule`, and
/// checks that `[ipa, ipa + size)` stays within the `ipa_bits` address space ceiling.
pub fn validate_ipa_region(
    host_addr: u64,
    ipa: u64,
    size: u64,
    granule: ActiveIpaGranule,
    ipa_bits: u32,
) -> Result<(), String> {
    let align = granule.bytes();
    if size == 0 {
        return Err("HVF memory region size must be > 0".to_string());
    }
    if (host_addr & (align - 1)) != 0 {
        return Err(format!(
            "HVF host address {host_addr:#x} is not {}-aligned ({align} bytes)",
            granule.as_str()
        ));
    }
    if (ipa & (align - 1)) != 0 {
        return Err(format!(
            "HVF IPA {ipa:#x} is not {}-aligned ({align} bytes)",
            granule.as_str()
        ));
    }
    if (size & (align - 1)) != 0 {
        return Err(format!(
            "HVF mapping size {size:#x} is not a multiple of {} ({align} bytes)",
            granule.as_str()
        ));
    }
    let end = ipa
        .checked_add(size)
        .ok_or_else(|| format!("HVF IPA region {ipa:#x}+{size:#x} overflows u64"))?;
    let max_ipa = 1u64.checked_shl(ipa_bits).unwrap_or(u64::MAX);
    if end > max_ipa {
        return Err(format!(
            "HVF IPA region {ipa:#x}..{end:#x} exceeds {ipa_bits}-bit {} IPA ceiling {max_ipa:#x}",
            granule.as_str()
        ));
    }
    Ok(())
}

fn create_hv_vm_with_config(
    ipa_bits: u32,
    granule: ActiveIpaGranule,
    set_granule: bool,
) -> Result<(), String> {
    let vm_cfg = unsafe { hv_vm_config_create() };
    if vm_cfg.is_null() {
        return Err("hv_vm_config_create returned null".to_string());
    }
    let res = (|| -> Result<(), String> {
        if set_granule {
            let gran_rc =
                unsafe { hv_vm_config_set_ipa_granule(vm_cfg, granule.hv_granule()) };
            if gran_rc == HV_UNSUPPORTED {
                return Err(format!(
                    "--ipa-granule {} is unsupported on this host (requires macOS 26+ Hypervisor.framework)",
                    granule.as_str()
                ));
            }
            hv_check(gran_rc, "hv_vm_config_set_ipa_granule")?;
            let mut got = u32::MAX;
            if unsafe { hv_vm_config_get_ipa_granule(vm_cfg, &mut got) } == HV_SUCCESS
                && got != granule.hv_granule()
            {
                return Err(format!(
                    "hv_vm_config_get_ipa_granule returned {got}, expected {} ({})",
                    granule.hv_granule(),
                    granule.as_str()
                ));
            }
        }
        hv_check(
            unsafe { hv_vm_config_set_ipa_size(vm_cfg, ipa_bits) },
            "hv_vm_config_set_ipa_size",
        )?;
        hv_check(unsafe { hv_vm_create(vm_cfg) }, "hv_vm_create")
    })();
    unsafe { os_release(vm_cfg) };
    res
}

/// Enables Apple Silicon hardware TSO (`ACTLR_EL1.EnTSO`, bit 1) on the current thread's
/// vCPU via read-modify-write and verifies the bit latches on readback.
pub fn enable_vcpu_tso(vcpu: HvVcpu) -> Result<(), String> {
    let mut cur = 0u64;
    let get_rc = unsafe { hv_vcpu_get_sys_reg(vcpu, HV_SYS_ACTLR, &mut cur) };
    if get_rc == HV_UNSUPPORTED {
        return Err(
            "hardware TSO (--tso) is unsupported on this host (requires Apple Silicon on macOS 15+)"
                .to_string(),
        );
    }
    hv_check(get_rc, "hv_vcpu_get_sys_reg(ACTLR_EL1)")?;
    let desired = cur | HV_ACTLR_ENTSO;
    let set_rc = unsafe { hv_vcpu_set_sys_reg(vcpu, HV_SYS_ACTLR, desired) };
    if set_rc == HV_UNSUPPORTED {
        return Err(
            "hardware TSO (--tso) is unsupported on this host (requires Apple Silicon on macOS 15+)"
                .to_string(),
        );
    }
    hv_check(set_rc, "hv_vcpu_set_sys_reg(ACTLR_EL1.EnTSO)")?;
    let mut verify = 0u64;
    hv_check(
        unsafe { hv_vcpu_get_sys_reg(vcpu, HV_SYS_ACTLR, &mut verify) },
        "hv_vcpu_get_sys_reg(ACTLR_EL1 verify)",
    )?;
    if (verify & HV_ACTLR_ENTSO) == 0 {
        return Err(format!(
            "hardware TSO (--tso) did not latch: ACTLR_EL1 read back {verify:#x} (expected bit 1 EnTSO set)"
        ));
    }
    Ok(())
}

/// Invalidates EL1 TLB entries on the owning vCPU thread via macOS 27+ `hv_vcpu_invalidate_tlb`.
pub fn invalidate_vcpu_tlb(vcpu: HvVcpu, op: HvTlbiOp, param: u64) -> Result<(), String> {
    let rc = unsafe { hv_vcpu_invalidate_tlb(vcpu, op, param) };
    if rc == HV_UNSUPPORTED {
        return Err(
            "hv_vcpu_invalidate_tlb is unsupported on this host (requires macOS 27+ Hypervisor.framework)"
                .to_string(),
        );
    }
    hv_check(rc, "hv_vcpu_invalidate_tlb")
}

impl HvfVm {
    pub fn create(mem: Arc<GuestMemory>, num_cpus: usize) -> Result<Self, String> {
        Self::create_with_options(mem, num_cpus, HvfVmOptions::default())
    }

    pub fn create_with_options(
        mem: Arc<GuestMemory>,
        num_cpus: usize,
        opts: HvfVmOptions,
    ) -> Result<Self, String> {
        let mut vm = Self::create_empty_with_options(num_cpus, None, opts)?;
        vm.attach_memory(mem)?;
        Ok(vm)
    }

    pub fn create_empty_for_restore(
        num_cpus: usize,
        expected_ipa_bits: u32,
    ) -> Result<Self, String> {
        Self::create_empty_for_restore_with_options(
            num_cpus,
            expected_ipa_bits,
            HvfVmOptions::default(),
        )
    }

    pub fn create_empty_for_restore_with_options(
        num_cpus: usize,
        expected_ipa_bits: u32,
        opts: HvfVmOptions,
    ) -> Result<Self, String> {
        Self::create_empty_with_options(num_cpus, Some(expected_ipa_bits), opts)
    }

    pub fn create_empty_slot(num_cpus: usize) -> Result<Self, String> {
        Self::create_empty_slot_with_options(num_cpus, HvfVmOptions::default())
    }

    pub fn create_empty_slot_with_options(
        num_cpus: usize,
        opts: HvfVmOptions,
    ) -> Result<Self, String> {
        Self::create_empty_with_options(num_cpus, None, opts)
    }

    fn create_empty_with_options(
        num_cpus: usize,
        expected_ipa: Option<u32>,
        opts: HvfVmOptions,
    ) -> Result<Self, String> {
        let hw_max = max_vcpus();
        if num_cpus == 0 || num_cpus > hw_max {
            return Err(format!(
                "invalid vCPU count {num_cpus} (host HVF supports 1..={hw_max})"
            ));
        }

        let mut max_ipa = 0u32;
        let mut def_ipa = 0u32;
        hv_check(
            unsafe { hv_vm_config_get_max_ipa_size(&mut max_ipa) },
            "hv_vm_config_get_max_ipa_size",
        )?;
        let _ = unsafe { hv_vm_config_get_default_ipa_size(&mut def_ipa) };

        let granule_api = supports_ipa_granule_api();
        let default_granule = if granule_api {
            let mut g = u32::MAX;
            if unsafe { hv_vm_config_get_default_ipa_granule(&mut g) } == HV_SUCCESS {
                Some(g)
            } else {
                None
            }
        } else {
            None
        };
        let host_page = current_host_page_size() as usize;
        let sysctl_4k = probe_sysctl_ipa_bits(HV_IPA_GRANULE_4KB);
        let sysctl_16k = probe_sysctl_ipa_bits(HV_IPA_GRANULE_16KB);

        let caps = HostIpaCaps {
            granule_api_available: granule_api,
            default_granule,
            host_page_size: host_page,
            hv_max_ipa: max_ipa,
            hv_def_ipa: def_ipa,
            sysctl_4k_bits: sysctl_4k,
            sysctl_16k_bits: sysctl_16k,
        };
        let plan = resolve_ipa_granule_and_ceiling(opts.ipa_granule, expected_ipa, &caps)?;

        let actual_ipa = match create_hv_vm_with_config(plan.ipa_bits, plan.granule, plan.set_granule)
        {
            Ok(()) => plan.ipa_bits,
            Err(_) if expected_ipa.is_none() && plan.ipa_bits > 40 => {
                create_hv_vm_with_config(40, plan.granule, plan.set_granule)?;
                40
            }
            Err(e) => return Err(e),
        };

        // RAII guard ensures hv_vm_destroy() runs on ANY error path after hv_vm_create().
        struct VmCreateGuard(bool);
        impl Drop for VmCreateGuard {
            fn drop(&mut self) {
                if self.0 {
                    unsafe {
                        let _ = hv_vm_destroy();
                    }
                }
            }
        }
        let mut vm_guard = VmCreateGuard(true);

        // Validate and configure hardware GICv3 BEFORE creating vCPUs.
        let mut dist_size = 0usize;
        let mut redist_region_size = 0usize;
        let mut redist_each = 0usize;
        hv_check(
            unsafe { hv_gic_get_distributor_size(&mut dist_size) },
            "hv_gic_get_distributor_size",
        )?;
        hv_check(
            unsafe { hv_gic_get_redistributor_region_size(&mut redist_region_size) },
            "hv_gic_get_redistributor_region_size",
        )?;
        hv_check(
            unsafe { hv_gic_get_redistributor_size(&mut redist_each) },
            "hv_gic_get_redistributor_size",
        )?;
        let gicr_size = (redist_region_size as u64).max(HVF_GICR_SIZE);
        let redist_each_u64 = redist_each as u64;
        if (dist_size as u64) > GICD_SIZE {
            return Err(format!(
                "HVF GIC distributor size {dist_size:#x} exceeds {GICD_SIZE:#x}"
            ));
        }
        validate_hvf_gic_layout(gicr_size, redist_each_u64, num_cpus)?;

        let gic_cfg = unsafe { hv_gic_config_create() };
        if gic_cfg.is_null() {
            return Err("hv_gic_config_create returned null".to_string());
        }
        let gic_res = (|| -> Result<(), String> {
            hv_check(
                unsafe { hv_gic_config_set_distributor_base(gic_cfg, GICD_BASE) },
                "hv_gic_config_set_distributor_base",
            )?;
            hv_check(
                unsafe { hv_gic_config_set_redistributor_base(gic_cfg, HVF_GICR_BASE) },
                "hv_gic_config_set_redistributor_base",
            )?;
            hv_check(unsafe { hv_gic_create(gic_cfg) }, "hv_gic_create")
        })();
        unsafe { os_release(gic_cfg) };
        gic_res?;

        let mpidrs: Vec<u64> = (0..num_cpus).map(|i| 0x8000_0000u64 | (i as u64)).collect();
        let psci_init: Vec<PsciCpuState> = (0..num_cpus)
            .map(|i| PsciCpuState {
                online: i == 0,
                pending_on: None,
            })
            .collect();

        let shared = Arc::new((
            Mutex::new(SharedState {
                stage: VcpuStage::WaitingInit,
                stage_epoch: 0,
                stage_done: 0,
                stage_err: None,
                created_count: 0,
                create_err: None,
                vcpu_ids: vec![0; num_cpus],
                redist_bases: vec![0; num_cpus],
                id_aa64mmfr0_el1: 0,
                ptrauth_enabled: false,
                tso_supported: false,
                tso_enabled: opts.tso,
                apple_vma2: false,
                paused: false,
                parked: 0,
                current_vtimer_offset: None,
                paused_at: None,
                paused_at_ticks: None,
                resume_clock_epoch: 0,
                resume_clock_done: 0,
                resume_vtimer_offset: None,
                tlbi_epoch: 0,
                tlbi_done: 0,
                tlbi_req: None,
                tlbi_err: None,
                capture_epoch: 0,
                capture_now: 0,
                captured: 0,
                vcpu_snaps: (0..num_cpus).map(|_| None).collect(),
                psci: psci_init,
                runtime_mmio: None,
                runtime_mem: None,
                wake_write_fd: -1,
                first_err: None,
            }),
            Condvar::new(),
        ));
        let shutdown = Arc::new(AtomicBool::new(false));
        let paused_flag = Arc::new(AtomicBool::new(false));

        let mut handles: Vec<JoinHandle<()>> = Vec::with_capacity(num_cpus);
        for (cpu_idx, &mpidr) in mpidrs.iter().enumerate() {
            let t_shared = Arc::clone(&shared);
            let t_shutdown = Arc::clone(&shutdown);
            let t_paused = Arc::clone(&paused_flag);
            let t_mpidrs = mpidrs.clone();
            let t_gicr_base = HVF_GICR_BASE;
            let t_gicr_size = gicr_size;
            let t_redist_each = redist_each_u64;
            let initial_tso = opts.tso;
            let h = match thread::Builder::new()
                .name(format!("hvf-vcpu-{cpu_idx}"))
                .spawn(move || {
                    vcpu_thread_main(
                        cpu_idx,
                        mpidr,
                        t_mpidrs,
                        t_gicr_base,
                        t_gicr_size,
                        t_redist_each,
                        initial_tso,
                        t_shared,
                        t_shutdown,
                        t_paused,
                    );
                }) {
                Ok(h) => h,
                Err(e) => {
                    {
                        let (mu, cv) = &*shared;
                        let mut st = mu.lock().unwrap();
                        st.stage = VcpuStage::Shutdown;
                        shutdown.store(true, Ordering::Release);
                        cv.notify_all();
                    }
                    for h in handles {
                        let _ = h.join();
                    }
                    return Err(format!("spawn hvf-vcpu-{cpu_idx}: {e}"));
                }
            };
            handles.push(h);
        }

        // Wait until all vCPU threads have created their hv_vcpu_t and set MPIDR_EL1.
        {
            let (mu, cv) = &*shared;
            let mut st = mu.lock().unwrap();
            while st.created_count < num_cpus && st.create_err.is_none() {
                st = cv.wait(st).unwrap();
            }
            if let Some(err) = st.create_err.take() {
                st.stage = VcpuStage::Shutdown;
                shutdown.store(true, Ordering::Release);
                cv.notify_all();
                drop(st);
                for h in handles {
                    let _ = h.join();
                }
                return Err(err);
            }
        }

        vm_guard.0 = false;
        Ok(Self {
            num_cpus,
            ipa_bits: actual_ipa,
            ipa_granule: plan.granule,
            tso_requested: opts.tso,
            gicr_base: HVF_GICR_BASE,
            gicr_size,
            mpidrs,
            mem: None,
            dispatch_mu: Mutex::new(()),
            shared,
            shutdown,
            paused_flag,
            handles,
            vm_created: true,
            bar4_mapper: Arc::new(HvfBar4Mapper::new(plan.granule, actual_ipa)),
        })
    }

    pub fn attach_memory(&mut self, mem: Arc<GuestMemory>) -> Result<(), String> {
        if self.mem.is_some() {
            return Err("HVF guest RAM is already attached".to_string());
        }
        validate_ipa_region(
            mem.host_ptr() as u64,
            mem.base(),
            mem.len() as u64,
            self.ipa_granule,
            self.ipa_bits,
        )?;
        hv_check(
            unsafe {
                hv_vm_map(
                    mem.host_ptr().cast(),
                    mem.base(),
                    mem.len(),
                    HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
                )
            },
            "hv_vm_map",
        )?;
        self.mem = Some(mem);
        Ok(())
    }

    /// Maps an arbitrary granule-aligned host region into the VM's IPA space after validating
    /// alignment against `self.ipa_granule` (4 KiB or 16 KiB) and the active IPA ceiling.
    pub unsafe fn map_region(
        &self,
        host_ptr: *mut std::ffi::c_void,
        ipa: u64,
        size: usize,
        flags: HvMemoryFlags,
    ) -> Result<(), String> {
        validate_ipa_region(
            host_ptr as u64,
            ipa,
            size as u64,
            self.ipa_granule,
            self.ipa_bits,
        )?;
        hv_check(hv_vm_map(host_ptr, ipa, size, flags), "hv_vm_map")
    }

    /// Unmaps an IPA region after validating granule alignment and IPA bounds.
    pub unsafe fn unmap_region(&self, ipa: u64, size: usize) -> Result<(), String> {
        validate_ipa_region(0, ipa, size as u64, self.ipa_granule, self.ipa_bits)?;
        hv_check(hv_vm_unmap(ipa, size), "hv_vm_unmap")
    }

    /// Updates permissions on a mapped IPA region after validating granule alignment and bounds.
    pub unsafe fn protect_region(
        &self,
        ipa: u64,
        size: usize,
        flags: HvMemoryFlags,
    ) -> Result<(), String> {
        validate_ipa_region(0, ipa, size as u64, self.ipa_granule, self.ipa_bits)?;
        hv_check(hv_vm_protect(ipa, size, flags), "hv_vm_protect")
    }

    pub fn gic_version(&self) -> GicVersion {
        GicVersion::V3
    }

    pub fn gicr_base(&self) -> u64 {
        self.gicr_base
    }

    pub fn gicr_size(&self) -> u64 {
        self.gicr_size
    }

    pub fn spi_backend(&self) -> Arc<dyn SpiBackend> {
        Arc::new(HvfSpiBackend)
    }

    pub fn msi_backend(&self) -> Arc<dyn crate::pci_msi::MsiBackend> {
        Arc::new(HvfSpiBackend)
    }

    pub fn bar4_mapper(&self) -> Arc<HvfBar4Mapper> {
        Arc::clone(&self.bar4_mapper)
    }

    pub fn mpidrs(&self) -> &[u64] {
        &self.mpidrs
    }

    pub fn id_aa64mmfr0_el1(&self) -> u64 {
        self.shared.0.lock().unwrap().id_aa64mmfr0_el1
    }

    pub fn ptrauth_enabled(&self) -> bool {
        self.shared.0.lock().unwrap().ptrauth_enabled
    }

    pub fn cntfrq_el0(&self) -> u64 {
        let freq: u64;
        unsafe {
            std::arch::asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack, preserves_flags));
        }
        freq
    }

    pub fn ipa_bits(&self) -> u32 {
        self.ipa_bits
    }

    pub fn ipa_granule(&self) -> ActiveIpaGranule {
        self.ipa_granule
    }

    pub fn tso_enabled(&self) -> bool {
        self.shared.0.lock().unwrap().tso_enabled
    }

    pub fn tso_supported(&self) -> bool {
        self.shared.0.lock().unwrap().tso_supported
    }

    /// Dispatches a hardware EL1 TLB invalidation (`hv_vcpu_invalidate_tlb`, macOS 27+)
    /// onto every vCPU's owning thread. May be invoked either prior to `run()` or while
    /// all vCPUs are paused/parked. Concurrent callers are serialized and fail closed
    /// if the VM is shutting down.
    pub fn invalidate_tlb_all(&self, op: HvTlbiOp, param: u64) -> Result<(), String> {
        if !supports_vcpu_invalidate_tlb() {
            return Err(
                "hv_vcpu_invalidate_tlb is unsupported on this host (requires macOS 27+ Hypervisor.framework)"
                    .to_string(),
            );
        }
        let _dispatch = self.dispatch_mu.lock().unwrap();
        let (mu, cv) = &*self.shared;
        let mut st = mu.lock().unwrap();
        if self.shutdown.load(Ordering::Acquire) || matches!(st.stage, VcpuStage::Shutdown) {
            return Err("HVF VM is shutting down".to_string());
        }
        if matches!(st.stage, VcpuStage::Running) {
            if !st.paused || st.parked < self.num_cpus {
                return Err(
                    "VM must be paused with all vCPUs parked before invalidate_tlb_all".to_string(),
                );
            }
            st.tlbi_req = Some((op, param));
            st.tlbi_done = 0;
            st.tlbi_err = None;
            st.tlbi_epoch = st.tlbi_epoch.wrapping_add(1).max(1);
            cv.notify_all();
            while st.tlbi_done < self.num_cpus
                && !self.shutdown.load(Ordering::Acquire)
                && !matches!(st.stage, VcpuStage::Shutdown)
            {
                st = cv.wait(st).unwrap();
            }
            if let Some(err) = st.tlbi_err.take() {
                return Err(err);
            }
            if self.shutdown.load(Ordering::Acquire)
                || matches!(st.stage, VcpuStage::Shutdown)
                || st.tlbi_done < self.num_cpus
            {
                return Err(format!(
                    "HVF VM shut down during invalidate_tlb_all ({}/{} vCPUs completed)",
                    st.tlbi_done, self.num_cpus
                ));
            }
            Ok(())
        } else {
            drop(st);
            self.run_stage_sync_locked(VcpuStage::InvalidateTlb(op, param))
        }
    }

    pub fn configure_vcpu0_boot(&self, kernel_gpa: u64) -> Result<(), String> {
        let now = unsafe { mach_absolute_time() };
        let tso_enabled = {
            let mut st = self.shared.0.lock().unwrap();
            st.apple_vma2 = false;
            st.current_vtimer_offset = Some(now);
            st.tso_enabled
        };
        let start = BootStart {
            entry_pc: kernel_gpa,
            x0: FDT_GPA,
            vtimer_offset: now,
            sctlr_override: None,
            cpacr_override: None,
            tso_enabled,
        };
        self.run_stage_sync(VcpuStage::ConfigureColdBoot(start))
    }

    pub fn configure_vcpu0_vma2_boot(&self, entry_pa: u64, boot_args_pa: u64) -> Result<(), String> {
        let now = unsafe { mach_absolute_time() };
        let tso_enabled = {
            let mut st = self.shared.0.lock().unwrap();
            st.apple_vma2 = true;
            st.current_vtimer_offset = Some(now);
            st.tso_enabled
        };
        let start = BootStart {
            entry_pc: entry_pa,
            x0: boot_args_pa,
            vtimer_offset: now,
            sctlr_override: Some(SCTLR_EL1_VMA2_BOOT),
            cpacr_override: Some(CPACR_EL1_FPEN_FULL),
            tso_enabled,
        };
        self.run_stage_sync(VcpuStage::ConfigureColdBoot(start))
    }

    pub fn restore_state(&self, snap: &VmSnapshot) -> Result<(), String> {
        if snap.meta.arch_id != ARCH_HVF_AARCH64 {
            return Err(format!(
                "snapshot arch_id {} is not macOS HVF ARM64 ({ARCH_HVF_AARCH64})",
                snap.meta.arch_id
            ));
        }
        if snap.vcpus.len() != self.num_cpus {
            return Err(format!(
                "snapshot has {} vCPUs, VM has {}",
                snap.vcpus.len(),
                self.num_cpus
            ));
        }
        if snap.vgic.hvf_gic_state.is_empty() {
            return Err("snapshot is missing HVF GICv3 state blob".to_string());
        }
        if let Some(meta) = snap.devices.hvf_meta {
            meta.validate()?;
            if u64::from(meta.ipa_granule_bytes) != self.ipa_granule.bytes() {
                return Err(format!(
                    "snapshot requires {}-byte Stage-2 IPA granule, but VM uses {} ({} bytes)",
                    meta.ipa_granule_bytes,
                    self.ipa_granule.as_str(),
                    self.ipa_granule.bytes()
                ));
            }
        }
        for (idx, v) in snap.vcpus.iter().enumerate() {
            validate_hvf_vcpu_snapshot(v).map_err(|e| format!("vcpu{idx}: {e}"))?;
        }
        let next_tso_enabled = self.tso_requested || snapshot_tso_policy(snap);
        if next_tso_enabled && !self.tso_supported() {
            return Err(
                "snapshot or --tso requires hardware TSO (ACTLR_EL1.EnTSO), which is unsupported on this host"
                    .to_string(),
            );
        }

        // Compute one synchronized monotonic CNTVCT_EL0 epoch across all SMP vCPUs.
        let mut max_saved_cntvct = 0u64;
        for v in &snap.vcpus {
            if let Some(c) = find_saved_cntvct(v) {
                if c > max_saved_cntvct {
                    max_saved_cntvct = c;
                }
            }
        }
        let seed = read_urandom_seed()?;
        let jitter = u64::from_le_bytes(seed[0..8].try_into().unwrap());
        let fork_cntvct = compute_fork_cntvct(max_saved_cntvct, jitter);
        let now = unsafe { mach_absolute_time() };
        let vtimer_offset = now.wrapping_sub(fork_cntvct);

        // Restore GICv3 distributor/redistributor state BEFORE vCPUs run (hv_gic.h:256).
        hv_check(
            unsafe {
                hv_gic_set_state(
                    snap.vgic.hvf_gic_state.as_ptr().cast(),
                    snap.vgic.hvf_gic_state.len(),
                )
            },
            "hv_gic_set_state",
        )?;

        let job = Arc::new(RestoreJob {
            snap: Arc::new(snap.clone()),
            vtimer_offset,
            force_tso: self.tso_requested,
        });
        self.run_stage_sync(VcpuStage::ConfigureRestore(job))?;

        // Commit VM-wide restore state only after both GIC and all vCPU restores succeed.
        {
            let mut st = self.shared.0.lock().unwrap();
            st.tso_enabled = next_tso_enabled;
            st.current_vtimer_offset = Some(vtimer_offset);
        }
        Ok(())
    }

    fn run_stage_sync(&self, stage: VcpuStage) -> Result<(), String> {
        let _dispatch = self.dispatch_mu.lock().unwrap();
        self.run_stage_sync_locked(stage)
    }

    fn run_stage_sync_locked(&self, stage: VcpuStage) -> Result<(), String> {
        let (mu, cv) = &*self.shared;
        let mut st = mu.lock().unwrap();
        if self.shutdown.load(Ordering::Acquire) || matches!(st.stage, VcpuStage::Shutdown) {
            return Err("HVF VM is shutting down".to_string());
        }
        if matches!(st.stage, VcpuStage::Running) {
            return Err("HVF VM is already running".to_string());
        }
        st.stage_epoch = st.stage_epoch.wrapping_add(1).max(1);
        st.stage_done = 0;
        st.stage_err = None;
        st.stage = stage;
        cv.notify_all();
        while st.stage_done < self.num_cpus
            && !self.shutdown.load(Ordering::Acquire)
            && !matches!(st.stage, VcpuStage::Shutdown)
        {
            st = cv.wait(st).unwrap();
        }
        if let Some(err) = st.stage_err.take() {
            return Err(err);
        }
        if self.shutdown.load(Ordering::Acquire)
            || matches!(st.stage, VcpuStage::Shutdown)
            || st.stage_done < self.num_cpus
        {
            return Err(format!(
                "HVF VM shut down during vCPU dispatch ({}/{} vCPUs completed)",
                st.stage_done, self.num_cpus
            ));
        }
        Ok(())
    }

    fn kick_all_vcpus(&self) {
        let ids = self.shared.0.lock().unwrap().vcpu_ids.clone();
        if !ids.is_empty() {
            unsafe {
                let _ = hv_vcpus_exit(ids.as_ptr(), ids.len() as u32);
            }
        }
    }

    pub fn run<FP, FR>(
        mut self,
        mmio: Arc<MmioBus>,
        sig_pipe: &SignalPipe,
        snap_ctx: HvfSnapshotContext,
        ready_fd: &mut Option<OwnedFd>,
        on_pause: FP,
        on_resume: FR,
    ) -> Result<(), String>
    where
        FP: Fn(),
        FR: Fn(),
    {
        let (wake_r, wake_w) = match create_nonblock_pipe() {
            Ok(pair) => pair,
            Err(e) => {
                self.stop_and_join_vcpus();
                if let Some(ref metal) = snap_ctx.metal {
                    metal.shutdown();
                }
                self.teardown_vm();
                return Err(e);
            }
        };
        let mut ctrl_channel = snap_ctx
            .control_stream
            .map(crate::ControlFdChannel::new);
        let control_peer_pid = snap_ctx.control_peer_pid;
        let ctrl_listener = if ctrl_channel.is_some() {
            None
        } else {
            snap_ctx.control_listener
        };

        // Publish MMIO/RAM/wake fd and release vCPU threads into hv_vcpu_run().
        {
            let (mu, cv) = &*self.shared;
            let mut st = mu.lock().unwrap();
            st.runtime_mmio = Some(mmio);
            st.runtime_mem = Some(Arc::clone(&snap_ctx.mem));
            st.wake_write_fd = wake_w.as_raw_fd();
            st.stage_epoch = st.stage_epoch.wrapping_add(1).max(1);
            st.stage = VcpuStage::Running;
            cv.notify_all();
        }

        // vCPUs and network/control sockets are live: signal parent / kido-d immediately.
        let ready_msg = if snap_ctx.ready_msg.is_empty() {
            "READY\n"
        } else {
            snap_ctx.ready_msg
        };
        signal_ready_fd(ready_fd.take(), ready_msg);
        crate::hvf_qos::apply_role(crate::hvf_qos::QosRole::AuxUtility);

        let num_vcpus = self.num_cpus;
        let ipa_bits = self.ipa_bits;
        let cntfrq_hz = match self.cntfrq_el0() {
            0 => 24_000_000,
            f => f,
        };
        let mut is_paused = false;
        let mut vm_clock = crate::metrics::VmRuntimeClock::new();
        let net_metrics = snap_ctx.net_pause.metrics();

        let do_pause = |is_paused: &mut bool, clock: &mut crate::metrics::VmRuntimeClock| {
            if *is_paused {
                return;
            }
            self.paused_flag.store(true, Ordering::Release);
            let (mu, cv) = &*self.shared;
            let mut st = mu.lock().unwrap();
            st.paused = true;
            cv.notify_all();
            let ids = st.vcpu_ids.clone();
            while st.parked < num_vcpus && !self.shutdown.load(Ordering::Acquire) {
                drop(st);
                unsafe {
                    let _ = hv_vcpus_exit(ids.as_ptr(), ids.len() as u32);
                }
                st = mu.lock().unwrap();
                if st.parked >= num_vcpus || self.shutdown.load(Ordering::Acquire) {
                    break;
                }
                let (g, _) = cv.wait_timeout(st, Duration::from_millis(5)).unwrap();
                st = g;
            }
            if !self.shutdown.load(Ordering::Acquire) {
                st.paused_at = Some(Instant::now());
                st.paused_at_ticks = Some(unsafe { mach_absolute_time() });
            }
            drop(st);
            if !self.shutdown.load(Ordering::Acquire) {
                on_pause();
                *is_paused = true;
                clock.on_pause();
            }
        };

        let do_resume = |is_paused: &mut bool, clock: &mut crate::metrics::VmRuntimeClock| {
            if !*is_paused {
                return;
            }
            if !self.shutdown.load(Ordering::Acquire) {
                on_resume();
            }
            let (mu, cv) = &*self.shared;
            let mut st = mu.lock().unwrap();
            let paused_at = st.paused_at.take();
            let paused_at_ticks = st.paused_at_ticks.take();
            if !self.shutdown.load(Ordering::Acquire) {
                if let (Some(cur_off), Some(paused_at), Some(pause_ticks)) =
                    (st.current_vtimer_offset, paused_at, paused_at_ticks)
                {
                    let elapsed_ns =
                        u64::try_from(paused_at.elapsed().as_nanos()).unwrap_or(u64::MAX);
                    let resume_now = unsafe { mach_absolute_time() };
                    if let Some(new_off) = compute_resumed_hvf_vtimer_offset(
                        cur_off,
                        pause_ticks,
                        resume_now,
                        elapsed_ns,
                        cntfrq_hz,
                        MAX_RESUME_CLOCK_ADVANCE_NS,
                    ) {
                        st.current_vtimer_offset = Some(new_off);
                        st.resume_vtimer_offset = Some(new_off);
                        st.resume_clock_done = 0;
                        st.resume_clock_epoch = st.resume_clock_epoch.wrapping_add(1).max(1);
                        cv.notify_all();
                        while st.resume_clock_done < num_vcpus
                            && !self.shutdown.load(Ordering::Acquire)
                        {
                            let (g, _) = cv.wait_timeout(st, Duration::from_millis(10)).unwrap();
                            st = g;
                        }
                    }
                }
            }
            self.paused_flag.store(false, Ordering::Release);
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

        let do_snapshot = |cmd_arg: &str, is_paused: bool, durable: bool| -> Result<(), String> {
            if let Some(reason) = snap_ctx.snapshot_block_reason {
                return Err(reason.to_string());
            }
            if !is_paused {
                return Err("VM must be paused before snapshot".to_string());
            }
            if self.shutdown.load(Ordering::Acquire) {
                return Err("VM is shutting down".to_string());
            }
            let (dir_str, explicit_parent) = crate::parse_snapshot_cmd(cmd_arg)?;
            let dir = validate_snapshot_dir(dir_str)?;
            if let Some(ref metal) = snap_ctx.metal {
                metal.drain_prewarmed_pool();
                metal.quiesce_for_snapshot()?;
            }

            // Capture all vCPUs on their owning threads using one synchronized timestamp,
            // clamping long pauses (> 50 ms) so snapshots never bake in multi-second jumps.
            let raw_now = unsafe { mach_absolute_time() };
            let (vcpu_snaps, vm_tso_policy) = {
                let (mu, cv) = &*self.shared;
                let mut st = mu.lock().unwrap();
                let capture_now = match (
                    st.current_vtimer_offset,
                    st.paused_at,
                    st.paused_at_ticks,
                ) {
                    (Some(cur_off), Some(paused_at), Some(pause_ticks)) => {
                        let elapsed_ns =
                            u64::try_from(paused_at.elapsed().as_nanos()).unwrap_or(u64::MAX);
                        match compute_resumed_hvf_vtimer_offset(
                            cur_off,
                            pause_ticks,
                            raw_now,
                            elapsed_ns,
                            cntfrq_hz,
                            MAX_RESUME_CLOCK_ADVANCE_NS,
                        ) {
                            Some(clamped_off) => {
                                raw_now.wrapping_sub(clamped_off.wrapping_sub(cur_off))
                            }
                            None => raw_now,
                        }
                    }
                    _ => raw_now,
                };
                st.capture_now = capture_now;
                st.capture_epoch = st.capture_epoch.wrapping_add(1).max(1);
                st.captured = 0;
                st.vcpu_snaps.fill(None);
                cv.notify_all();
                while st.captured < num_vcpus && !self.shutdown.load(Ordering::Acquire) {
                    let (g, _) = cv.wait_timeout(st, Duration::from_millis(10)).unwrap();
                    st = g;
                }
                if self.shutdown.load(Ordering::Acquire) {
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
                (out, st.tso_enabled)
            };

            let gic_blob = capture_hvf_gic_state()?;
            let vgic_snap = VgicSnapshot {
                gic_version: GicVersion::V3,
                nr_irqs: HVF_VGIC_NR_IRQS,
                dist_u32: Vec::new(),
                dist_u64: Vec::new(),
                redist_u32: Vec::new(),
                redist_u64: Vec::new(),
                cpu_sysregs: Vec::new(),
                gicv2_banked_dist: Vec::new(),
                gicv2_cpu_regs: Vec::new(),
                level_ppi: Vec::new(),
                level_spi: Vec::new(),
                hvf_gic_state: gic_blob,
            };

            let pci_snap = snap_ctx.pci_bus.snapshot()?;
            let hvf_meta = HvfMetaSnapshot {
                flags: if vm_tso_policy {
                    HVF_META_FLAG_TSO_POLICY
                } else {
                    0
                },
                ipa_granule_bytes: self.ipa_granule.bytes() as u32,
            };
            let devices = DevicesSnapshot {
                spi_sources: snap_ctx.spi_mux.snapshot(),
                pl011: snap_ctx.pl011.snapshot(),
                pl031: snap_ctx.pl031.snapshot(),
                pci: pci_snap,
                domain_ip_cache: snap_ctx.net_pause.domain_ip_cache_snapshot(),
                virtio_inputs: snap_ctx
                    .virtio_inputs
                    .iter()
                    .map(|(slot, dev)| dev.snapshot_state(*slot))
                    .collect(),
                virtio_sound: snap_ctx
                    .virtio_sound
                    .as_ref()
                    .map(|(slot, dev)| dev.snapshot_state(*slot)),
                vmgenid: snap_ctx.vmgenid.as_ref().map(|v| v.snapshot()),
                hvf_meta: Some(hvf_meta),
            };

            crate::persist_snapshot_artifacts(
                &dir,
                &snap_ctx.mem,
                snap_ctx.parent_ram.as_ref(),
                explicit_parent,
                durable,
                snap_ctx.metal.as_ref(),
                snap_ctx.root_blk.as_ref(),
                |state_path, nonzero_pages| {
                    let vm_snap = VmSnapshot {
                        meta: SnapshotMeta {
                            arch_id: ARCH_HVF_AARCH64,
                            gic_version: GicVersion::V3,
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
                    vm_snap.write_to_file_with_sync(state_path, durable)
                },
            )
        };

        let do_promote_disk = |dst_str: &str, is_paused: bool| -> Result<(), String> {
            crate::promote_root_disk(snap_ctx.root_blk.as_ref(), dst_str, is_paused)
        };

        let mut fds = vec![
            libc::pollfd {
                fd: sig_pipe.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_r.as_raw_fd(),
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
                self.shutdown.store(true, Ordering::Release);
                break;
            }
            if (fds[1].revents & libc::POLLIN) != 0 {
                self.shutdown.store(true, Ordering::Release);
                break;
            }
            if (fds[0].revents & libc::POLLIN) != 0 {
                let mut should_stop = false;
                while let Some(sig) = sig_pipe.read_sig() {
                    match sig {
                        libc::SIGUSR1 => do_pause(&mut is_paused, &mut vm_clock),
                        libc::SIGUSR2 => do_resume(&mut is_paused, &mut vm_clock),
                        _ => {
                            should_stop = true;
                        }
                    }
                }
                if should_stop {
                    self.shutdown.store(true, Ordering::Release);
                    break;
                }
            }
            if fds.len() > 2 && (fds[2].revents & (libc::POLLIN | err_mask)) != 0 {
                if let Some(ref mut ch) = ctrl_channel {
                    let (lines, mut eof) = ch.drain_lines();
                    for item in lines {
                        let reply = match item {
                            crate::ControlFdLine::Invalid => "ERR invalid command\n".to_string(),
                            crate::ControlFdLine::TooLong => "ERR command too long\n".to_string(),
                            crate::ControlFdLine::Command(line) => dispatch_hvf_control_command(
                                line.trim_end_matches(&['\r', '\n'][..]),
                                &mut is_paused,
                                &mut vm_clock,
                                &do_pause,
                                &do_resume,
                                &do_snapshot,
                                &do_promote_disk,
                                &do_metrics,
                                snap_ctx.metal.as_ref(),
                                snap_ctx.cold_only_reason,
                            ),
                        };
                        if !ch.write_reply(reply.as_bytes(), Duration::from_secs(5)) {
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
                                        &do_pause,
                                        &do_resume,
                                        &do_snapshot,
                                        &do_promote_disk,
                                        &do_metrics,
                                        snap_ctx.metal.as_ref(),
                                        snap_ctx.cold_only_reason,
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

        // Teardown: unpause + signal shutdown + wake all vCPUs + join, then stop
        // auxiliary workers and VirtioMetal BEFORE destroying HVF VM.
        self.stop_and_join_vcpus();
        let err = self.shared.0.lock().unwrap().first_err.take();
        drop(wake_w);
        drop(wake_r);
        if let Some(ref metal) = snap_ctx.metal {
            metal.shutdown();
        }
        self.teardown_vm();
        match err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn stop_and_join_vcpus(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.paused_flag.store(false, Ordering::Release);
        {
            let (mu, cv) = &*self.shared;
            let mut st = mu.lock().unwrap();
            st.paused = false;
            st.stage = VcpuStage::Shutdown;
            st.stage_epoch = st.stage_epoch.wrapping_add(1).max(1);
            cv.notify_all();
        }
        self.kick_all_vcpus();
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }

    fn teardown_vm(&mut self) {
        self.bar4_mapper.invalidate_vm();
        if let Some(mem) = self.mem.take() {
            unsafe {
                let _ = hv_vm_unmap(mem.base(), mem.len());
            }
        }
        if self.vm_created {
            self.vm_created = false;
            unsafe {
                let _ = hv_vm_destroy();
            }
        }
    }
}

impl Drop for HvfVm {
    fn drop(&mut self) {
        self.stop_and_join_vcpus();
        self.teardown_vm();
    }
}

#[allow(clippy::too_many_arguments)]
fn vcpu_thread_main(
    cpu_idx: usize,
    mpidr: u64,
    mpidrs: Vec<u64>,
    gicr_base: u64,
    gicr_size: u64,
    redist_each: u64,
    initial_tso: bool,
    shared: Arc<(Mutex<SharedState>, Condvar)>,
    shutdown: Arc<AtomicBool>,
    paused_flag: Arc<AtomicBool>,
) {
    crate::hvf_qos::apply_vcpu(cpu_idx as u32);
    let mut vcpu: HvVcpu = 0;
    let mut exit_ptr: *const HvVcpuExit = std::ptr::null();
    let vcfg = unsafe { hv_vcpu_config_create() };
    let create_rc = unsafe { hv_vcpu_create(&mut vcpu, &mut exit_ptr, vcfg) };
    if !vcfg.is_null() {
        unsafe { os_release(vcfg) };
    }
    if create_rc != HV_SUCCESS || exit_ptr.is_null() {
        let (mu, cv) = &*shared;
        let mut st = mu.lock().unwrap();
        if st.create_err.is_none() {
            st.create_err = Some(format!(
                "vcpu{cpu_idx} hv_vcpu_create failed ({:#010x})",
                create_rc as u32
            ));
        }
        cv.notify_all();
        return;
    }

    // Set MPIDR_EL1 immediately so GICv3 redistributor affinity matches FDT /cpus.
    let init_res = (|| -> Result<(u64, u64, u64, bool, bool), String> {
        hv_check(
            unsafe { hv_vcpu_set_sys_reg(vcpu, HV_SYS_MPIDR, mpidr) },
            "hv_vcpu_set_sys_reg(MPIDR_EL1)",
        )?;
        let mut mmfr0 = 0u64;
        hv_check(
            unsafe { hv_vcpu_get_sys_reg(vcpu, HV_SYS_ID_MMFR0, &mut mmfr0) },
            "hv_vcpu_get_sys_reg(ID_AA64MMFR0_EL1)",
        )?;
        let mut default_sctlr = 0u64;
        let _ = unsafe { hv_vcpu_get_sys_reg(vcpu, HV_SYS_SCTLR, &mut default_sctlr) };
        let mut apia_lo = 0u64;
        let ptrauth_ok =
            unsafe { hv_vcpu_get_sys_reg(vcpu, HV_SYS_APIAKEYLO, &mut apia_lo) } == HV_SUCCESS;
        let mut actlr_probe = 0u64;
        let tso_ok =
            unsafe { hv_vcpu_get_sys_reg(vcpu, HV_SYS_ACTLR, &mut actlr_probe) } == HV_SUCCESS;
        if initial_tso {
            enable_vcpu_tso(vcpu)?;
        }
        let mut redist_base = 0u64;
        hv_check(
            unsafe { hv_gic_get_redistributor_base(vcpu, &mut redist_base) },
            "hv_gic_get_redistributor_base",
        )?;
        Ok((mmfr0, default_sctlr, redist_base, ptrauth_ok, tso_ok))
    })();

    let (mmfr0, default_sctlr, redist_base, ptrauth_ok, tso_ok) = match init_res {
        Ok(vals) => vals,
        Err(e) => {
            unsafe {
                let _ = hv_vcpu_destroy(vcpu);
            }
            let (mu, cv) = &*shared;
            let mut st = mu.lock().unwrap();
            if st.create_err.is_none() {
                st.create_err = Some(format!("vcpu{cpu_idx} init: {e}"));
            }
            cv.notify_all();
            return;
        }
    };

    {
        let (mu, cv) = &*shared;
        let mut st = mu.lock().unwrap();
        st.vcpu_ids[cpu_idx] = vcpu;
        st.redist_bases[cpu_idx] = redist_base;
        if cpu_idx == 0 {
            st.id_aa64mmfr0_el1 = mmfr0;
            st.ptrauth_enabled = ptrauth_ok;
            st.tso_supported = tso_ok;
        }
        st.created_count += 1;
        cv.notify_all();
    }

    // Initialization loop: wait for ColdBoot / Restore / TLBI configuration, then Running / Shutdown.
    let mut last_stage_epoch = 0u64;
    let (mmio, mem, pv_hvc_enabled) = loop {
        let (mu, cv) = &*shared;
        let mut st = mu.lock().unwrap();
        while st.stage_epoch == last_stage_epoch && !shutdown.load(Ordering::Acquire) {
            st = cv.wait(st).unwrap();
        }
        if shutdown.load(Ordering::Acquire) {
            drop(st);
            unsafe {
                let _ = hv_vcpu_destroy(vcpu);
            }
            return;
        }
        last_stage_epoch = st.stage_epoch;
        match &st.stage {
            VcpuStage::WaitingInit => continue,
            VcpuStage::Shutdown => {
                drop(st);
                unsafe {
                    let _ = hv_vcpu_destroy(vcpu);
                }
                return;
            }
            VcpuStage::ConfigureColdBoot(boot) => {
                let handled_epoch = last_stage_epoch;
                let boot = *boot;
                drop(st);
                let res = configure_vcpu_cold_boot(vcpu, cpu_idx, boot, default_sctlr);
                let mut st = mu.lock().unwrap();
                if st.stage_epoch == handled_epoch {
                    if let Err(e) = res {
                        if st.stage_err.is_none() {
                            st.stage_err = Some(format!("vcpu{cpu_idx} boot setup: {e}"));
                        }
                    } else {
                        st.psci[cpu_idx].online = cpu_idx == 0;
                        st.psci[cpu_idx].pending_on = None;
                    }
                    st.stage_done += 1;
                    cv.notify_all();
                }
            }
            VcpuStage::ConfigureRestore(job) => {
                let handled_epoch = last_stage_epoch;
                let job = Arc::clone(job);
                drop(st);
                let vcpu_snap = &job.snap.vcpus[cpu_idx];
                let res = restore_vcpu_state(vcpu, vcpu_snap, job.vtimer_offset, job.force_tso);
                let online = vcpu_snap.mp_state == 0;
                let mut st = mu.lock().unwrap();
                if st.stage_epoch == handled_epoch {
                    if let Err(e) = res {
                        if st.stage_err.is_none() {
                            st.stage_err = Some(format!("vcpu{cpu_idx} restore: {e}"));
                        }
                    } else {
                        st.psci[cpu_idx].online = online;
                        st.psci[cpu_idx].pending_on = None;
                    }
                    st.stage_done += 1;
                    cv.notify_all();
                }
            }
            VcpuStage::InvalidateTlb(op, param) => {
                let handled_epoch = last_stage_epoch;
                let (op, param) = (*op, *param);
                drop(st);
                let res = invalidate_vcpu_tlb(vcpu, op, param);
                let mut st = mu.lock().unwrap();
                if st.stage_epoch == handled_epoch {
                    if let Err(e) = res {
                        if st.stage_err.is_none() {
                            st.stage_err = Some(format!("vcpu{cpu_idx} invalidate_tlb: {e}"));
                        }
                    }
                    st.stage_done += 1;
                    cv.notify_all();
                }
            }
            VcpuStage::Running => {
                let mmio = st.runtime_mmio.clone();
                let mem = st.runtime_mem.clone();
                let pv_hvc_enabled = st.apple_vma2;
                drop(st);
                match (mmio, mem) {
                    (Some(m), Some(gm)) => break (m, gm, pv_hvc_enabled),
                    _ => {
                        unsafe {
                            let _ = hv_vcpu_destroy(vcpu);
                        }
                        return;
                    }
                }
            }
        }
    };

    // Main vCPU execution loop.
    let mut last_capture_epoch = 0u64;
    let mut last_resume_clock_epoch = 0u64;
    let mut last_tlbi_epoch = 0u64;
    while !shutdown.load(Ordering::Acquire) {
        // Check pause barrier, powered-off PSCI state, or pending PSCI_CPU_ON wakeup.
        let need_park = paused_flag.load(Ordering::Acquire) || {
            let st = shared.0.lock().unwrap();
            st.paused || !st.psci[cpu_idx].online || st.psci[cpu_idx].pending_on.is_some()
        };
        if need_park {
            let mut vcpu0_offset = None;
            if cpu_idx == 0 {
                let mut off = 0u64;
                if unsafe { hv_vcpu_get_vtimer_offset(vcpu, &mut off) } == HV_SUCCESS {
                    vcpu0_offset = Some(off);
                }
            }
            let (mu, cv) = &*shared;
            let mut st = mu.lock().unwrap();
            if let Some(off) = vcpu0_offset {
                st.current_vtimer_offset = Some(off);
            }
            st.parked += 1;
            cv.notify_all();
            let mut wakeup_boot: Option<(u64, u64, bool)> = None;
            while !shutdown.load(Ordering::Acquire) {
                if st.resume_clock_epoch != last_resume_clock_epoch {
                    last_resume_clock_epoch = st.resume_clock_epoch;
                    let new_off = st.resume_vtimer_offset;
                    drop(st);
                    if let Some(off) = new_off {
                        let _ = unsafe { hv_vcpu_set_vtimer_offset(vcpu, off) };
                    }
                    st = mu.lock().unwrap();
                    st.resume_clock_done += 1;
                    cv.notify_all();
                    continue;
                }
                if st.tlbi_epoch != last_tlbi_epoch {
                    let handled_tlbi_epoch = st.tlbi_epoch;
                    last_tlbi_epoch = handled_tlbi_epoch;
                    let req = st.tlbi_req;
                    drop(st);
                    let res = match req {
                        Some((op, param)) => invalidate_vcpu_tlb(vcpu, op, param),
                        None => Ok(()),
                    };
                    st = mu.lock().unwrap();
                    if st.tlbi_epoch == handled_tlbi_epoch {
                        if let Err(e) = res {
                            if st.tlbi_err.is_none() {
                                st.tlbi_err = Some(format!("vcpu{cpu_idx} invalidate_tlb: {e}"));
                            }
                        }
                        st.tlbi_done += 1;
                        cv.notify_all();
                    }
                    continue;
                }
                if st.capture_epoch != last_capture_epoch {
                    last_capture_epoch = st.capture_epoch;
                    let capture_now = st.capture_now;
                    let is_online = st.psci[cpu_idx].online;
                    let tso_enabled = st.tso_enabled;
                    let pending = st.psci[cpu_idx].pending_on.take();
                    drop(st);
                    let (cap, restore_pending) = materialize_pending_psci_for_capture(
                        pending,
                        |entry_pc, ctx_id| {
                            configure_vcpu_psci_on(
                                vcpu,
                                entry_pc,
                                ctx_id,
                                default_sctlr,
                                tso_enabled,
                            )
                        },
                        || capture_vcpu_state(vcpu, mpidr, is_online, capture_now),
                    );
                    st = mu.lock().unwrap();
                    if let Some(pending_req) = restore_pending {
                        if st.psci[cpu_idx].pending_on.is_none() {
                            st.psci[cpu_idx].pending_on = Some(pending_req);
                        }
                    }
                    st.vcpu_snaps[cpu_idx] = Some(cap);
                    st.captured += 1;
                    cv.notify_all();
                    continue;
                }
                if !st.paused {
                    if let Some((entry, ctx_id)) = st.psci[cpu_idx].pending_on.take() {
                        let tso_enabled = st.tso_enabled;
                        wakeup_boot = Some((entry, ctx_id, tso_enabled));
                        break;
                    }
                    if st.psci[cpu_idx].online {
                        break;
                    }
                }
                st = cv.wait(st).unwrap();
            }
            st.parked = st.parked.saturating_sub(1);
            cv.notify_all();
            drop(st);

            if shutdown.load(Ordering::Acquire) {
                break;
            }
            if let Some((entry_pc, ctx_id, tso_enabled)) = wakeup_boot {
                if let Err(e) =
                    configure_vcpu_psci_on(vcpu, entry_pc, ctx_id, default_sctlr, tso_enabled)
                {
                    record_err_and_shutdown(&shared, &shutdown, format!("vcpu{cpu_idx}: {e}"));
                    break;
                }
            }
            continue;
        }

        let rc = unsafe { hv_vcpu_run(vcpu) };
        if rc != HV_SUCCESS {
            record_err_and_shutdown(
                &shared,
                &shutdown,
                format!("vcpu{cpu_idx} hv_vcpu_run failed ({:#010x})", rc as u32),
            );
            break;
        }
        let exit = unsafe { *exit_ptr };
        match exit.reason {
            HV_EXIT_CANCELED => {
                // Pause, snapshot, or shutdown kick. Loop back to check flags.
            }
            HV_EXIT_VTIMER => {
                // With hv_gic_create, vtimer is normally delivered in-kernel.
                // Clear mask defensively if this exit ever occurs.
                let _ = unsafe { hv_vcpu_set_vtimer_mask(vcpu, false) };
            }
            HV_EXIT_EXCEPTION => {
                let esr = exit.exception.syndrome;
                let ec = (esr >> 26) & 0x3f;
                let iss = esr & 0x01ff_ffff;
                let res = match ec {
                    EC_DABT_LOW => handle_data_abort(
                        vcpu,
                        iss,
                        exit.exception.physical_address,
                        &mmio,
                        &mem,
                        gicr_base,
                        gicr_size,
                        redist_base,
                        redist_each,
                        mpidrs.len(),
                    ),
                    EC_HVC64 | EC_SMC64 => {
                        let advance_pc = ec == EC_SMC64;
                        handle_psci_smccc(
                            vcpu,
                            cpu_idx,
                            &mpidrs,
                            &mem,
                            advance_pc,
                            pv_hvc_enabled,
                            &shared,
                            &shutdown,
                        )
                    }
                    EC_WF_TRAP => {
                        thread::yield_now();
                        advance_vcpu_pc(vcpu)
                    }
                    EC_SYSREG => handle_trapped_sysreg(vcpu, iss),
                    _ => {
                        let pc = get_reg(vcpu, HV_REG_PC).unwrap_or(0);
                        let cpsr = get_reg(vcpu, HV_REG_CPSR).unwrap_or(0);
                        Err(format!(
                            "unhandled exception ec={ec:#x} iss={iss:#x} pc={pc:#x} cpsr={cpsr:#x} va={:#x} ipa={:#x}",
                            exit.exception.virtual_address, exit.exception.physical_address
                        ))
                    }
                };
                if let Err(e) = res {
                    record_err_and_shutdown(&shared, &shutdown, format!("vcpu{cpu_idx}: {e}"));
                    break;
                }
            }
            other => {
                record_err_and_shutdown(
                    &shared,
                    &shutdown,
                    format!("vcpu{cpu_idx} unexpected exit reason {other}"),
                );
                break;
            }
        }
    }

    unsafe {
        let _ = hv_vcpu_destroy(vcpu);
    }
}

fn record_err_and_shutdown(
    shared: &Arc<(Mutex<SharedState>, Condvar)>,
    shutdown: &Arc<AtomicBool>,
    msg: String,
) {
    shutdown.store(true, Ordering::Release);
    let (mu, cv) = &**shared;
    let mut st = mu.lock().unwrap();
    if st.first_err.is_none() {
        st.first_err = Some(msg);
    }
    let wake_fd = st.wake_write_fd;
    let ids = st.vcpu_ids.clone();
    cv.notify_all();
    drop(st);
    wake_main_loop(wake_fd);
    if !ids.is_empty() {
        unsafe {
            let _ = hv_vcpus_exit(ids.as_ptr(), ids.len() as u32);
        }
    }
}

fn trigger_clean_shutdown(
    shared: &Arc<(Mutex<SharedState>, Condvar)>,
    shutdown: &Arc<AtomicBool>,
) {
    shutdown.store(true, Ordering::Release);
    let (mu, cv) = &**shared;
    let st = mu.lock().unwrap();
    let wake_fd = st.wake_write_fd;
    let ids = st.vcpu_ids.clone();
    cv.notify_all();
    drop(st);
    wake_main_loop(wake_fd);
    if !ids.is_empty() {
        unsafe {
            let _ = hv_vcpus_exit(ids.as_ptr(), ids.len() as u32);
        }
    }
}

fn wake_main_loop(wake_fd: libc::c_int) {
    if wake_fd >= 0 {
        let b = 1u8;
        unsafe {
            let _ = libc::write(wake_fd, (&b as *const u8).cast::<libc::c_void>(), 1);
        }
    }
}

#[inline]
fn get_reg(vcpu: HvVcpu, reg: u32) -> Result<u64, String> {
    let mut val = 0u64;
    hv_check(unsafe { hv_vcpu_get_reg(vcpu, reg, &mut val) }, "hv_vcpu_get_reg")?;
    Ok(val)
}

#[inline]
fn set_reg(vcpu: HvVcpu, reg: u32, val: u64) -> Result<(), String> {
    hv_check(unsafe { hv_vcpu_set_reg(vcpu, reg, val) }, "hv_vcpu_set_reg")
}

#[inline]
fn get_sys_reg(vcpu: HvVcpu, reg: u16) -> Result<u64, String> {
    let mut val = 0u64;
    hv_check(
        unsafe { hv_vcpu_get_sys_reg(vcpu, reg, &mut val) },
        "hv_vcpu_get_sys_reg",
    )?;
    Ok(val)
}

#[inline]
fn set_sys_reg(vcpu: HvVcpu, reg: u16, val: u64) -> Result<(), String> {
    hv_check(
        unsafe { hv_vcpu_set_sys_reg(vcpu, reg, val) },
        "hv_vcpu_set_sys_reg",
    )
}

#[inline]
fn advance_vcpu_pc(vcpu: HvVcpu) -> Result<(), String> {
    let pc = get_reg(vcpu, HV_REG_PC)?;
    set_reg(vcpu, HV_REG_PC, pc.wrapping_add(4))
}

fn configure_vcpu_cold_boot(
    vcpu: HvVcpu,
    cpu_idx: usize,
    boot: BootStart,
    default_sctlr: u64,
) -> Result<(), String> {
    hv_check(
        unsafe { hv_vcpu_set_vtimer_offset(vcpu, boot.vtimer_offset) },
        "hv_vcpu_set_vtimer_offset",
    )?;
    if boot.tso_enabled {
        enable_vcpu_tso(vcpu)?;
    }
    if cpu_idx == 0 {
        set_reg(vcpu, HV_REG_CPSR, PSTATE_EL1H_MASKED)?;
        set_reg(vcpu, HV_REG_PC, boot.entry_pc)?;
        set_reg(vcpu, HV_REG_X0, boot.x0)?;
        set_reg(vcpu, HV_REG_X0 + 1, 0)?;
        set_reg(vcpu, HV_REG_X0 + 2, 0)?;
        set_reg(vcpu, HV_REG_X0 + 3, 0)?;
        // Ensure MMU and caches are off per ARM64 boot protocol unless overridden.
        let sctlr = boot
            .sctlr_override
            .unwrap_or(default_sctlr & !((1 << 0) | (1 << 2) | (1 << 12)));
        set_sys_reg(vcpu, HV_SYS_SCTLR, sctlr)?;
        if let Some(cpacr) = boot.cpacr_override {
            set_sys_reg(vcpu, HV_SYS_CPACR, cpacr)?;
        }
    }
    Ok(())
}

fn materialize_pending_psci_for_capture<T, FInit, FCap>(
    pending: Option<(u64, u64)>,
    init_psci: FInit,
    capture: FCap,
) -> (Result<T, String>, Option<(u64, u64)>)
where
    FInit: FnOnce(u64, u64) -> Result<(), String>,
    FCap: FnOnce() -> Result<T, String>,
{
    match pending {
        Some((entry_pc, ctx_id)) => match init_psci(entry_pc, ctx_id) {
            Ok(()) => (capture(), None),
            Err(e) => (Err(e), Some((entry_pc, ctx_id))),
        },
        None => (capture(), None),
    }
}

fn configure_vcpu_psci_on(
    vcpu: HvVcpu,
    entry_pc: u64,
    context_id: u64,
    default_sctlr: u64,
    tso_enabled: bool,
) -> Result<(), String> {
    set_reg(vcpu, HV_REG_CPSR, PSTATE_EL1H_MASKED)?;
    set_reg(vcpu, HV_REG_PC, entry_pc)?;
    set_reg(vcpu, HV_REG_X0, context_id)?;
    for r in 1..=30u32 {
        set_reg(vcpu, HV_REG_X0 + r, 0)?;
    }
    set_sys_reg(
        vcpu,
        HV_SYS_SCTLR,
        default_sctlr & !((1 << 0) | (1 << 2) | (1 << 12)),
    )?;
    set_sys_reg(vcpu, HV_SYS_SP_EL0, 0)?;
    set_sys_reg(vcpu, HV_SYS_SP_EL1, 0)?;
    if tso_enabled {
        enable_vcpu_tso(vcpu)?;
    }
    Ok(())
}

fn validate_hvf_gic_layout(gicr_size: u64, redist_each: u64, num_cpus: usize) -> Result<(), String> {
    if HVF_GICR_BASE
        .checked_add(gicr_size)
        .is_none_or(|e| e > PCIE_MMIO32_BASE)
    {
        return Err(format!(
            "HVF GIC redistributor region {HVF_GICR_BASE:#x}+{gicr_size:#x} overlaps PCIe MMIO32 ({PCIE_MMIO32_BASE:#x})"
        ));
    }
    if redist_each == 0 {
        return Err("hv_gic_get_redistributor_size returned 0".to_string());
    }
    let needed = (num_cpus as u64)
        .checked_mul(redist_each)
        .ok_or_else(|| "HVF GIC redistributor total size overflow".to_string())?;
    if needed > gicr_size {
        return Err(format!(
            "HVF GIC redistributor frames ({num_cpus} * {redist_each:#x} = {needed:#x}) exceed region {gicr_size:#x}"
        ));
    }
    Ok(())
}

fn check_data_abort_iss(iss: u64, ipa: u64) -> Result<(), String> {
    if (iss & DABT_ISS_S1PTW) != 0 {
        return Err(format!(
            "unhandled S1PTW data abort at ipa={ipa:#x} (iss={iss:#x})"
        ));
    }
    if (iss & DABT_ISS_CM) != 0 {
        return Err(format!(
            "unhandled cache-maintenance data abort at ipa={ipa:#x} (iss={iss:#x})"
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_data_abort(
    vcpu: HvVcpu,
    iss: u64,
    ipa: u64,
    mmio: &MmioBus,
    mem: &GuestMemory,
    gicr_base: u64,
    gicr_size: u64,
    redist_base: u64,
    redist_each: u64,
    num_cpus: usize,
) -> Result<(), String> {
    check_data_abort_iss(iss, ipa)?;
    let isv = ((iss >> 24) & 1) != 0;
    if isv {
        let sas = ((iss >> 22) & 0x3) as usize;
        let width = 1usize << sas;
        let sse = ((iss >> 21) & 1) != 0;
        let srt = ((iss >> 16) & 0x1f) as u32;
        let sf = ((iss >> 15) & 1) != 0;
        let wnr = ((iss >> 6) & 1) != 0;

        if wnr {
            let val = if srt == 31 {
                0u64
            } else {
                get_reg(vcpu, HV_REG_X0 + srt)?
            };
            let bytes = val.to_le_bytes();
            mmio.write(ipa, &bytes[..width]);
        } else {
            let mut buf = [0u8; 8];
            mmio.read(ipa, &mut buf[..width]);
            if srt != 31 {
                let raw = u64::from_le_bytes(buf);
                let sign_bits = if sse {
                    Some(if sf { 64 } else { 32 })
                } else {
                    None
                };
                let val = sign_extend_nisv(raw, width as u8, sign_bits);
                set_reg(vcpu, HV_REG_X0 + srt, val)?;
            }
        }
        return advance_vcpu_pc(vcpu);
    }

    // ISV=0 fallback (pre/post-index writeback, LDP/STP): translate PC and decode instruction.
    let pc = get_reg(vcpu, HV_REG_PC)?;
    let sctlr = get_sys_reg(vcpu, HV_SYS_SCTLR)?;
    let tcr = get_sys_reg(vcpu, HV_SYS_TCR)?;
    let ttbr0 = get_sys_reg(vcpu, HV_SYS_TTBR0)?;
    let ttbr1 = get_sys_reg(vcpu, HV_SYS_TTBR1)?;

    let pc_gpa = translate_arm64_va(pc, sctlr, tcr, ttbr0, ttbr1, |pa| {
        let mut b = [0u8; 8];
        mem.read_slice(pa, &mut b).ok()?;
        Some(u64::from_le_bytes(b))
    })
    .ok_or_else(|| format!("NISV cannot translate PC={pc:#x} (ipa={ipa:#x}, iss={iss:#x})"))?;

    let mut insn_bytes = [0u8; 4];
    mem.read_slice(pc_gpa, &mut insn_bytes)
        .map_err(|e| format!("NISV read insn at pc_gpa={pc_gpa:#x}: {e}"))?;
    let insn = u32::from_le_bytes(insn_bytes);
    let dec = decode_arm64_nisv_insn(insn).ok_or_else(|| {
        format!("NISV unsupported insn {insn:#010x} at PC={pc:#x} (ipa={ipa:#x}, iss={iss:#x})")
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
        let op_ipa = ipa
            .checked_add((idx * width) as u64)
            .ok_or_else(|| format!("NISV IPA overflow at {ipa:#x}"))?;
        let mut data = [0u8; 8];
        match dec.kind {
            NisvKind::Store => {
                let val = if rt == 31 {
                    0u64
                } else {
                    get_reg(vcpu, HV_REG_X0 + (rt as u32))?
                };
                data.copy_from_slice(&val.to_le_bytes());
                if !hvf_gic_nisv_mmio(
                    vcpu,
                    op_ipa,
                    true,
                    &mut data[..width],
                    gicr_base,
                    gicr_size,
                    redist_base,
                    redist_each,
                    num_cpus,
                )? {
                    mmio.write(op_ipa, &data[..width]);
                }
            }
            NisvKind::Load { sign_extend_bits } => {
                if !hvf_gic_nisv_mmio(
                    vcpu,
                    op_ipa,
                    false,
                    &mut data[..width],
                    gicr_base,
                    gicr_size,
                    redist_base,
                    redist_each,
                    num_cpus,
                )? {
                    mmio.read(op_ipa, &mut data[..width]);
                }
                if rt != 31 {
                    let raw = u64::from_le_bytes(data);
                    let val = sign_extend_nisv(raw, dec.width, sign_extend_bits);
                    set_reg(vcpu, HV_REG_X0 + (rt as u32), val)?;
                }
            }
        }
    }

    if let Some(delta) = dec.writeback {
        if dec.rn == 31 {
            let cpsr = get_reg(vcpu, HV_REG_CPSR)?;
            let sp_reg = if (cpsr & 1) != 0 {
                HV_SYS_SP_EL1
            } else {
                HV_SYS_SP_EL0
            };
            let cur = get_sys_reg(vcpu, sp_reg)?;
            set_sys_reg(vcpu, sp_reg, cur.wrapping_add(delta as u64))?;
        } else {
            let reg = HV_REG_X0 + (dec.rn as u32);
            let cur = get_reg(vcpu, reg)?;
            set_reg(vcpu, reg, cur.wrapping_add(delta as u64))?;
        }
    }

    set_reg(vcpu, HV_REG_PC, pc.wrapping_add(4))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GicNisvTarget {
    NotGic,
    Dist(u16),
    OwnRedist(u32),
    UnpopulatedRedist,
}

fn classify_gic_nisv_access(
    ipa: u64,
    width: usize,
    gicr_base: u64,
    gicr_size: u64,
    redist_base: u64,
    redist_each: u64,
    num_cpus: usize,
) -> Result<GicNisvTarget, String> {
    let end = ipa
        .checked_add(width as u64)
        .ok_or_else(|| format!("GIC NISV IPA overflow at {ipa:#x}"))?;
    let gicd_end = GICD_BASE + GICD_SIZE;
    if ipa < gicd_end && end > GICD_BASE {
        if ipa < GICD_BASE || end > gicd_end {
            return Err(format!(
                "GICD NISV access {ipa:#x}..{end:#x} straddles distributor boundary"
            ));
        }
        return Ok(GicNisvTarget::Dist((ipa - GICD_BASE) as u16));
    }

    let gicr_end = gicr_base
        .checked_add(gicr_size)
        .ok_or_else(|| "GICR range overflow".to_string())?;
    if ipa < gicr_end && end > gicr_base {
        if ipa < gicr_base || end > gicr_end {
            return Err(format!(
                "GICR NISV access {ipa:#x}..{end:#x} straddles redistributor region boundary"
            ));
        }
        if redist_each == 0 {
            return Err("GICR NISV access with zero redistributor stride".to_string());
        }
        if redist_base >= gicr_base
            && redist_base
                .checked_add(redist_each)
                .is_some_and(|own_end| ipa >= redist_base && end <= own_end)
        {
            return Ok(GicNisvTarget::OwnRedist((ipa - redist_base) as u32));
        }
        let populated_end = (num_cpus as u64)
            .checked_mul(redist_each)
            .and_then(|bytes| gicr_base.checked_add(bytes))
            .unwrap_or(gicr_end)
            .min(gicr_end);
        if ipa >= populated_end {
            return Ok(GicNisvTarget::UnpopulatedRedist);
        }
        return Err(format!(
            "cross-vCPU GICR NISV MMIO unsupported: ipa={ipa:#x} width={width} own_redist_base={redist_base:#x}"
        ));
    }

    Ok(GicNisvTarget::NotGic)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GicNisvOp {
    Direct,
    Sub32 { aligned_off: u32, lane: usize },
}

fn plan_gic_nisv_op(
    is_dist: bool,
    off: u32,
    width: usize,
    is_write: bool,
    ipa: u64,
) -> Result<GicNisvOp, String> {
    match width {
        4 => {
            if (off & 3) != 0 {
                return Err(format!(
                    "unaligned 32-bit GIC NISV access at ipa={ipa:#x} off={off:#x}"
                ));
            }
            Ok(GicNisvOp::Direct)
        }
        8 => {
            if (off & 7) != 0 {
                return Err(format!(
                    "unaligned 64-bit GIC NISV access at ipa={ipa:#x} off={off:#x}"
                ));
            }
            Ok(GicNisvOp::Direct)
        }
        1 | 2 => {
            let lane = (off & 3) as usize;
            if (width == 2 && (off & 1) != 0) || lane + width > 4 {
                return Err(format!(
                    "unaligned sub-32-bit GIC NISV access at ipa={ipa:#x} off={off:#x} width={width}"
                ));
            }
            if is_write {
                let byte_writable = if is_dist {
                    u16::try_from(off)
                        .is_ok_and(|o| (GICD_IPRIORITYR_START..GICD_IPRIORITYR_END).contains(&o))
                } else {
                    (GICR_IPRIORITYR_START..GICR_IPRIORITYR_END).contains(&off)
                };
                if !byte_writable {
                    return Err(format!(
                        "unsupported sub-32-bit GIC NISV write at ipa={ipa:#x} width={width}"
                    ));
                }
            }
            Ok(GicNisvOp::Sub32 {
                aligned_off: off & !3,
                lane,
            })
        }
        _ => Err(format!(
            "unsupported GIC NISV access width {width} at ipa={ipa:#x}"
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn hvf_gic_nisv_mmio(
    vcpu: HvVcpu,
    ipa: u64,
    is_write: bool,
    buf: &mut [u8],
    gicr_base: u64,
    gicr_size: u64,
    redist_base: u64,
    redist_each: u64,
    num_cpus: usize,
) -> Result<bool, String> {
    let width = buf.len();
    match classify_gic_nisv_access(
        ipa,
        width,
        gicr_base,
        gicr_size,
        redist_base,
        redist_each,
        num_cpus,
    )? {
        GicNisvTarget::NotGic => Ok(false),
        GicNisvTarget::UnpopulatedRedist => {
            if !is_write {
                buf.fill(0);
            }
            Ok(true)
        }
        GicNisvTarget::Dist(off) => {
            match plan_gic_nisv_op(true, u32::from(off), width, is_write, ipa)? {
                GicNisvOp::Direct => {
                    if is_write {
                        let mut raw = [0u8; 8];
                        raw[..width].copy_from_slice(buf);
                        let val = u64::from_le_bytes(raw);
                        hv_check(
                            unsafe { hv_gic_set_distributor_reg(off, val) },
                            "hv_gic_set_distributor_reg",
                        )?;
                    } else {
                        let mut val = 0u64;
                        hv_check(
                            unsafe { hv_gic_get_distributor_reg(off, &mut val) },
                            "hv_gic_get_distributor_reg",
                        )?;
                        let bytes = val.to_le_bytes();
                        buf.copy_from_slice(&bytes[..width]);
                    }
                }
                GicNisvOp::Sub32 { aligned_off, lane } => {
                    let reg = aligned_off as u16;
                    let mut val = 0u64;
                    hv_check(
                        unsafe { hv_gic_get_distributor_reg(reg, &mut val) },
                        "hv_gic_get_distributor_reg",
                    )?;
                    let mut bytes = val.to_le_bytes();
                    if is_write {
                        bytes[lane..lane + width].copy_from_slice(buf);
                        let merged = u64::from(u32::from_le_bytes(bytes[..4].try_into().unwrap()));
                        hv_check(
                            unsafe { hv_gic_set_distributor_reg(reg, merged) },
                            "hv_gic_set_distributor_reg",
                        )?;
                    } else {
                        buf.copy_from_slice(&bytes[lane..lane + width]);
                    }
                }
            }
            Ok(true)
        }
        GicNisvTarget::OwnRedist(off) => {
            match plan_gic_nisv_op(false, off, width, is_write, ipa)? {
                GicNisvOp::Direct => {
                    if is_write {
                        let mut raw = [0u8; 8];
                        raw[..width].copy_from_slice(buf);
                        let val = u64::from_le_bytes(raw);
                        hv_check(
                            unsafe { hv_gic_set_redistributor_reg(vcpu, off, val) },
                            "hv_gic_set_redistributor_reg",
                        )?;
                    } else {
                        let mut val = 0u64;
                        hv_check(
                            unsafe { hv_gic_get_redistributor_reg(vcpu, off, &mut val) },
                            "hv_gic_get_redistributor_reg",
                        )?;
                        let bytes = val.to_le_bytes();
                        buf.copy_from_slice(&bytes[..width]);
                    }
                }
                GicNisvOp::Sub32 { aligned_off, lane } => {
                    let mut val = 0u64;
                    hv_check(
                        unsafe { hv_gic_get_redistributor_reg(vcpu, aligned_off, &mut val) },
                        "hv_gic_get_redistributor_reg",
                    )?;
                    let mut bytes = val.to_le_bytes();
                    if is_write {
                        bytes[lane..lane + width].copy_from_slice(buf);
                        let merged = u64::from(u32::from_le_bytes(bytes[..4].try_into().unwrap()));
                        hv_check(
                            unsafe { hv_gic_set_redistributor_reg(vcpu, aligned_off, merged) },
                            "hv_gic_set_redistributor_reg",
                        )?;
                    } else {
                        buf.copy_from_slice(&bytes[lane..lane + width]);
                    }
                }
            }
            Ok(true)
        }
    }
}

#[inline]
fn is_trapped_actlr_el1(iss: u64) -> bool {
    (iss & SYSREG_ISS_ID_MASK) == SYSREG_ISS_ACTLR_EL1
}

/// Masks a guest `ACTLR_EL1` write strictly to the HVF-exposed `EnTSO` bit (bit 1).
#[inline]
fn mask_actlr_el1_write(val: u64) -> u64 {
    val & HV_ACTLR_ENTSO
}

fn handle_trapped_sysreg(vcpu: HvVcpu, iss: u64) -> Result<(), String> {
    let is_read = (iss & 1) != 0;
    let rt = ((iss >> 5) & 0x1f) as u32;
    if is_trapped_actlr_el1(iss) {
        if is_read {
            let mut val = 0u64;
            let rc = unsafe { hv_vcpu_get_sys_reg(vcpu, HV_SYS_ACTLR, &mut val) };
            let out = if rc == HV_SUCCESS {
                val & HV_ACTLR_ENTSO
            } else {
                0
            };
            if rt != 31 {
                set_reg(vcpu, HV_REG_X0 + rt, out)?;
            }
        } else {
            let raw = if rt == 31 {
                0
            } else {
                get_reg(vcpu, HV_REG_X0 + rt)?
            };
            let masked = mask_actlr_el1_write(raw);
            let rc = unsafe { hv_vcpu_set_sys_reg(vcpu, HV_SYS_ACTLR, masked) };
            if rc != HV_SUCCESS && rc != HV_UNSUPPORTED {
                hv_check(rc, "hv_vcpu_set_sys_reg(ACTLR_EL1 trap)")?;
            }
        }
        return advance_vcpu_pc(vcpu);
    }
    if is_read && rt != 31 {
        set_reg(vcpu, HV_REG_X0 + rt, 0)?;
    }
    advance_vcpu_pc(vcpu)
}

fn validate_psci_target_mpidr(is_32: bool, raw: u64, mpidrs: &[u64]) -> Result<usize, u64> {
    let target = if is_32 {
        let v = u64::from(raw as u32);
        if (v & !PSCI_AFF32_MASK) != 0 {
            return Err(PSCI_RET_INVALID);
        }
        v
    } else {
        if (raw & !PSCI_AFF64_MASK) != 0 {
            return Err(PSCI_RET_INVALID);
        }
        raw
    };
    mpidrs
        .iter()
        .position(|&m| mpidr_to_dt_affinity(m) == target)
        .ok_or(PSCI_RET_INVALID)
}

fn validate_psci_cpu_on(
    is_32: bool,
    x1: u64,
    x2: u64,
    x3: u64,
    mpidrs: &[u64],
    ram_base: u64,
    ram_end: u64,
) -> Result<(usize, u64, u64), u64> {
    let idx = validate_psci_target_mpidr(is_32, x1, mpidrs)?;
    let entry_pc = if is_32 { u64::from(x2 as u32) } else { x2 };
    let ctx_id = if is_32 { u64::from(x3 as u32) } else { x3 };
    if (entry_pc & 3) != 0
        || entry_pc < ram_base
        || entry_pc.checked_add(4).is_none_or(|e| e > ram_end)
    {
        return Err(PSCI_RET_INVALID_ADDR);
    }
    Ok((idx, entry_pc, ctx_id))
}

fn validate_psci_affinity_info(
    is_32: bool,
    x1: u64,
    x2: u64,
    mpidrs: &[u64],
) -> Result<usize, u64> {
    let idx = validate_psci_target_mpidr(is_32, x1, mpidrs)?;
    let level = if is_32 { u64::from(x2 as u32) } else { x2 };
    if level > 3 {
        return Err(PSCI_RET_INVALID);
    }
    Ok(idx)
}


#[inline]
fn is_apple_pv_hvc(fn_id: u32) -> bool {
    (fn_id & APPLE_PV_HVC_MASK) == APPLE_PV_HVC_PREFIX
}

#[inline]
fn apple_pv_hvc_result(apple_vma2: bool, fn_id: u32) -> Option<u64> {
    if apple_vma2 && is_apple_pv_hvc(fn_id) {
        Some(PSCI_RET_SUCCESS)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_psci_smccc(
    vcpu: HvVcpu,
    cpu_idx: usize,
    mpidrs: &[u64],
    mem: &GuestMemory,
    advance_pc: bool,
    pv_hvc_enabled: bool,
    shared: &Arc<(Mutex<SharedState>, Condvar)>,
    shutdown: &Arc<AtomicBool>,
) -> Result<(), String> {
    let fn_id = get_reg(vcpu, HV_REG_X0)? as u32;
    let x1 = get_reg(vcpu, HV_REG_X0 + 1)?;
    let x2 = get_reg(vcpu, HV_REG_X0 + 2)?;
    let x3 = get_reg(vcpu, HV_REG_X0 + 3)?;

    // Apple vma2 paravirtualized hypercalls (0xC100xxxx) expect 0 in x0.
    // Strictly gated on vma2 guests so non-vma2 guests receive NOT_SUPPORTED.
    if let Some(ret) = apple_pv_hvc_result(pv_hvc_enabled, fn_id) {
        set_reg(vcpu, HV_REG_X0, ret)?;
        if advance_pc {
            advance_vcpu_pc(vcpu)?;
        }
        return Ok(());
    }

    let ret = match fn_id {
        PSCI_VERSION => 0x0001_0000,
        SMCCC_VERSION => 0x0001_0001,
        SMCCC_ARCH_FEATURES => PSCI_RET_NOT_SUPP,
        PSCI_MIGRATE_TYPE => 2, // TOS not present
        PSCI_CPU_SUSPEND32 | PSCI_CPU_SUSPEND64 => {
            thread::yield_now();
            PSCI_RET_SUCCESS
        }
        PSCI_CPU_OFF => {
            let (mu, cv) = &**shared;
            let mut st = mu.lock().unwrap();
            st.psci[cpu_idx].online = false;
            cv.notify_all();
            if advance_pc {
                advance_vcpu_pc(vcpu)?;
            }
            return Ok(());
        }
        PSCI_CPU_ON32 | PSCI_CPU_ON64 => {
            let is_32 = fn_id == PSCI_CPU_ON32;
            match validate_psci_cpu_on(is_32, x1, x2, x3, mpidrs, mem.base(), mem.end()) {
                Ok((idx, entry_pc, ctx_id)) => {
                    let (mu, cv) = &**shared;
                    let mut st = mu.lock().unwrap();
                    if st.psci[idx].online {
                        PSCI_RET_ALREADY_ON
                    } else {
                        st.psci[idx].online = true;
                        st.psci[idx].pending_on = Some((entry_pc, ctx_id));
                        cv.notify_all();
                        PSCI_RET_SUCCESS
                    }
                }
                Err(code) => code,
            }
        }
        PSCI_AFFINITY32 | PSCI_AFFINITY64 => {
            let is_32 = fn_id == PSCI_AFFINITY32;
            match validate_psci_affinity_info(is_32, x1, x2, mpidrs) {
                Ok(idx) => {
                    let st = shared.0.lock().unwrap();
                    if st.psci[idx].online {
                        0
                    } else {
                        1
                    }
                }
                Err(code) => code,
            }
        }
        PSCI_FEATURES => {
            let query = x1 as u32;
            match query {
                SMCCC_VERSION
                | PSCI_VERSION
                | PSCI_CPU_SUSPEND32
                | PSCI_CPU_SUSPEND64
                | PSCI_CPU_OFF
                | PSCI_CPU_ON32
                | PSCI_CPU_ON64
                | PSCI_AFFINITY32
                | PSCI_AFFINITY64
                | PSCI_MIGRATE_TYPE
                | PSCI_SYSTEM_OFF
                | PSCI_SYSTEM_RESET
                | PSCI_SYS_RESET2_32
                | PSCI_SYS_RESET2_64
                | PSCI_FEATURES => PSCI_RET_SUCCESS,
                _ => PSCI_RET_NOT_SUPP,
            }
        }
        PSCI_SYSTEM_OFF | PSCI_SYSTEM_RESET | PSCI_SYS_RESET2_32 | PSCI_SYS_RESET2_64 => {
            trigger_clean_shutdown(shared, shutdown);
            return Ok(());
        }
        _ => PSCI_RET_NOT_SUPP,
    };

    set_reg(vcpu, HV_REG_X0, ret)?;
    if advance_pc {
        advance_vcpu_pc(vcpu)?;
    }
    Ok(())
}

#[inline]
fn tag_reg(tag: u64, id: u64) -> u64 {
    (tag << REG_TAG_SHIFT) | id
}

/// Computes a clamped HVF `vtimer_offset` (`CNTVOFF_EL2`) after a pause so guest
/// `CNTVCT_EL0 = mach_absolute_time() - vtimer_offset` never jumps forward by more
/// than `max_advance_ns` (50 ms) while preserving strict monotonicity.
///
/// Returns `Some(new_vtimer_offset)` only when `elapsed_ns > max_advance_ns` and
/// elapsed hardware counter ticks exceed the clamped advance; otherwise returns
/// `None`, leaving the live hardware virtual timer offset untouched.
fn compute_resumed_hvf_vtimer_offset(
    current_vtimer_offset: u64,
    pause_now_ticks: u64,
    resume_now_ticks: u64,
    elapsed_ns: u64,
    cntfrq_hz: u64,
    max_advance_ns: u64,
) -> Option<u64> {
    if cntfrq_hz == 0 || max_advance_ns == 0 || elapsed_ns <= max_advance_ns {
        return None;
    }
    let saved_cntvct = pause_now_ticks.wrapping_sub(current_vtimer_offset);
    let target_cntvct =
        compute_resumed_cntvct(saved_cntvct, elapsed_ns, cntfrq_hz, max_advance_ns);
    let delta_ticks = target_cntvct.saturating_sub(saved_cntvct);
    let elapsed_ticks = resume_now_ticks.wrapping_sub(pause_now_ticks);
    if elapsed_ticks <= delta_ticks {
        return None;
    }
    Some(resume_now_ticks.wrapping_sub(target_cntvct))
}

fn find_saved_cntvct(vcpu_snap: &VcpuSnapshot) -> Option<u64> {
    let want = tag_reg(REG_TAG_TIMER, TIMER_KEY_CNTVCT);
    vcpu_snap.regs.iter().find_map(|r| {
        if r.id == want && r.data.len() == 8 {
            Some(u64::from_le_bytes(r.data[..8].try_into().unwrap()))
        } else {
            None
        }
    })
}

fn capture_vcpu_state(
    vcpu: HvVcpu,
    mpidr: u64,
    is_online: bool,
    capture_now: u64,
) -> Result<VcpuSnapshot, String> {
    let mut regs = Vec::with_capacity(160);

    // Core registers: X0..X30, PC, FPCR, FPSR, CPSR
    for r in HV_REG_X0..=HV_REG_X30 {
        let val = get_reg(vcpu, r)?;
        regs.push(VcpuReg {
            id: tag_reg(REG_TAG_CORE, r as u64),
            data: val.to_le_bytes().to_vec(),
        });
    }
    for r in [HV_REG_PC, HV_REG_FPCR, HV_REG_FPSR, HV_REG_CPSR] {
        let val = get_reg(vcpu, r)?;
        regs.push(VcpuReg {
            id: tag_reg(REG_TAG_CORE, r as u64),
            data: val.to_le_bytes().to_vec(),
        });
    }

    // SIMD&FP Q0..Q31 (128-bit NEON vector registers)
    for q in HV_SIMD_Q0..=HV_SIMD_Q31 {
        let mut bytes = [0u8; 16];
        hv_check(
            unsafe { hv_vcpu_get_simd_fp_reg(vcpu, q, &mut bytes) },
            "hv_vcpu_get_simd_fp_reg",
        )?;
        regs.push(VcpuReg {
            id: tag_reg(REG_TAG_SIMD, q as u64),
            data: bytes.to_vec(),
        });
    }

    // Architectural system registers (skip HV_UNSUPPORTED optional regs cleanly).
    for &sr in HVF_SYSREGS_SAVE {
        let mut val = 0u64;
        let rc = unsafe { hv_vcpu_get_sys_reg(vcpu, sr, &mut val) };
        if rc == HV_SUCCESS {
            regs.push(VcpuReg {
                id: tag_reg(REG_TAG_SYS, sr as u64),
                data: val.to_le_bytes().to_vec(),
            });
        } else if rc != HV_UNSUPPORTED {
            hv_check(rc, &format!("hv_vcpu_get_sys_reg({sr:#x})"))?;
        }
    }

    // Hardware debug breakpoints & watchpoints (0..16, skip unsupported).
    for i in 0..16u16 {
        let base = i * 8;
        for sr in [
            HV_SYS_DBGBVR0 + base,
            HV_SYS_DBGBCR0 + base,
            HV_SYS_DBGWVR0 + base,
            HV_SYS_DBGWCR0 + base,
        ] {
            let mut val = 0u64;
            let rc = unsafe { hv_vcpu_get_sys_reg(vcpu, sr, &mut val) };
            if rc == HV_SUCCESS {
                regs.push(VcpuReg {
                    id: tag_reg(REG_TAG_SYS, sr as u64),
                    data: val.to_le_bytes().to_vec(),
                });
            }
        }
    }

    // GICv3 CPU interface (ICC) registers.
    for &icc in HVF_ICC_REGS_SAVE {
        let mut val = 0u64;
        let rc = unsafe { hv_gic_get_icc_reg(vcpu, icc, &mut val) };
        if rc == HV_SUCCESS {
            regs.push(VcpuReg {
                id: tag_reg(REG_TAG_ICC, icc as u64),
                data: val.to_le_bytes().to_vec(),
            });
        } else if rc != HV_UNSUPPORTED {
            hv_check(rc, &format!("hv_gic_get_icc_reg({icc:#x})"))?;
        }
    }

    // Virtual timer counter & mask state.
    let mut vtimer_offset = 0u64;
    hv_check(
        unsafe { hv_vcpu_get_vtimer_offset(vcpu, &mut vtimer_offset) },
        "hv_vcpu_get_vtimer_offset",
    )?;
    let saved_cntvct = capture_now.wrapping_sub(vtimer_offset);
    regs.push(VcpuReg {
        id: tag_reg(REG_TAG_TIMER, TIMER_KEY_CNTVCT),
        data: saved_cntvct.to_le_bytes().to_vec(),
    });
    let mut masked = false;
    if unsafe { hv_vcpu_get_vtimer_mask(vcpu, &mut masked) } == HV_SUCCESS {
        regs.push(VcpuReg {
            id: tag_reg(REG_TAG_TIMER, TIMER_KEY_MASKED),
            data: vec![u8::from(masked)],
        });
    }

    Ok(VcpuSnapshot {
        mp_state: u32::from(!is_online),
        mpidr,
        regs,
    })
}

fn validate_hvf_vcpu_snapshot(snap: &VcpuSnapshot) -> Result<(), String> {
    if snap.mp_state > 1 {
        return Err(format!("invalid HVF vCPU mp_state {}", snap.mp_state));
    }
    for reg in &snap.regs {
        let tag = reg.id >> REG_TAG_SHIFT;
        let sub = (reg.id & 0xffff_ffff) as u32;
        match tag {
            REG_TAG_CORE => {
                if reg.data.len() != 8 {
                    return Err(format!("invalid core reg {sub} len {}", reg.data.len()));
                }
            }
            REG_TAG_SIMD => {
                if reg.data.len() != 16 {
                    return Err(format!("invalid SIMD reg {sub} len {}", reg.data.len()));
                }
            }
            REG_TAG_SYS => {
                if reg.data.len() != 8 {
                    return Err(format!("invalid sysreg {sub:#x} len {}", reg.data.len()));
                }
                let sr = u16::try_from(sub)
                    .map_err(|_| format!("invalid HVF sysreg id {sub:#x} exceeds u16"))?;
                if sr == HV_SYS_MPIDR {
                    return Err("snapshot must not modify read-only MPIDR_EL1".to_string());
                }
            }
            REG_TAG_ICC => {
                if reg.data.len() != 8 {
                    return Err(format!("invalid ICC reg {sub:#x} len {}", reg.data.len()));
                }
                let _ = u16::try_from(sub)
                    .map_err(|_| format!("invalid HVF ICC reg id {sub:#x} exceeds u16"))?;
            }
            REG_TAG_TIMER => match u64::from(sub) {
                TIMER_KEY_CNTVCT => {
                    if reg.data.len() != 8 {
                        return Err(format!("invalid timer CNTVCT len {}", reg.data.len()));
                    }
                }
                TIMER_KEY_MASKED => {
                    if reg.data.len() != 1 || reg.data[0] > 1 {
                        return Err(format!(
                            "invalid timer mask entry (len={}, val={:?})",
                            reg.data.len(),
                            reg.data
                        ));
                    }
                }
                other => {
                    return Err(format!("unknown HVF timer subkey {other}"));
                }
            },
            other => {
                return Err(format!("unknown HVF register tag {other} for {:#x}", reg.id));
            }
        }
    }
    Ok(())
}

fn vcpu_snap_has_tso(v: &VcpuSnapshot) -> bool {
    let want = tag_reg(REG_TAG_SYS, HV_SYS_ACTLR as u64);
    v.regs.iter().any(|r| {
        r.id == want
            && r.data.len() == 8
            && (u64::from_le_bytes(r.data[..8].try_into().unwrap()) & HV_ACTLR_ENTSO) != 0
    })
}

/// Resolves the VM-wide `PSCI_CPU_ON` hardware TSO policy for a snapshot.
/// When `SNAP_EXT_TAG_HVF_META` is present, uses the explicit VM-wide policy flag so
/// dynamic per-vCPU `MSR ACTLR_EL1` writes do not bleed into VM-wide policy.
/// For legacy snapshots without `hvf_meta`, enables VM-wide TSO policy only when
/// every captured vCPU had `ACTLR_EL1.EnTSO=1`.
fn snapshot_tso_policy(snap: &VmSnapshot) -> bool {
    if let Some(meta) = snap.devices.hvf_meta {
        return meta.tso_policy();
    }
    !snap.vcpus.is_empty() && snap.vcpus.iter().all(vcpu_snap_has_tso)
}

fn restore_vcpu_state(
    vcpu: HvVcpu,
    snap: &VcpuSnapshot,
    vtimer_offset: u64,
    force_tso: bool,
) -> Result<(), String> {
    validate_hvf_vcpu_snapshot(snap)?;

    hv_check(
        unsafe { hv_vcpu_set_vtimer_offset(vcpu, vtimer_offset) },
        "hv_vcpu_set_vtimer_offset",
    )?;

    let mut saw_actlr = false;
    for reg in &snap.regs {
        let tag = reg.id >> REG_TAG_SHIFT;
        let sub = (reg.id & 0xffff_ffff) as u32;
        match tag {
            REG_TAG_CORE => {
                let val = u64::from_le_bytes(reg.data[..8].try_into().unwrap());
                set_reg(vcpu, sub, val)?;
            }
            REG_TAG_SIMD => {
                let bytes: [u8; 16] = reg.data[..16].try_into().unwrap();
                hv_check(
                    unsafe { hv_vcpu_set_simd_fp_reg(vcpu, sub, &bytes) },
                    "hv_vcpu_set_simd_fp_reg",
                )?;
            }
            REG_TAG_SYS => {
                let val = u64::from_le_bytes(reg.data[..8].try_into().unwrap());
                let sr = u16::try_from(sub)
                    .map_err(|_| format!("invalid HVF sysreg id {sub:#x} exceeds u16"))?;
                if sr == HV_SYS_ACTLR {
                    saw_actlr = true;
                    let target = if force_tso { val | HV_ACTLR_ENTSO } else { val };
                    let rc = unsafe { hv_vcpu_set_sys_reg(vcpu, sr, target) };
                    if rc == HV_UNSUPPORTED {
                        if (target & HV_ACTLR_ENTSO) != 0 {
                            return Err(
                                "snapshot or --tso requires hardware TSO (ACTLR_EL1.EnTSO=1), which is unsupported on this host"
                                    .to_string(),
                            );
                        }
                        continue;
                    }
                    if rc != HV_SUCCESS {
                        let mut cur = 0u64;
                        if unsafe { hv_vcpu_get_sys_reg(vcpu, sr, &mut cur) } == HV_SUCCESS
                            && cur == target
                        {
                            continue;
                        }
                        hv_check(rc, "hv_vcpu_set_sys_reg(ACTLR_EL1)")?;
                    }
                    if (target & HV_ACTLR_ENTSO) != 0 {
                        let mut verify = 0u64;
                        hv_check(
                            unsafe { hv_vcpu_get_sys_reg(vcpu, sr, &mut verify) },
                            "hv_vcpu_get_sys_reg(ACTLR_EL1 verify)",
                        )?;
                        if (verify & HV_ACTLR_ENTSO) == 0 {
                            return Err(format!(
                                "restored ACTLR_EL1.EnTSO did not latch: read back {verify:#x}"
                            ));
                        }
                    }
                    continue;
                }
                let rc = unsafe { hv_vcpu_set_sys_reg(vcpu, sr, val) };
                if rc != HV_SUCCESS && rc != HV_UNSUPPORTED {
                    let mut cur = 0u64;
                    if unsafe { hv_vcpu_get_sys_reg(vcpu, sr, &mut cur) } == HV_SUCCESS && cur == val
                    {
                        continue;
                    }
                    hv_check(rc, &format!("hv_vcpu_set_sys_reg({sr:#x})"))?;
                }
            }
            REG_TAG_ICC => {
                let val = u64::from_le_bytes(reg.data[..8].try_into().unwrap());
                let icc = u16::try_from(sub)
                    .map_err(|_| format!("invalid HVF ICC reg id {sub:#x} exceeds u16"))?;
                let rc = unsafe { hv_gic_set_icc_reg(vcpu, icc, val) };
                if rc != HV_SUCCESS && rc != HV_UNSUPPORTED {
                    let mut cur = 0u64;
                    if unsafe { hv_gic_get_icc_reg(vcpu, icc, &mut cur) } == HV_SUCCESS && cur == val
                    {
                        continue;
                    }
                    hv_check(rc, &format!("hv_gic_set_icc_reg({icc:#x})"))?;
                }
            }
            REG_TAG_TIMER => {
                if u64::from(sub) == TIMER_KEY_MASKED {
                    let rc = unsafe { hv_vcpu_set_vtimer_mask(vcpu, reg.data[0] != 0) };
                    if rc != HV_SUCCESS && rc != HV_UNSUPPORTED {
                        hv_check(rc, "hv_vcpu_set_vtimer_mask")?;
                    }
                }
            }
            other => {
                return Err(format!("unknown HVF register tag {other} for {:#x}", reg.id));
            }
        }
    }
    if force_tso && !saw_actlr {
        enable_vcpu_tso(vcpu)?;
    }
    if supports_vcpu_invalidate_tlb() {
        let _ = unsafe { hv_vcpu_invalidate_tlb(vcpu, HvTlbiOp::Vmalle1is, 0) };
    }
    Ok(())
}

fn capture_hvf_gic_state() -> Result<Vec<u8>, String> {
    let state = unsafe { hv_gic_state_create() };
    if state.is_null() {
        return Err("hv_gic_state_create returned null".to_string());
    }
    let res = (|| -> Result<Vec<u8>, String> {
        let mut size = 0usize;
        hv_check(
            unsafe { hv_gic_state_get_size(state, &mut size) },
            "hv_gic_state_get_size",
        )?;
        if size == 0 {
            return Err("hv_gic_state_get_size returned 0".to_string());
        }
        if size > MAX_HVF_GIC_BLOB {
            return Err(format!(
                "hv_gic_state_get_size returned {size} bytes, exceeding limit {MAX_HVF_GIC_BLOB}"
            ));
        }
        let mut buf = vec![0u8; size];
        hv_check(
            unsafe { hv_gic_state_get_data(state, buf.as_mut_ptr().cast()) },
            "hv_gic_state_get_data",
        )?;
        Ok(buf)
    })();
    unsafe { os_release(state) };
    res
}

pub fn bind_control_socket(path: &Path) -> Result<UnixListener, String> {
    crate::net::bind_private_unix_socket(path, "control socket")
}

#[allow(clippy::too_many_arguments)]
fn dispatch_hvf_control_command<FP, FR, FS, FD, FM>(
    trimmed: &str,
    is_paused: &mut bool,
    vm_clock: &mut crate::metrics::VmRuntimeClock,
    do_pause: &FP,
    do_resume: &FR,
    do_snapshot: &FS,
    do_promote_disk: &FD,
    do_metrics: &FM,
    metal: Option<&Arc<VirtioMetal>>,
    cold_only_reason: Option<&'static str>,
) -> String
where
    FP: Fn(&mut bool, &mut crate::metrics::VmRuntimeClock),
    FR: Fn(&mut bool, &mut crate::metrics::VmRuntimeClock),
    FS: Fn(&str, bool, bool) -> Result<(), String>,
    FD: Fn(&str, bool) -> Result<(), String>,
    FM: Fn(&crate::metrics::VmRuntimeClock) -> String,
{
    let core = crate::CoreControlHandlers {
        do_pause,
        do_resume,
        do_snapshot,
        allow_snapshot_fast: true,
        do_promote_disk,
        do_metrics,
        metal,
        cold_only_reason,
    };
    if let Some(reply) =
        crate::try_dispatch_core_control_command(trimmed, is_paused, vm_clock, &core)
    {
        return reply;
    }
    if trimmed == "RAID1_EPOCH_START"
        || trimmed.starts_with("RAID1_EPOCH_START ")
        || trimmed == "RAID1_EPOCH_STOP"
        || trimmed == "RAID1_EPOCH_CAPTURE"
        || trimmed.starts_with("RAID1_EPOCH_CAPTURE ")
    {
        "ERR RAID1 epoch replication is unsupported on macOS HVF (requires Linux KVM dirty-page logging)\n".to_string()
    } else if trimmed.starts_with("GPU_ATTACH") || trimmed.starts_with("GPU_DETACH") {
        match metal {
            Some(m) => match m.handle_control_command(trimmed) {
                Ok(out) => format!("OK {out}\n"),
                Err(e) => crate::format_control_err(e),
            },
            None => "ERR virtio-metal device is not available on this VM\n".to_string(),
        }
    } else {
        "ERR unknown command\n".to_string()
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_control_client<FP, FR, FS, FD, FM>(
    mut stream: UnixStream,
    expected_peer_pid: Option<libc::pid_t>,
    is_paused: &mut bool,
    vm_clock: &mut crate::metrics::VmRuntimeClock,
    do_pause: &FP,
    do_resume: &FR,
    do_snapshot: &FS,
    do_promote_disk: &FD,
    do_metrics: &FM,
    metal: Option<&Arc<VirtioMetal>>,
    cold_only_reason: Option<&'static str>,
) where
    FP: Fn(&mut bool, &mut crate::metrics::VmRuntimeClock),
    FR: Fn(&mut bool, &mut crate::metrics::VmRuntimeClock),
    FS: Fn(&str, bool, bool) -> Result<(), String>,
    FD: Fn(&str, bool) -> Result<(), String>,
    FM: Fn(&crate::metrics::VmRuntimeClock) -> String,
{
    let Some(item) = crate::read_control_client_line(&stream, expected_peer_pid) else {
        return;
    };
    let reply = match item {
        crate::ControlFdLine::Invalid => "ERR invalid command\n".to_string(),
        crate::ControlFdLine::TooLong => "ERR command too long\n".to_string(),
        crate::ControlFdLine::Command(line) => dispatch_hvf_control_command(
            line.trim_end_matches(&['\r', '\n'][..]),
            is_paused,
            vm_clock,
            do_pause,
            do_resume,
            do_snapshot,
            do_promote_disk,
            do_metrics,
            metal,
            cold_only_reason,
        ),
    };
    let _ = stream.write_all(reply.as_bytes());
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::RAM_BASE;

    // Hypervisor.framework only permits one VM per process; serialize HVF hardware tests
    // and skip cleanly if the test binary lacks the com.apple.security.hypervisor entitlement.
    static HVF_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn hvf_entitled() -> bool {
        let rc = unsafe { hv_vm_create(std::ptr::null_mut()) };
        if rc == HV_SUCCESS {
            unsafe {
                let _ = hv_vm_destroy();
            }
            true
        } else {
            false
        }
    }

    #[test]
    fn hvf_simd_q0_q31_abi_and_gic_state_roundtrip_and_hvc_pc() {
        let _guard = HVF_TEST_LOCK.lock().unwrap();
        if !hvf_entitled() {
            eprintln!("skipping live HVF hardware test (test binary lacks com.apple.security.hypervisor)");
            return;
        }

        // 1. Create VM + GICv3 + 2 vCPUs, verify SIMD Q0..Q31 128-bit ABI and HVC PC behavior.
        let mem = Arc::new(GuestMemory::allocate(RAM_BASE, 16 * 1024 * 1024).unwrap());
        // Guest program at RAM_BASE:
        //   0x00: hvc #0          (0xd400_0002)
        //   0x04: mov x1, #0x42   (0xd280_0841)
        //   0x08: hvc #0          (0xd400_0002)
        let code: [u32; 3] = [0xd400_0002, 0xd280_0841, 0xd400_0002];
        for (i, insn) in code.iter().enumerate() {
            mem.write_slice(RAM_BASE + (i as u64) * 4, &insn.to_le_bytes())
                .unwrap();
        }

        let vm_cfg = unsafe { hv_vm_config_create() };
        assert!(!vm_cfg.is_null());
        let create_rc = unsafe { hv_vm_create(vm_cfg) };
        unsafe { os_release(vm_cfg) };
        assert_eq!(create_rc, HV_SUCCESS);

        let gic_cfg = unsafe { hv_gic_config_create() };
        assert_eq!(
            unsafe { hv_gic_config_set_distributor_base(gic_cfg, GICD_BASE) },
            HV_SUCCESS
        );
        assert_eq!(
            unsafe { hv_gic_config_set_redistributor_base(gic_cfg, HVF_GICR_BASE) },
            HV_SUCCESS
        );
        assert_eq!(unsafe { hv_gic_create(gic_cfg) }, HV_SUCCESS);
        unsafe { os_release(gic_cfg) };

        assert_eq!(
            unsafe {
                hv_vm_map(
                    mem.host_ptr().cast(),
                    RAM_BASE,
                    mem.len(),
                    HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
                )
            },
            HV_SUCCESS
        );

        let mut vcpu: HvVcpu = 0;
        let mut exit_ptr: *const HvVcpuExit = std::ptr::null();
        assert_eq!(
            unsafe { hv_vcpu_create(&mut vcpu, &mut exit_ptr, std::ptr::null_mut()) },
            HV_SUCCESS
        );
        assert_eq!(
            unsafe { hv_vcpu_set_sys_reg(vcpu, HV_SYS_MPIDR, 0x8000_0000) },
            HV_SUCCESS
        );

        // Verify all 32 Q0..Q31 SIMD registers round-trip all 16 bytes via AAPCS64 q0 ABI!
        for q in HV_SIMD_Q0..=HV_SIMD_Q31 {
            let mut want = [0u8; 16];
            for (b_idx, b) in want.iter_mut().enumerate() {
                *b = ((q as u8).wrapping_mul(17)).wrapping_add(b_idx as u8 ^ 0xa5);
            }
            assert_eq!(
                unsafe { hv_vcpu_set_simd_fp_reg(vcpu, q, &want) },
                HV_SUCCESS
            );
            let mut got = [0u8; 16];
            assert_eq!(
                unsafe { hv_vcpu_get_simd_fp_reg(vcpu, q, &mut got) },
                HV_SUCCESS
            );
            assert_eq!(got, want, "Q{q} SIMD ABI mismatch");
        }

        // Verify HVC PC semantics: after HVC #0 at RAM_BASE, PC must already be RAM_BASE + 4.
        set_reg(vcpu, HV_REG_CPSR, PSTATE_EL1H_MASKED).unwrap();
        set_reg(vcpu, HV_REG_PC, RAM_BASE).unwrap();
        assert_eq!(unsafe { hv_vcpu_run(vcpu) }, HV_SUCCESS);
        let exit1 = unsafe { *exit_ptr };
        assert_eq!(exit1.reason, HV_EXIT_EXCEPTION);
        assert_eq!((exit1.exception.syndrome >> 26) & 0x3f, EC_HVC64);
        assert_eq!(get_reg(vcpu, HV_REG_PC).unwrap(), RAM_BASE + 4);

        // Resume without touching PC: guest runs `mov x1, #0x42` and hits second HVC at +8.
        assert_eq!(unsafe { hv_vcpu_run(vcpu) }, HV_SUCCESS);
        assert_eq!(get_reg(vcpu, HV_REG_X0 + 1).unwrap(), 0x42);
        assert_eq!(get_reg(vcpu, HV_REG_PC).unwrap(), RAM_BASE + 12);

        // Capture full vCPU + GICv3 state.
        let vcpu_snap = capture_vcpu_state(vcpu, 0x8000_0000, true, unsafe { mach_absolute_time() })
            .expect("capture_vcpu_state");
        let gic_blob = capture_hvf_gic_state().expect("capture_hvf_gic_state");
        assert!(gic_blob.len() > 1024, "unexpectedly tiny GIC blob {}", gic_blob.len());

        assert_eq!(unsafe { hv_vcpu_destroy(vcpu) }, HV_SUCCESS);
        assert_eq!(unsafe { hv_vm_unmap(RAM_BASE, mem.len()) }, HV_SUCCESS);
        assert_eq!(unsafe { hv_vm_destroy() }, HV_SUCCESS);

        // 2. Restore into a fresh VM + GICv3 + vCPU and verify hv_gic_set_state + regs restore cleanly!
        assert_eq!(unsafe { hv_vm_create(std::ptr::null_mut()) }, HV_SUCCESS);
        let gic_cfg2 = unsafe { hv_gic_config_create() };
        assert_eq!(
            unsafe { hv_gic_config_set_distributor_base(gic_cfg2, GICD_BASE) },
            HV_SUCCESS
        );
        assert_eq!(
            unsafe { hv_gic_config_set_redistributor_base(gic_cfg2, HVF_GICR_BASE) },
            HV_SUCCESS
        );
        assert_eq!(unsafe { hv_gic_create(gic_cfg2) }, HV_SUCCESS);
        unsafe { os_release(gic_cfg2) };

        let mut vcpu2: HvVcpu = 0;
        let mut exit_ptr2: *const HvVcpuExit = std::ptr::null();
        assert_eq!(
            unsafe { hv_vcpu_create(&mut vcpu2, &mut exit_ptr2, std::ptr::null_mut()) },
            HV_SUCCESS
        );
        assert_eq!(
            unsafe { hv_vcpu_set_sys_reg(vcpu2, HV_SYS_MPIDR, 0x8000_0000) },
            HV_SUCCESS
        );
        assert_eq!(
            unsafe { hv_gic_set_state(gic_blob.as_ptr().cast(), gic_blob.len()) },
            HV_SUCCESS
        );
        restore_vcpu_state(vcpu2, &vcpu_snap, 0, false).expect("restore_vcpu_state");
        assert_eq!(get_reg(vcpu2, HV_REG_X0 + 1).unwrap(), 0x42);
        assert_eq!(get_reg(vcpu2, HV_REG_PC).unwrap(), RAM_BASE + 12);

        assert_eq!(unsafe { hv_vcpu_destroy(vcpu2) }, HV_SUCCESS);
        assert_eq!(unsafe { hv_vm_destroy() }, HV_SUCCESS);
    }

    #[test]
    fn hvf_gic_layout_and_nisv_routing_validation() {
        // Layout validation.
        assert!(validate_hvf_gic_layout(HVF_GICR_SIZE, 0x20000, 2).is_ok());
        assert!(validate_hvf_gic_layout(PCIE_MMIO32_BASE - HVF_GICR_BASE, 0x20000, 2).is_ok());
        assert!(validate_hvf_gic_layout(PCIE_MMIO32_BASE - HVF_GICR_BASE + 0x1000, 0x20000, 2).is_err());
        assert!(validate_hvf_gic_layout(HVF_GICR_SIZE, 0, 2).is_err());
        assert!(validate_hvf_gic_layout(0x20000, 0x20000, 2).is_err());

        // NISV GIC routing.
        let stride = 0x20000u64;
        let cpu0_base = HVF_GICR_BASE;
        let cpu1_base = HVF_GICR_BASE + stride;
        let unpop_base = HVF_GICR_BASE + 2 * stride;

        assert_eq!(
            classify_gic_nisv_access(GICD_BASE + 0x80, 4, HVF_GICR_BASE, HVF_GICR_SIZE, cpu0_base, stride, 2),
            Ok(GicNisvTarget::Dist(0x80))
        );
        assert!(classify_gic_nisv_access(GICD_BASE + GICD_SIZE - 2, 4, HVF_GICR_BASE, HVF_GICR_SIZE, cpu0_base, stride, 2).is_err());
        assert_eq!(
            classify_gic_nisv_access(cpu0_base + 0x10080, 4, HVF_GICR_BASE, HVF_GICR_SIZE, cpu0_base, stride, 2),
            Ok(GicNisvTarget::OwnRedist(0x10080))
        );
        // Cross-vCPU NISV trap must fail explicitly instead of silently targeting calling vCPU.
        assert!(classify_gic_nisv_access(cpu1_base + 0x10080, 4, HVF_GICR_BASE, HVF_GICR_SIZE, cpu0_base, stride, 2).is_err());
        assert!(classify_gic_nisv_access(cpu0_base + 0x10080, 4, HVF_GICR_BASE, HVF_GICR_SIZE, cpu1_base, stride, 2).is_err());
        // Straddling own redistributor boundary must fail.
        assert!(classify_gic_nisv_access(cpu0_base + stride - 2, 4, HVF_GICR_BASE, HVF_GICR_SIZE, cpu0_base, stride, 2).is_err());
        // Unpopulated frame beyond num_cpus is RAZ/WI.
        assert_eq!(
            classify_gic_nisv_access(unpop_base + 0x8, 8, HVF_GICR_BASE, HVF_GICR_SIZE, cpu0_base, stride, 2),
            Ok(GicNisvTarget::UnpopulatedRedist)
        );
        // Non-GIC MMIO passes through.
        assert_eq!(
            classify_gic_nisv_access(0x0900_0000, 4, HVF_GICR_BASE, HVF_GICR_SIZE, cpu0_base, stride, 2),
            Ok(GicNisvTarget::NotGic)
        );

        // Width & alignment planning.
        assert_eq!(plan_gic_nisv_op(true, 0x80, 4, true, GICD_BASE + 0x80), Ok(GicNisvOp::Direct));
        assert_eq!(plan_gic_nisv_op(true, 0x6100, 8, true, GICD_BASE + 0x6100), Ok(GicNisvOp::Direct));
        assert!(plan_gic_nisv_op(true, 0x82, 4, true, GICD_BASE + 0x82).is_err());
        assert!(plan_gic_nisv_op(true, 0x6104, 8, true, GICD_BASE + 0x6104).is_err());
        // Sub-32-bit writes allowed only on IPRIORITYR, rejected on side-effecting registers.
        assert_eq!(
            plan_gic_nisv_op(true, 0x0401, 1, true, GICD_BASE + 0x0401),
            Ok(GicNisvOp::Sub32 { aligned_off: 0x0400, lane: 1 })
        );
        assert_eq!(
            plan_gic_nisv_op(false, 0x10402, 2, true, cpu0_base + 0x10402),
            Ok(GicNisvOp::Sub32 { aligned_off: 0x10400, lane: 2 })
        );
        assert!(plan_gic_nisv_op(true, 0x0000, 1, true, GICD_BASE).is_err());
        assert!(plan_gic_nisv_op(true, 0x0100, 2, true, GICD_BASE + 0x0100).is_err());
        assert!(plan_gic_nisv_op(false, 0x10080, 1, true, cpu0_base + 0x10080).is_err());
        assert!(plan_gic_nisv_op(true, 0x0403, 2, true, GICD_BASE + 0x0403).is_err());
        // Sub-32-bit reads on aligned 4-byte word are supported.
        assert_eq!(
            plan_gic_nisv_op(true, 0xffe9, 1, false, GICD_BASE + 0xffe9),
            Ok(GicNisvOp::Sub32 { aligned_off: 0xffe8, lane: 1 })
        );
    }

    #[test]
    fn hvf_data_abort_rejects_s1ptw_and_cm_bits() {
        assert!(check_data_abort_iss(0, 0x0900_0000).is_ok());
        assert!(check_data_abort_iss(1 << 24, 0x0900_0000).is_ok());
        assert!(check_data_abort_iss(DABT_ISS_S1PTW, 0x0900_0000).is_err());
        assert!(check_data_abort_iss(DABT_ISS_CM, 0x0900_0000).is_err());
        assert!(check_data_abort_iss(DABT_ISS_S1PTW | DABT_ISS_CM, 0x0900_0000).is_err());
    }

    #[test]
    fn hvf_psci_validation_reserved_bits_32bit_zext_and_entry_bounds() {
        let mpidrs = [0x8000_0000u64, 0x8000_0001u64];
        let ram_base = RAM_BASE;
        let ram_end = RAM_BASE + (64 << 20);

        // Valid 64-bit CPU_ON.
        assert_eq!(
            validate_psci_cpu_on(false, 1, ram_base + 0x1000, 0x1234, &mpidrs, ram_base, ram_end),
            Ok((1, ram_base + 0x1000, 0x1234))
        );
        // Non-zero reserved MPIDR bits rejected (bit 31 or bit 40).
        assert_eq!(
            validate_psci_cpu_on(false, 0x8000_0001, ram_base + 0x1000, 0, &mpidrs, ram_base, ram_end),
            Err(PSCI_RET_INVALID)
        );
        assert_eq!(
            validate_psci_cpu_on(false, (1u64 << 40) | 1, ram_base + 0x1000, 0, &mpidrs, ram_base, ram_end),
            Err(PSCI_RET_INVALID)
        );
        // 32-bit CPU_ON zero-extends upper 32 bits of x1/x2/x3.
        assert_eq!(
            validate_psci_cpu_on(
                true,
                0xdead_beef_0000_0001,
                0xffff_ffff_4000_1000,
                0xaaaa_bbbb_0000_0042,
                &mpidrs,
                ram_base,
                ram_end
            ),
            Ok((1, 0x4000_1000, 0x42))
        );
        // 32-bit CPU_ON rejects reserved bits [31:24].
        assert_eq!(
            validate_psci_cpu_on(true, 0x0100_0001, ram_base + 0x1000, 0, &mpidrs, ram_base, ram_end),
            Err(PSCI_RET_INVALID)
        );
        // Unaligned or out-of-RAM entry_pc returns PSCI_RET_INVALID_ADDR (-9).
        assert_eq!(
            validate_psci_cpu_on(false, 1, ram_base + 2, 0, &mpidrs, ram_base, ram_end),
            Err(PSCI_RET_INVALID_ADDR)
        );
        assert_eq!(
            validate_psci_cpu_on(false, 1, 0x1000, 0, &mpidrs, ram_base, ram_end),
            Err(PSCI_RET_INVALID_ADDR)
        );
        assert_eq!(
            validate_psci_cpu_on(false, 1, ram_end, 0, &mpidrs, ram_base, ram_end),
            Err(PSCI_RET_INVALID_ADDR)
        );
        assert_eq!(
            validate_psci_cpu_on(false, 1, ram_end - 2, 0, &mpidrs, ram_base, ram_end),
            Err(PSCI_RET_INVALID_ADDR)
        );

        // PSCI_AFFINITY_INFO reserved bits & affinity level checks.
        assert_eq!(validate_psci_affinity_info(false, 1, 0, &mpidrs), Ok(1));
        assert_eq!(validate_psci_affinity_info(false, 0x8000_0001, 0, &mpidrs), Err(PSCI_RET_INVALID));
        assert_eq!(validate_psci_affinity_info(false, 1, 4, &mpidrs), Err(PSCI_RET_INVALID));
        assert_eq!(
            validate_psci_affinity_info(true, 0xdead_0000_0001, 0xbeef_0000_0000, &mpidrs),
            Ok(1)
        );
    }

    #[test]
    fn hvf_vcpu_snapshot_validation_rejects_malformed_entries() {
        let base_snap = || VcpuSnapshot {
            mp_state: 0,
            mpidr: 0x8000_0000,
            regs: vec![
                VcpuReg {
                    id: tag_reg(REG_TAG_CORE, HV_REG_PC as u64),
                    data: RAM_BASE.to_le_bytes().to_vec(),
                },
                VcpuReg {
                    id: tag_reg(REG_TAG_SYS, HV_SYS_SCTLR as u64),
                    data: 0u64.to_le_bytes().to_vec(),
                },
                VcpuReg {
                    id: tag_reg(REG_TAG_ICC, HV_GIC_ICC_SRE as u64),
                    data: 1u64.to_le_bytes().to_vec(),
                },
                VcpuReg {
                    id: tag_reg(REG_TAG_TIMER, TIMER_KEY_CNTVCT),
                    data: 100u64.to_le_bytes().to_vec(),
                },
                VcpuReg {
                    id: tag_reg(REG_TAG_TIMER, TIMER_KEY_MASKED),
                    data: vec![0],
                },
            ],
        };

        assert!(validate_hvf_vcpu_snapshot(&base_snap()).is_ok());

        // mp_state > 1 rejected.
        let mut s = base_snap();
        s.mp_state = 1;
        assert!(validate_hvf_vcpu_snapshot(&s).is_ok());
        s.mp_state = 2;
        assert!(validate_hvf_vcpu_snapshot(&s).is_err());

        // REG_TAG_SYS u16 overflow rejected.
        let mut s = base_snap();
        s.regs.push(VcpuReg {
            id: tag_reg(REG_TAG_SYS, 0x1_0000 | (HV_SYS_SCTLR as u64)),
            data: 0u64.to_le_bytes().to_vec(),
        });
        assert!(validate_hvf_vcpu_snapshot(&s).is_err());

        // REG_TAG_SYS HV_SYS_MPIDR rejected.
        let mut s = base_snap();
        s.regs.push(VcpuReg {
            id: tag_reg(REG_TAG_SYS, HV_SYS_MPIDR as u64),
            data: 0x8000_0001u64.to_le_bytes().to_vec(),
        });
        assert!(validate_hvf_vcpu_snapshot(&s).is_err());

        // REG_TAG_ICC u16 overflow rejected.
        let mut s = base_snap();
        s.regs.push(VcpuReg {
            id: tag_reg(REG_TAG_ICC, 0x2_0000 | (HV_GIC_ICC_SRE as u64)),
            data: 1u64.to_le_bytes().to_vec(),
        });
        assert!(validate_hvf_vcpu_snapshot(&s).is_err());

        // REG_TAG_TIMER invalid lengths / values / subkeys rejected.
        let mut s = base_snap();
        s.regs.push(VcpuReg {
            id: tag_reg(REG_TAG_TIMER, TIMER_KEY_CNTVCT),
            data: vec![0; 4],
        });
        assert!(validate_hvf_vcpu_snapshot(&s).is_err());

        let mut s = base_snap();
        s.regs.push(VcpuReg {
            id: tag_reg(REG_TAG_TIMER, TIMER_KEY_MASKED),
            data: vec![2],
        });
        assert!(validate_hvf_vcpu_snapshot(&s).is_err());

        let mut s = base_snap();
        s.regs.push(VcpuReg {
            id: tag_reg(REG_TAG_TIMER, TIMER_KEY_MASKED),
            data: vec![0, 1],
        });
        assert!(validate_hvf_vcpu_snapshot(&s).is_err());

        let mut s = base_snap();
        s.regs.push(VcpuReg {
            id: tag_reg(REG_TAG_TIMER, 99),
            data: vec![0; 8],
        });
        assert!(validate_hvf_vcpu_snapshot(&s).is_err());
    }

    #[test]
    fn hvf_slot_wait_wakes_on_sigterm_and_ctrl_data() {
        let (a, b) = UnixStream::pair().unwrap();
        let (r_fd, w_fd) = create_nonblock_pipe().unwrap();
        let sig_pipe = SignalPipe {
            read_fd: r_fd,
            write_fd: w_fd,
        };

        // SIGUSR1 alone is ignored; SIGTERM wakes and returns Shutdown.
        let sigs = [libc::SIGUSR1 as u8, libc::SIGTERM as u8];
        unsafe {
            assert_eq!(
                libc::write(
                    sig_pipe.write_fd.as_raw_fd(),
                    sigs.as_ptr().cast::<libc::c_void>(),
                    sigs.len(),
                ),
                2
            );
        }
        assert_eq!(
            wait_hvf_slot_ctrl_or_signal(b.as_raw_fd(), &sig_pipe),
            Ok(SlotWaitEvent::Shutdown)
        );

        // Readable ctrl_fd wakes and returns CtrlReady.
        let mut peer = a;
        peer.write_all(b"CLAIM\n").unwrap();
        assert_eq!(
            wait_hvf_slot_ctrl_or_signal(b.as_raw_fd(), &sig_pipe),
            Ok(SlotWaitEvent::CtrlReady)
        );
    }

    #[test]
    fn hvf_psci_pending_on_captured_before_snapshot() {
        let _guard = HVF_TEST_LOCK.lock().unwrap();
        if !hvf_entitled() {
            eprintln!("skipping live HVF hardware test (test binary lacks com.apple.security.hypervisor)");
            return;
        }

        let mem = Arc::new(GuestMemory::allocate(RAM_BASE, 16 * 1024 * 1024).unwrap());
        let vm = HvfVm::create(Arc::clone(&mem), 2).expect("HvfVm::create(2)");
        let pl011 = Arc::new(Pl011::new(
            crate::pl011::ConsoleSink::stdout(),
            crate::irq::SpiMux::new(vm.spi_backend()).line(1, 0),
        ));
        let pl031 = Arc::new(Pl031::new());
        let pci_bus = Arc::new(PciBus::new());
        let ecam = crate::boot::ecam_layout_for_pa_bits(vm.ipa_bits());
        let mmio = Arc::new(MmioBus::new(pl011, pl031, pci_bus, ecam));

        // Pause both vCPUs BEFORE entering Running, and stage PSCI_CPU_ON pending_on for vCPU 1
        // (simulating vCPU 0 issuing PSCI_CPU_ON right before PAUSE+SNAPSHOT).
        let want_pc = RAM_BASE + 0x1000;
        let want_ctx = 0xdead_beef_cafe_1234u64;
        vm.paused_flag.store(true, Ordering::Release);
        {
            let (mu, cv) = &*vm.shared;
            let mut st = mu.lock().unwrap();
            st.paused = true;
            st.psci[1].online = true;
            st.psci[1].pending_on = Some((want_pc, want_ctx));
            st.runtime_mmio = Some(mmio);
            st.runtime_mem = Some(Arc::clone(&mem));
            st.stage_epoch = st.stage_epoch.wrapping_add(1).max(1);
            st.stage = VcpuStage::Running;
            cv.notify_all();
            while st.parked < 2 {
                st = cv.wait(st).unwrap();
            }
            st.capture_now = unsafe { mach_absolute_time() };
            st.capture_epoch = st.capture_epoch.wrapping_add(1).max(1);
            st.captured = 0;
            st.vcpu_snaps.fill(None);
            cv.notify_all();
            while st.captured < 2 {
                st = cv.wait(st).unwrap();
            }
            assert!(st.psci[1].pending_on.is_none());
            let snap1 = st.vcpu_snaps[1]
                .take()
                .expect("vcpu1 snap missing")
                .expect("vcpu1 snap error");
            assert_eq!(snap1.mp_state, 0, "vcpu1 should be marked online");
            let pc_id = tag_reg(REG_TAG_CORE, HV_REG_PC as u64);
            let x0_id = tag_reg(REG_TAG_CORE, HV_REG_X0 as u64);
            let got_pc = snap1
                .regs
                .iter()
                .find(|r| r.id == pc_id)
                .map(|r| u64::from_le_bytes(r.data[..8].try_into().unwrap()));
            let got_x0 = snap1
                .regs
                .iter()
                .find(|r| r.id == x0_id)
                .map(|r| u64::from_le_bytes(r.data[..8].try_into().unwrap()));
            assert_eq!(got_pc, Some(want_pc), "vcpu1 PC must reflect PSCI_CPU_ON entry_pc");
            assert_eq!(got_x0, Some(want_ctx), "vcpu1 X0 must reflect PSCI_CPU_ON ctx_id");
        }
        drop(vm);
    }

    #[test]
    fn hvf_stage2_write_visible_to_incremental_ram_snapshot() {
        use std::fs::File;
        use std::time::{SystemTime, UNIX_EPOCH};
        use crate::memory::{
            file_identity_of_file, host_page_size, MemoryMappingOptions,
        };
        use crate::virtio::cow::IsolationProfile;

        let _guard = HVF_TEST_LOCK.lock().unwrap();
        if !hvf_entitled() {
            eprintln!("skipping live HVF hardware test (test binary lacks com.apple.security.hypervisor)");
            return;
        }

        let page = host_page_size();
        let ram_len = page * 64; // 1 MiB on 16 KiB Apple Silicon
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "kido-hvf-s2-delta-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let s0_path = dir.join("s0.bin");
        let s1_path = dir.join("s1.bin");

        // Build s0.bin: page 0 = guest code, page 1 = untouched, page 2 = RO read, page 3 = RW write.
        {
            let seed = GuestMemory::allocate(RAM_BASE, ram_len).unwrap();
            let code: [u32; 4] = [
                0xf940_0002, // ldr x2, [x0]
                0x9100_0442, // add x2, x2, #1
                0xf900_0022, // str x2, [x1]
                0xd400_0002, // hvc #0
            ];
            for (i, insn) in code.iter().enumerate() {
                seed.write_slice(RAM_BASE + (i as u64) * 4, &insn.to_le_bytes())
                    .unwrap();
            }
            seed.write_slice(RAM_BASE + page as u64, b"UNTOUCHED_PG1")
                .unwrap();
            seed.write_slice(
                RAM_BASE + (page * 2) as u64,
                &0x1122_3344_5566_7788u64.to_le_bytes(),
            )
            .unwrap();
            seed.write_slice(
                RAM_BASE + (page * 3) as u64,
                &0xaaaa_aaaa_aaaa_aaaau64.to_le_bytes(),
            )
            .unwrap();
            seed.save_sparse(&s0_path).unwrap();
        }
        let s0_bytes_before = std::fs::read(&s0_path).unwrap();

        let s0_file = File::open(&s0_path).unwrap();
        let s0_id = file_identity_of_file(&s0_file).unwrap();
        let mem = Arc::new(
            GuestMemory::map_private_opened_file(
                RAM_BASE,
                &s0_file,
                ram_len,
                MemoryMappingOptions::fork_restore(false, IsolationProfile::Standard),
            )
            .unwrap(),
        );
        drop(s0_file);

        // Execute guest STR via real HVF Stage-2 translation.
        hv_check(unsafe { hv_vm_create(std::ptr::null_mut()) }, "hv_vm_create").unwrap();
        hv_check(
            unsafe {
                hv_vm_map(
                    mem.host_ptr().cast::<libc::c_void>(),
                    RAM_BASE,
                    ram_len,
                    HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
                )
            },
            "hv_vm_map",
        )
        .unwrap();

        let mut vcpu: HvVcpu = 0;
        let mut exit_ptr: *const HvVcpuExit = std::ptr::null();
        hv_check(
            unsafe { hv_vcpu_create(&mut vcpu, &mut exit_ptr, std::ptr::null_mut()) },
            "hv_vcpu_create",
        )
        .unwrap();
        unsafe {
            hv_check(hv_vcpu_set_reg(vcpu, HV_REG_PC, RAM_BASE), "set PC").unwrap();
            hv_check(hv_vcpu_set_reg(vcpu, HV_REG_CPSR, 0x3c5), "set CPSR").unwrap();
            hv_check(
                hv_vcpu_set_reg(vcpu, HV_REG_X0, RAM_BASE + (page * 2) as u64),
                "set X0",
            )
            .unwrap();
            hv_check(
                hv_vcpu_set_reg(vcpu, HV_REG_X0 + 1, RAM_BASE + (page * 3) as u64),
                "set X1",
            )
            .unwrap();
            hv_check(hv_vcpu_run(vcpu), "hv_vcpu_run").unwrap();
            let reason = (*exit_ptr).reason;
            assert_eq!(reason, HV_EXIT_EXCEPTION);
            let _ = hv_vcpu_destroy(vcpu);
            let _ = hv_vm_unmap(RAM_BASE, ram_len);
            let _ = hv_vm_destroy();
        }

        // Save incrementally and verify Stage-2 write was captured bit-exact with minimal delta!
        let stats = mem
            .save_snapshot_ram_stats(&s1_path, Some((&s0_path, Some(s0_id))))
            .unwrap();
        assert!(stats.used_reflink, "expected APFS reflink on HVF snapshot");
        assert_eq!(
            stats.pages_written, 1,
            "only the single Stage-2 written page (page 3) should be written in delta"
        );
        let s1_bytes = std::fs::read(&s1_path).unwrap();
        let got_pg3 = u64::from_le_bytes(
            s1_bytes[page * 3..page * 3 + 8].try_into().unwrap(),
        );
        assert_eq!(
            got_pg3, 0x1122_3344_5566_7789u64,
            "Stage-2 guest STR result missing from incremental snapshot"
        );
        assert_eq!(
            std::fs::read(&s0_path).unwrap(),
            s0_bytes_before,
            "parent snapshot s0.bin must remain immutable"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hvf_probes_live_max_vcpus_and_max_ipa_without_hardcoded_caps() {
        let mut raw_max_vcpus: u32 = 0;
        let rc = unsafe { hv_vm_get_max_vcpu_count(&mut raw_max_vcpus) };
        assert_eq!(rc, HV_SUCCESS, "hv_vm_get_max_vcpu_count should succeed");
        assert!(raw_max_vcpus >= 1);
        let probed_cpus = max_vcpus();
        assert_eq!(
            probed_cpus,
            (raw_max_vcpus as usize).clamp(1, HVF_MAX_GICR_CPUS)
        );
        assert!(probed_cpus <= HVF_MAX_GICR_CPUS);

        let probed_ipa = max_ipa_bits();
        assert!((36..=HVF_MAX_IPA_BITS).contains(&probed_ipa));

        // Verify resolve_ipa_granule_and_ceiling does not artificially clamp 16K 42/44/48-bit hosts.
        let p40 = resolve_ipa_granule_and_ceiling(
            IpaGranule::Auto,
            None,
            &HostIpaCaps {
                granule_api_available: false,
                default_granule: None,
                host_page_size: 16384,
                hv_max_ipa: 40,
                hv_def_ipa: 36,
                sysctl_4k_bits: Some(40),
                sysctl_16k_bits: Some(42),
            },
        )
        .unwrap();
        assert_eq!(p40.ipa_bits, 40);
        assert_eq!(p40.granule, ActiveIpaGranule::Granule16K);
        assert!(!p40.set_granule);

        let p42 = resolve_ipa_granule_and_ceiling(
            IpaGranule::Auto,
            None,
            &HostIpaCaps {
                granule_api_available: true,
                default_granule: Some(HV_IPA_GRANULE_16KB),
                host_page_size: 16384,
                hv_max_ipa: 42,
                hv_def_ipa: 36,
                sysctl_4k_bits: Some(40),
                sysctl_16k_bits: Some(42),
            },
        )
        .unwrap();
        assert_eq!(p42.ipa_bits, 42);
        assert_eq!(p42.granule, ActiveIpaGranule::Granule16K);

        let p48 = resolve_ipa_granule_and_ceiling(
            IpaGranule::Auto,
            None,
            &HostIpaCaps {
                granule_api_available: false,
                default_granule: None,
                host_page_size: 16384,
                hv_max_ipa: 52,
                hv_def_ipa: 36,
                sysctl_4k_bits: None,
                sysctl_16k_bits: None,
            },
        )
        .unwrap();
        assert_eq!(p48.ipa_bits, 48);

        let snap42 = resolve_ipa_granule_and_ceiling(
            IpaGranule::Auto,
            Some(42),
            &HostIpaCaps {
                granule_api_available: false,
                default_granule: None,
                host_page_size: 16384,
                hv_max_ipa: 44,
                hv_def_ipa: 36,
                sysctl_4k_bits: Some(40),
                sysctl_16k_bits: Some(44),
            },
        )
        .unwrap();
        assert_eq!(snap42.ipa_bits, 42);
        assert!(resolve_ipa_granule_and_ceiling(
            IpaGranule::Auto,
            Some(44),
            &HostIpaCaps {
                granule_api_available: false,
                default_granule: None,
                host_page_size: 16384,
                hv_max_ipa: 40,
                hv_def_ipa: 36,
                sysctl_4k_bits: Some(40),
                sysctl_16k_bits: Some(40),
            },
        )
        .is_err());
    }

    #[test]
    fn control_socket_metrics_rpc_tracks_pause_resume_without_pausing() {
        let dir = std::env::temp_dir().join(format!(
            "kido-hvf-metrics-ctrl-{}-{}",
            std::process::id(),
            crate::metrics::monotonic_boottime_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("ctrl.sock");
        let listener = bind_control_socket(&sock_path).unwrap();

        let net_metrics = Arc::new(crate::net::NetMetrics::default());
        net_metrics
            .tx_bytes_public
            .store(4096, Ordering::Relaxed);
        net_metrics
            .rx_bytes_internal
            .store(2048, Ordering::Relaxed);
        let blk_snap = crate::virtio::blk::BlkMetricsSnapshot {
            read_bytes: 8192,
            write_bytes: 16384,
            cow3_allocated_bytes: 4096,
            cow3_ram_bytes: 4096,
            cow3_dirty_blocks: 1,
            cow3_disk_quota: 65536,
        };

        let server_metrics = Arc::clone(&net_metrics);
        let server = thread::spawn(move || {
            let mut is_paused = false;
            let mut vm_clock = crate::metrics::VmRuntimeClock::new();
            let do_pause = |p: &mut bool, clk: &mut crate::metrics::VmRuntimeClock| {
                *p = true;
                clk.on_pause();
            };
            let do_resume = |p: &mut bool, clk: &mut crate::metrics::VmRuntimeClock| {
                *p = false;
                clk.on_resume();
            };
            let do_snap = |dir: &str, paused: bool, durable: bool| -> Result<(), String> {
                if !paused {
                    return Err("not paused".to_string());
                }
                if dir == "expect-durable" && !durable {
                    return Err("expected durable".to_string());
                }
                if dir == "expect-fast" && durable {
                    return Err("expected fast".to_string());
                }
                Ok(())
            };
            let do_promote = |_: &str, _: bool| -> Result<(), String> { Ok(()) };
            let do_metrics = |clk: &crate::metrics::VmRuntimeClock| -> String {
                let (uptime_ns, paused_ns, paused_now) = clk.snapshot();
                let net_snap = server_metrics.snapshot();
                crate::metrics::format_vmm_metrics_json(
                    uptime_ns,
                    paused_ns,
                    paused_now,
                    2,
                    512 * 1024 * 1024,
                    &net_snap,
                    &blk_snap,
                )
            };
            let mut handled = 0usize;
            while handled < 7 {
                match listener.accept() {
                    Ok((stream, _)) => {
                        handle_control_client(
                            stream,
                            Some(unsafe { libc::getpid() }),
                            &mut is_paused,
                            &mut vm_clock,
                            &do_pause,
                            &do_resume,
                            &do_snap,
                            &do_promote,
                            &do_metrics,
                            None,
                            None,
                        );
                        handled += 1;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });

        let send_cmd = |cmd: &str| -> String {
            let mut s = UnixStream::connect(&sock_path).unwrap();
            s.write_all(format!("{cmd}\n").as_bytes()).unwrap();
            let mut out = String::new();
            BufReader::new(s).read_line(&mut out).unwrap();
            out
        };

        // 1. METRICS while running: paused=false, paused_ns=0, does not pause VM.
        let m1 = send_cmd("METRICS");
        assert!(m1.starts_with("OK {\"ok\":true,"), "unexpected m1: {m1}");
        assert!(m1.contains("\"paused\":false"));
        assert!(m1.contains("\"paused_ns\":0"));
        assert!(m1.contains("\"vcpus\":2"));
        assert!(m1.contains("\"mem_alloc_bytes\":536870912"));
        assert!(m1.contains("\"tx_bytes_public\":4096"));
        assert!(m1.contains("\"rx_bytes_internal\":2048"));
        assert!(m1.contains("\"cow3_dirty_blocks\":1"));
        assert_eq!(send_cmd("STATUS"), "OK running\n");

        // 2. PAUSE -> sleep briefly -> METRICS reports paused=true and non-zero paused_ns.
        assert_eq!(send_cmd("PAUSE"), "OK\n");
        thread::sleep(Duration::from_millis(10));
        let m2 = send_cmd("METRICS");
        assert!(m2.starts_with("OK {\"ok\":true,"), "unexpected m2: {m2}");
        assert!(m2.contains("\"paused\":true"));
        assert!(!m2.contains("\"paused_ns\":0"));

        // 2b. SNAPSHOT passes durable=true and SNAPSHOT_FAST passes durable=false.
        assert_eq!(send_cmd("SNAPSHOT expect-durable"), "OK\n");
        assert_eq!(send_cmd("SNAPSHOT_FAST expect-fast"), "OK\n");

        // 3. RESUME -> OK.
        assert_eq!(send_cmd("RESUME"), "OK\n");

        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }


    #[test]
    fn hvf_bar4_mapper_maps_relocates_and_unmaps_shared_shm() {
        let _guard = HVF_TEST_LOCK.lock().unwrap();
        if !hvf_entitled() {
            eprintln!("skipping live HVF hardware test (test binary lacks com.apple.security.hypervisor)");
            return;
        }
        let mem = Arc::new(GuestMemory::allocate(RAM_BASE, 16 * 1024 * 1024).unwrap());
        let vm = HvfVm::create(Arc::clone(&mem), 1).expect("HvfVm::create");
        let mapper = vm.bar4_mapper();
        let shm = ShmBacking::new_shared(64 * 1024).expect("ShmBacking::new_shared");

        // Pre-register slice before PCI BAR4 is assigned, then map BAR4 at a 64-bit GPA.
        let ds = mapper
            .map_slice(1, 0, Arc::clone(&shm), true)
            .expect("map_slice before bar4 gpa");
        assert!(ds.is_none());
        assert_eq!(mapper.bar4_gpa(), None);

        let gpa1 = 0x1_0000_0000u64;
        mapper.map(gpa1).expect("map BAR4 at gpa1");
        assert_eq!(mapper.bar4_gpa(), Some(gpa1));

        // Relocate BAR4 to a new GPA and add a second slice while BAR4 is live.
        let gpa2 = 0x1_2000_0000u64;
        mapper.map(gpa2).expect("relocate BAR4 to gpa2");
        assert_eq!(mapper.bar4_gpa(), Some(gpa2));

        let shm2 = ShmBacking::new_shared(64 * 1024).expect("ShmBacking::new_shared 2");
        mapper
            .map_slice(2, 64 * 1024, shm2, true)
            .expect("map_slice while bar4 live");

        mapper.unmap_slice(1).expect("unmap_slice(1)");
        mapper.unmap();
        assert_eq!(mapper.bar4_gpa(), None);

        // Dropping VM invalidates the mapper under its mutex; subsequent map calls must fail closed.
        drop(vm);
        assert!(mapper.map(gpa1).is_err());
        assert!(mapper.map_slice(3, 0, Arc::clone(&shm), true).is_err());
        drop(mapper);
    }

    #[test]
    fn hvf_pause_resume_vtimer_offset_clamp_preserves_monotonicity() {
        let cap = MAX_RESUME_CLOCK_ADVANCE_NS;
        let hz_24m = 24_000_000u64;
        let cap_ticks_24m = 1_200_000u64; // 50 ms at 24 MHz

        let init_off = 10_000_000_000u64;
        let pause_ticks = init_off + 500_000_000; // guest CNTVCT = 500_000_000
        let saved_cntvct = pause_ticks.wrapping_sub(init_off);

        // Short pauses (<= 50 ms) and invalid parameters do not perturb vtimer_offset.
        assert_eq!(
            compute_resumed_hvf_vtimer_offset(init_off, pause_ticks, pause_ticks, 0, hz_24m, cap),
            None
        );
        assert_eq!(
            compute_resumed_hvf_vtimer_offset(
                init_off,
                pause_ticks,
                pause_ticks + 240_000,
                10_000_000,
                hz_24m,
                cap,
            ),
            None
        );
        assert_eq!(
            compute_resumed_hvf_vtimer_offset(
                init_off,
                pause_ticks,
                pause_ticks + cap_ticks_24m,
                cap,
                hz_24m,
                cap,
            ),
            None
        );
        assert_eq!(
            compute_resumed_hvf_vtimer_offset(
                init_off,
                pause_ticks,
                pause_ticks + 24_000_000,
                1_000_000_000,
                0,
                cap,
            ),
            None
        );
        assert_eq!(
            compute_resumed_hvf_vtimer_offset(
                init_off,
                pause_ticks,
                pause_ticks + 24_000_000,
                1_000_000_000,
                hz_24m,
                0,
            ),
            None
        );

        // Clock-source skew guard: elapsed_ns > 50 ms but hardware counter ticks <= 50 ms.
        assert_eq!(
            compute_resumed_hvf_vtimer_offset(
                init_off,
                pause_ticks,
                pause_ticks + cap_ticks_24m,
                cap + 1,
                hz_24m,
                cap,
            ),
            None
        );

        // 10-hour pause clamps guest CNTVCT advance to exactly +50 ms (1_200_000 ticks at 24 MHz).
        let ten_hours_ns = 10 * 3600 * 1_000_000_000u64;
        let ten_hours_ticks = 10 * 3600 * hz_24m;
        let resume_ticks = pause_ticks + ten_hours_ticks;
        let new_off = compute_resumed_hvf_vtimer_offset(
            init_off,
            pause_ticks,
            resume_ticks,
            ten_hours_ns,
            hz_24m,
            cap,
        )
        .expect("10-hour pause must clamp vtimer_offset");
        assert_eq!(
            resume_ticks.wrapping_sub(new_off),
            saved_cntvct + cap_ticks_24m
        );
        assert_eq!(
            new_off.wrapping_sub(init_off),
            ten_hours_ticks - cap_ticks_24m
        );

        // Consecutive pause/resume cycles stay strictly monotonic and cumulative.
        let run_ticks = 480_000u64; // 20 ms running
        let pause2_ticks = resume_ticks + run_ticks;
        let pause2_cntvct = pause2_ticks.wrapping_sub(new_off);
        assert_eq!(pause2_cntvct, saved_cntvct + cap_ticks_24m + run_ticks);
        let five_sec_ns = 5 * 1_000_000_000u64;
        let five_sec_ticks = 5 * hz_24m;
        let resume2_ticks = pause2_ticks + five_sec_ticks;
        let new_off2 = compute_resumed_hvf_vtimer_offset(
            new_off,
            pause2_ticks,
            resume2_ticks,
            five_sec_ns,
            hz_24m,
            cap,
        )
        .expect("second long pause must clamp vtimer_offset");
        assert_eq!(
            resume2_ticks.wrapping_sub(new_off2),
            pause2_cntvct + cap_ticks_24m
        );

        // Wrapping vtimer_offset (restored snapshot whose saved CNTVCT > host mach_absolute_time()).
        let restored_cntvct = 0x0000_1234_5678_9abcu64;
        let host_ticks = 0x0000_0000_1000_0000u64;
        let wrap_off = host_ticks.wrapping_sub(restored_cntvct);
        let resume_wrap_ticks = host_ticks + 2 * hz_24m;
        let new_wrap_off = compute_resumed_hvf_vtimer_offset(
            wrap_off,
            host_ticks,
            resume_wrap_ticks,
            2_000_000_000,
            hz_24m,
            cap,
        )
        .expect("wrapped offset must clamp cleanly");
        assert_eq!(
            resume_wrap_ticks.wrapping_sub(new_wrap_off),
            restored_cntvct + cap_ticks_24m
        );

        // 1 GHz architectural counter frequency: 50 ms = 50_000_000 ticks.
        let hz_1g = 1_000_000_000u64;
        let resume_1g = pause_ticks + 2 * hz_1g;
        let off_1g = compute_resumed_hvf_vtimer_offset(
            init_off,
            pause_ticks,
            resume_1g,
            2_000_000_000,
            hz_1g,
            cap,
        )
        .expect("1 GHz pause must clamp");
        assert_eq!(resume_1g.wrapping_sub(off_1g), saved_cntvct + 50_000_000);
    }

    #[test]
    fn hvf_ipa_granule_resolution_and_ceiling_validation() {
        let caps_legacy = HostIpaCaps {
            granule_api_available: false,
            default_granule: None,
            host_page_size: 16384,
            hv_max_ipa: 42,
            hv_def_ipa: 36,
            sysctl_4k_bits: Some(40),
            sysctl_16k_bits: Some(42),
        };
        let caps_modern = HostIpaCaps {
            granule_api_available: true,
            default_granule: Some(HV_IPA_GRANULE_16KB),
            ..caps_legacy
        };

        // Explicit 4K granule requires macOS 26+ API; fails cleanly when unavailable.
        let err = resolve_ipa_granule_and_ceiling(IpaGranule::Granule4K, None, &caps_legacy)
            .unwrap_err();
        assert!(err.contains("macOS 26+"), "unexpected error: {err}");

        // On macOS 26+ with 42-bit 16K and 40-bit (1 TiB) 4K, 4K clamps IPA to 40-bit.
        let plan_4k =
            resolve_ipa_granule_and_ceiling(IpaGranule::Granule4K, None, &caps_modern).unwrap();
        assert_eq!(plan_4k.granule, ActiveIpaGranule::Granule4K);
        assert!(plan_4k.set_granule);
        assert_eq!(plan_4k.ipa_bits, 40);

        // Restoring a 42-bit snapshot onto a 4K granule (1 TiB / 40-bit ceiling) must fail closed.
        let err42 = resolve_ipa_granule_and_ceiling(IpaGranule::Granule4K, Some(42), &caps_modern)
            .unwrap_err();
        assert!(
            err42.contains("42-bit") && err42.contains("40-bit"),
            "unexpected error: {err42}"
        );

        // Explicit 16K granule works on macOS 15 (no API, 16K host page) without calling set_granule.
        let plan_16k_legacy = resolve_ipa_granule_and_ceiling(
            IpaGranule::Granule16K,
            None,
            &HostIpaCaps {
                hv_max_ipa: 40,
                sysctl_4k_bits: None,
                sysctl_16k_bits: None,
                ..caps_legacy
            },
        )
        .unwrap();
        assert_eq!(plan_16k_legacy.granule, ActiveIpaGranule::Granule16K);
        assert!(!plan_16k_legacy.set_granule);
        assert_eq!(plan_16k_legacy.ipa_bits, 40);

        // Explicit 16K granule calls set_granule when API is present.
        let plan_16k_api =
            resolve_ipa_granule_and_ceiling(IpaGranule::Granule16K, None, &caps_modern).unwrap();
        assert_eq!(plan_16k_api.granule, ActiveIpaGranule::Granule16K);
        assert!(plan_16k_api.set_granule);
        assert_eq!(plan_16k_api.ipa_bits, 42);
    }

    #[test]
    fn hvf_ipa_region_alignment_and_ceiling_validation() {
        // 4K granule accepts 4K-aligned VA, IPA, and size within 40-bit (1 TiB) ceiling.
        assert!(validate_ipa_region(0x1000, 0x4000_1000, 4096, ActiveIpaGranule::Granule4K, 40).is_ok());
        assert!(validate_ipa_region(0x0, (1u64 << 40) - 4096, 4096, ActiveIpaGranule::Granule4K, 40).is_ok());

        // 4K granule rejects 2K misalignment, zero size, overflow, and exceeding 1 TiB.
        assert!(validate_ipa_region(0x800, 0x4000_0000, 4096, ActiveIpaGranule::Granule4K, 40).is_err());
        assert!(validate_ipa_region(0x1000, 0x4000_0800, 4096, ActiveIpaGranule::Granule4K, 40).is_err());
        assert!(validate_ipa_region(0x1000, 0x4000_1000, 2048, ActiveIpaGranule::Granule4K, 40).is_err());
        assert!(validate_ipa_region(0x1000, 0x4000_1000, 0, ActiveIpaGranule::Granule4K, 40).is_err());
        assert!(validate_ipa_region(0x0, u64::MAX - 4095, 8192, ActiveIpaGranule::Granule4K, 48).is_err());
        assert!(validate_ipa_region(0x0, 1u64 << 40, 4096, ActiveIpaGranule::Granule4K, 40).is_err());

        // 16K granule rejects 4K-only alignment and enforces 42-bit (4 TiB) ceiling.
        assert!(validate_ipa_region(0x1000, 0x4000_0000, 16384, ActiveIpaGranule::Granule16K, 42).is_err());
        assert!(validate_ipa_region(0x4000, 0x4000_1000, 16384, ActiveIpaGranule::Granule16K, 42).is_err());
        assert!(validate_ipa_region(0x4000, 0x4000_0000, 4096, ActiveIpaGranule::Granule16K, 42).is_err());
        assert!(validate_ipa_region(0x4000, (1u64 << 42) - 16384, 16384, ActiveIpaGranule::Granule16K, 42).is_ok());
        assert!(validate_ipa_region(0x4000, 1u64 << 42, 16384, ActiveIpaGranule::Granule16K, 42).is_err());
    }

    #[test]
    fn hvf_actlr_el1_trapped_sysreg_iss_and_masking() {
        // ACTLR_EL1 = S3_0_C1_C0_1 with Rt=5 read (dir=1) and Rt=12 write (dir=0).
        let read_x5 = SYSREG_ISS_ACTLR_EL1 | (5 << 5) | 1;
        let write_x12 = SYSREG_ISS_ACTLR_EL1 | (12 << 5);
        assert!(is_trapped_actlr_el1(read_x5));
        assert!(is_trapped_actlr_el1(write_x12));

        // SCTLR_EL1 = S3_0_C1_C0_0 must not match ACTLR_EL1.
        let sctlr_read = encode_sysreg_iss_id(3, 0, 1, 0, 0) | 1;
        assert!(!is_trapped_actlr_el1(sctlr_read));

        // Mask strips all bits except bit 1 (EnTSO).
        assert_eq!(mask_actlr_el1_write(0), 0);
        assert_eq!(mask_actlr_el1_write(HV_ACTLR_ENTSO), HV_ACTLR_ENTSO);
        assert_eq!(mask_actlr_el1_write(0x12), HV_ACTLR_ENTSO);
        assert_eq!(mask_actlr_el1_write(u64::MAX), HV_ACTLR_ENTSO);
        assert_eq!(mask_actlr_el1_write(1 << 4), 0);
    }

    #[test]
    fn hvf_tso_entso_smp_propagation_and_snapshot_restore() {
        let _guard = HVF_TEST_LOCK.lock().unwrap();
        if !hvf_entitled() {
            eprintln!("skipping live HVF hardware test (test binary lacks com.apple.security.hypervisor)");
            return;
        }

        let mem = Arc::new(GuestMemory::allocate(RAM_BASE, 16 * 1024 * 1024).unwrap());
        let vm = HvfVm::create_with_options(
            Arc::clone(&mem),
            2,
            HvfVmOptions {
                tso: true,
                ipa_granule: IpaGranule::Auto,
            },
        )
        .expect("HvfVm::create_with_options(tso=true)");
        assert!(vm.tso_supported(), "macOS 15+ Apple Silicon HVF should support ACTLR_EL1.EnTSO");
        assert!(vm.tso_enabled(), "HvfVm should record tso_enabled=true");

        let entry_pc = RAM_BASE + 0x1000;
        let sec_pc = RAM_BASE + 0x2000;
        vm.configure_vcpu0_boot(entry_pc).expect("configure_vcpu0_boot");

        let pl011 = Arc::new(Pl011::new(
            crate::pl011::ConsoleSink::stdout(),
            crate::irq::SpiMux::new(vm.spi_backend()).line(1, 0),
        ));
        let pl031 = Arc::new(Pl031::new());
        let pci_bus = Arc::new(PciBus::new());
        let ecam = crate::boot::ecam_layout_for_pa_bits(vm.ipa_bits());
        let mmio = Arc::new(MmioBus::new(pl011, pl031, pci_bus, ecam));

        // Park vCPUs with pending PSCI_CPU_ON on vCPU 1 and capture snapshot:
        // verifies EnTSO propagates to both vCPU 0 and PSCI-started secondary vCPU 1.
        vm.paused_flag.store(true, Ordering::Release);
        let captured = {
            let (mu, cv) = &*vm.shared;
            let mut st = mu.lock().unwrap();
            st.paused = true;
            st.psci[1].online = true;
            st.psci[1].pending_on = Some((sec_pc, 0x55aa));
            st.runtime_mmio = Some(mmio);
            st.runtime_mem = Some(Arc::clone(&mem));
            st.stage_epoch = st.stage_epoch.wrapping_add(1).max(1);
            st.stage = VcpuStage::Running;
            cv.notify_all();
            while st.parked < 2 {
                st = cv.wait(st).unwrap();
            }
            st.capture_now = unsafe { mach_absolute_time() };
            st.capture_epoch = st.capture_epoch.wrapping_add(1).max(1);
            st.captured = 0;
            st.vcpu_snaps.fill(None);
            cv.notify_all();
            while st.captured < 2 {
                st = cv.wait(st).unwrap();
            }
            let snap0 = st.vcpu_snaps[0].take().unwrap().unwrap();
            let snap1 = st.vcpu_snaps[1].take().unwrap().unwrap();
            let actlr_id = tag_reg(REG_TAG_SYS, HV_SYS_ACTLR as u64);
            let get_actlr = |s: &VcpuSnapshot| -> Option<u64> {
                s.regs
                    .iter()
                    .find(|r| r.id == actlr_id)
                    .map(|r| u64::from_le_bytes(r.data[..8].try_into().unwrap()))
            };
            assert_eq!(get_actlr(&snap0), Some(HV_ACTLR_ENTSO), "vcpu0 ACTLR_EL1.EnTSO must be 1");
            assert_eq!(
                get_actlr(&snap1),
                Some(HV_ACTLR_ENTSO),
                "PSCI secondary vcpu1 ACTLR_EL1.EnTSO must be 1"
            );
            let gic_blob = capture_hvf_gic_state().expect("capture_hvf_gic_state");
            VmSnapshot {
                meta: SnapshotMeta {
                    arch_id: ARCH_HVF_AARCH64,
                    gic_version: GicVersion::V3,
                    host_page_size: current_host_page_size(),
                    ipa_bits: vm.ipa_bits(),
                    ecam_base: ecam.base,
                    ecam_size: ecam.size,
                    ram_base: RAM_BASE,
                    ram_size: mem.len() as u64,
                    ram_nonzero_pages: 0,
                    num_cpus: 2,
                    guest_mac: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
                    disk_sizes: Vec::new(),
                },
                vcpus: vec![snap0, snap1],
                vgic: VgicSnapshot {
                    gic_version: GicVersion::V3,
                    nr_irqs: HVF_VGIC_NR_IRQS,
                    dist_u32: Vec::new(),
                    dist_u64: Vec::new(),
                    redist_u32: Vec::new(),
                    redist_u64: Vec::new(),
                    cpu_sysregs: Vec::new(),
                    gicv2_banked_dist: Vec::new(),
                    gicv2_cpu_regs: Vec::new(),
                    level_ppi: Vec::new(),
                    level_spi: Vec::new(),
                    hvf_gic_state: gic_blob,
                },
                devices: DevicesSnapshot {
                    spi_sources: [0u64; crate::irq::MAX_SPIS],
                    pl011: crate::pl011::Pl011Snapshot {
                        rx_fifo: Vec::new(),
                        rsr: 0,
                        ilpr: 0,
                        ibrd: 0,
                        fbrd: 0,
                        lcr_h: 0,
                        cr: 0,
                        ifls: 0,
                        imsc: 0,
                        ris: 0,
                        dmacr: 0,
                    },
                    pl031: crate::pl031::Pl031Snapshot {
                        mr: 0,
                        lr: 0,
                        cr: 1,
                        imsc: 0,
                        ris: 0,
                    },
                    pci: crate::pci::PciBusSnapshot {
                        host_bridge_config: [0u8; 256],
                        slots: Vec::new(),
                    },
                    domain_ip_cache: Vec::new(),
                    virtio_inputs: Vec::new(),
                    virtio_sound: None,
                    vmgenid: None,
                    hvf_meta: Some(HvfMetaSnapshot {
                        flags: HVF_META_FLAG_TSO_POLICY,
                        ipa_granule_bytes: vm.ipa_granule().bytes() as u32,
                    }),
                },
            }
        };
        assert!(snapshot_tso_policy(&captured));
        drop(vm);

        // Restore into a fresh VM without --tso: snapshot's EnTSO=1 must be preserved on all vCPUs.
        let mut vm2 = HvfVm::create_empty_for_restore(2, captured.meta.ipa_bits)
            .expect("create_empty_for_restore");
        vm2.attach_memory(Arc::clone(&mem)).expect("attach_memory");
        assert!(!vm2.tso_enabled(), "fresh non-TSO VM starts with tso_enabled=false");
        vm2.restore_state(&captured).expect("restore_state preserves TSO");
        assert!(
            vm2.tso_enabled(),
            "restore_state must set tso_enabled=true when restored snapshot has TSO policy"
        );
        drop(vm2);

        // Restore a WO snapshot (ACTLR=0, hvf_meta flags=0) into a VM with --tso: EnTSO=1 must be forced on.
        let mut wo_snap = captured;
        wo_snap.devices.hvf_meta = Some(HvfMetaSnapshot {
            flags: 0,
            ipa_granule_bytes: wo_snap
                .devices
                .hvf_meta
                .map_or(16384, |m| m.ipa_granule_bytes),
        });
        let actlr_id = tag_reg(REG_TAG_SYS, HV_SYS_ACTLR as u64);
        for v in &mut wo_snap.vcpus {
            for r in &mut v.regs {
                if r.id == actlr_id {
                    r.data = 0u64.to_le_bytes().to_vec();
                }
            }
        }
        assert!(!snapshot_tso_policy(&wo_snap));
        let mut vm3 = HvfVm::create_empty_for_restore_with_options(
            2,
            wo_snap.meta.ipa_bits,
            HvfVmOptions {
                tso: true,
                ipa_granule: IpaGranule::Auto,
            },
        )
        .expect("create_empty_for_restore_with_options(tso=true)");
        vm3.attach_memory(Arc::clone(&mem)).expect("attach_memory");
        vm3.restore_state(&wo_snap).expect("restore_state with --tso override");
        assert!(vm3.tso_enabled());
        drop(vm3);

        // 2. End-to-end live SMP PSCI_CPU_ON64 test: vCPU 0 brings up vCPU 1 via HVC,
        // both vCPUs execute MRS ACTLR_EL1 and write their observed values into shared RAM,
        // then vCPU 0 issues PSCI_SYSTEM_OFF.
        let smp_mem = Arc::new(GuestMemory::allocate(RAM_BASE, 16 * 1024 * 1024).unwrap());
        let out0_gpa = RAM_BASE + 0x8000;
        let out1_gpa = RAM_BASE + 0x8008;
        let sec_entry = RAM_BASE + 0x2000;
        // vCPU 0 program at RAM_BASE:
        //   mrs  x4, actlr_el1          (0xd538_1024)
        //   str  x4, [x10]              (0xf900_0144)  ; store vcpu0 ACTLR into out0_gpa
        //   movz x0, #0x0003            (0xd280_0060)  ; PSCI_CPU_ON64 = 0xc400_0003
        //   movk x0, #0xc400, lsl #16   (0xf2b8_8000)
        //   movz x1, #1                 (0xd280_0021)  ; target MPIDR affinity = 1
        //   mov  x2, x11                (0xaa0b_03e2)  ; entry_pc = sec_entry
        //   mov  x3, x12                (0xaa0c_03e3)  ; context_id = out1_gpa
        //   hvc  #0                     (0xd400_0002)
        // loop:
        //   ldar x5, [x12]              (0xc8df_fd85)  ; wait for vcpu1 to write non-zero
        //   cbz  x5, loop (-4)          (0xb4ff_ffe5)
        //   movz x0, #0x0008            (0xd280_0100)  ; PSCI_SYSTEM_OFF = 0x8400_0008
        //   movk x0, #0x8400, lsl #16   (0xf2b0_8000)
        //   hvc  #0                     (0xd400_0002)
        // Use simple movz/movk for addresses so we don't rely on x10..x12 init:
        //   x10 = RAM_BASE + 0x8000 = 0x4000_8000
        //   x11 = RAM_BASE + 0x2000 = 0x4000_2000
        //   x12 = RAM_BASE + 0x8008 = 0x4000_8008
        let v0_code: [u32; 19] = [
            0xd290_000a, // movz x10, #0x8000
            0xf2a8_000a, // movk x10, #0x4000, lsl #16
            0xd284_000b, // movz x11, #0x2000
            0xf2a8_000b, // movk x11, #0x4000, lsl #16
            0xd290_010c, // movz x12, #0x8008
            0xf2a8_000c, // movk x12, #0x4000, lsl #16
            0xd538_1024, // mrs  x4, actlr_el1
            0xf900_0144, // str  x4, [x10]
            0xd280_0060, // movz x0, #0x0003
            0xf2b8_8000, // movk x0, #0xc400, lsl #16 (PSCI_CPU_ON64)
            0xd280_0021, // movz x1, #1
            0xaa0b_03e2, // mov  x2, x11
            0xaa0c_03e3, // mov  x3, x12
            0xd400_0002, // hvc  #0
            0xc8df_fd85, // ldar x5, [x12]
            0xb4ff_ffe5, // cbz  x5, -4
            0xd280_0100, // movz x0, #0x0008
            0xf2b0_8000, // movk x0, #0x8400, lsl #16 (PSCI_SYSTEM_OFF)
            0xd400_0002, // hvc  #0
        ];
        for (i, insn) in v0_code.iter().enumerate() {
            smp_mem
                .write_slice(RAM_BASE + (i as u64) * 4, &insn.to_le_bytes())
                .unwrap();
        }
        // vCPU 1 program at sec_entry (x0 = out1_gpa):
        //   mrs  x4, actlr_el1          (0xd538_1024)
        //   orr  x4, x4, #0x100         (0xb278_0084) ; set marker bit 8 so non-zero even if 0
        //   stlr x4, [x0]               (0xc89f_fc04)
        //   b    .                      (0x1400_0000)
        let v1_code: [u32; 4] = [0xd538_1024, 0xb278_0084, 0xc89f_fc04, 0x1400_0000];
        for (i, insn) in v1_code.iter().enumerate() {
            smp_mem
                .write_slice(sec_entry + (i as u64) * 4, &insn.to_le_bytes())
                .unwrap();
        }
        unsafe {
            extern "C" {
                fn sys_icache_invalidate(start: *mut std::ffi::c_void, len: usize);
            }
            sys_icache_invalidate(smp_mem.host_ptr().cast(), 0x4000);
        }

        let mut smp_vm = HvfVm::create_with_options(
            Arc::clone(&smp_mem),
            2,
            HvfVmOptions {
                tso: true,
                ipa_granule: IpaGranule::Auto,
            },
        )
        .expect("smp HvfVm with tso=true");
        smp_vm.configure_vcpu0_boot(RAM_BASE).unwrap();
        let smp_pl011 = Arc::new(Pl011::new(
            crate::pl011::ConsoleSink::stdout(),
            crate::irq::SpiMux::new(smp_vm.spi_backend()).line(1, 0),
        ));
        let smp_pl031 = Arc::new(Pl031::new());
        let smp_pci = Arc::new(PciBus::new());
        let smp_ecam = crate::boot::ecam_layout_for_pa_bits(smp_vm.ipa_bits());
        let smp_mmio = Arc::new(MmioBus::new(smp_pl011, smp_pl031, smp_pci, smp_ecam));
        let (wake_r, wake_w) = create_nonblock_pipe().unwrap();
        {
            let (mu, cv) = &*smp_vm.shared;
            let mut st = mu.lock().unwrap();
            st.runtime_mmio = Some(smp_mmio);
            st.runtime_mem = Some(Arc::clone(&smp_mem));
            st.wake_write_fd = wake_w.as_raw_fd();
            st.stage_epoch = st.stage_epoch.wrapping_add(1).max(1);
            st.stage = VcpuStage::Running;
            cv.notify_all();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while !smp_vm.shutdown.load(Ordering::Acquire) {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for 2-vCPU PSCI_CPU_ON + EnTSO guest to execute PSCI_SYSTEM_OFF"
            );
            thread::sleep(Duration::from_millis(1));
        }
        smp_vm.stop_and_join_vcpus();
        let run_err = smp_vm.shared.0.lock().unwrap().first_err.take();
        drop(wake_w);
        drop(wake_r);
        drop(smp_vm);
        assert_eq!(run_err, None, "unexpected vCPU error during SMP TSO test");
        let mut b0 = [0u8; 8];
        let mut b1 = [0u8; 8];
        smp_mem.read_slice(out0_gpa, &mut b0).unwrap();
        smp_mem.read_slice(out1_gpa, &mut b1).unwrap();
        assert_eq!(
            u64::from_le_bytes(b0),
            HV_ACTLR_ENTSO,
            "vCPU 0 guest MRS ACTLR_EL1 must observe EnTSO=1"
        );
        assert_eq!(
            u64::from_le_bytes(b1),
            0x100 | HV_ACTLR_ENTSO,
            "PSCI secondary vCPU 1 guest MRS ACTLR_EL1 must observe EnTSO=1"
        );
    }

    #[test]
    fn hvf_4k_ipa_granule_live_mapping_and_guest_execution() {
        let _guard = HVF_TEST_LOCK.lock().unwrap();
        if !hvf_entitled() {
            eprintln!("skipping live HVF hardware test (test binary lacks com.apple.security.hypervisor)");
            return;
        }
        if !supports_ipa_granule_api() {
            eprintln!("skipping 4K IPA granule hardware test (requires macOS 26+)");
            return;
        }

        // 1. Verify HvfVm created with 4K IPA granule maps a 4K-aligned (non-16K) region cleanly.
        let vm = HvfVm::create_empty_slot_with_options(
            1,
            HvfVmOptions {
                tso: true,
                ipa_granule: IpaGranule::Granule4K,
            },
        )
        .expect("HvfVm with 4K IPA granule");
        assert_eq!(vm.ipa_granule(), ActiveIpaGranule::Granule4K);
        assert!(
            vm.ipa_bits() <= 40,
            "4K IPA granule ceiling must not exceed 40-bit (1 TiB), got {}",
            vm.ipa_bits()
        );

        let backing = GuestMemory::allocate(RAM_BASE, 64 * 1024).unwrap();
        let host_4k = unsafe { backing.host_ptr().add(4096) };
        let ipa_4k = RAM_BASE + 0x1000;
        // Misaligned 2K size must fail validation before hv_vm_map.
        assert!(unsafe {
            vm.map_region(host_4k.cast(), ipa_4k, 2048, HV_MEMORY_READ | HV_MEMORY_WRITE)
        }
        .is_err());
        // 4K-aligned VA + 4K-aligned IPA + 4K size succeeds under 4K granule.
        unsafe {
            vm.map_region(
                host_4k.cast(),
                ipa_4k,
                4096,
                HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
            )
            .expect("4K map_region at non-16K IPA");
            vm.protect_region(ipa_4k, 4096, HV_MEMORY_READ | HV_MEMORY_EXEC)
                .expect("4K protect_region");
            vm.unmap_region(ipa_4k, 4096).expect("4K unmap_region");
        }
        drop(vm);

        // 2. Verify guest execution directly from a 4K-aligned non-16K IPA page with TSO active.
        create_hv_vm_with_config(40, ActiveIpaGranule::Granule4K, true)
            .expect("create 4K IPA VM");
        // Program at ipa_4k (RAM_BASE + 0x1000):
        //   mrs x0, actlr_el1       (0xd538_1020)
        //   mov x2, #0x1337         (0xd282_66e2)
        //   str x2, [x1]            (0xf900_0022)
        //   hvc #0                  (0xd400_0002)
        let code: [u32; 4] = [0xd538_1020, 0xd282_66e2, 0xf900_0022, 0xd400_0002];
        for (i, insn) in code.iter().enumerate() {
            backing
                .write_slice(RAM_BASE + 4096 + (i as u64) * 4, &insn.to_le_bytes())
                .unwrap();
        }
        unsafe {
            extern "C" {
                fn sys_icache_invalidate(start: *mut std::ffi::c_void, len: usize);
            }
            sys_icache_invalidate(backing.host_ptr().add(4096).cast(), 64);
        }
        let data_ipa = RAM_BASE + 0x3000;
        let data_host = unsafe { backing.host_ptr().add(0x3000) };
        hv_check(
            unsafe {
                hv_vm_map(
                    host_4k.cast(),
                    ipa_4k,
                    4096,
                    HV_MEMORY_READ | HV_MEMORY_EXEC,
                )
            },
            "hv_vm_map(4k code)",
        )
        .unwrap();
        hv_check(
            unsafe {
                hv_vm_map(
                    data_host.cast(),
                    data_ipa,
                    4096,
                    HV_MEMORY_READ | HV_MEMORY_WRITE,
                )
            },
            "hv_vm_map(4k data)",
        )
        .unwrap();

        let mut vcpu: HvVcpu = 0;
        let mut exit_ptr: *const HvVcpuExit = std::ptr::null();
        hv_check(
            unsafe { hv_vcpu_create(&mut vcpu, &mut exit_ptr, std::ptr::null_mut()) },
            "hv_vcpu_create",
        )
        .unwrap();
        enable_vcpu_tso(vcpu).expect("enable_vcpu_tso");
        set_reg(vcpu, HV_REG_CPSR, PSTATE_EL1H_MASKED).unwrap();
        set_reg(vcpu, HV_REG_PC, ipa_4k).unwrap();
        set_reg(vcpu, HV_REG_X0 + 1, data_ipa).unwrap();
        hv_check(unsafe { hv_vcpu_run(vcpu) }, "hv_vcpu_run").unwrap();
        let exit = unsafe { *exit_ptr };
        assert_eq!(exit.reason, HV_EXIT_EXCEPTION);
        assert_eq!((exit.exception.syndrome >> 26) & 0x3f, EC_HVC64);
        assert_eq!(
            get_reg(vcpu, HV_REG_X0).unwrap(),
            HV_ACTLR_ENTSO,
            "guest MRS ACTLR_EL1 must observe EnTSO=1"
        );
        let mut written = [0u8; 8];
        backing.read_slice(RAM_BASE + 0x3000, &mut written).unwrap();
        assert_eq!(u64::from_le_bytes(written), 0x1337);

        unsafe {
            let _ = hv_vcpu_destroy(vcpu);
            let _ = hv_vm_unmap(ipa_4k, 4096);
            let _ = hv_vm_unmap(data_ipa, 4096);
            let _ = hv_vm_destroy();
        }

        // 3. Verify 16K granule rejects 4K-only IPA alignment before calling hv_vm_map.
        let vm16 = HvfVm::create_empty_slot_with_options(
            1,
            HvfVmOptions {
                tso: false,
                ipa_granule: IpaGranule::Granule16K,
            },
        )
        .expect("HvfVm with 16K IPA granule");
        assert_eq!(vm16.ipa_granule(), ActiveIpaGranule::Granule16K);
        assert!(unsafe {
            vm16.map_region(host_4k.cast(), ipa_4k, 4096, HV_MEMORY_READ | HV_MEMORY_WRITE)
        }
        .is_err());
        drop(vm16);
    }

    #[test]
    fn hvf_vcpu_invalidate_tlb_live_ops_and_stage1_shootdown() {
        let _guard = HVF_TEST_LOCK.lock().unwrap();
        if !hvf_entitled() {
            eprintln!("skipping live HVF hardware test (test binary lacks com.apple.security.hypervisor)");
            return;
        }
        if !supports_vcpu_invalidate_tlb() {
            eprintln!("skipping hv_vcpu_invalidate_tlb hardware test (requires macOS 27+)");
            return;
        }

        // 1. Verify HvfVm::invalidate_tlb_all succeeds on a multi-vCPU VM both pre-run() and while paused.
        let vm = HvfVm::create_empty_slot(2).expect("HvfVm::create_empty_slot(2)");
        vm.invalidate_tlb_all(HvTlbiOp::Vmalle1is, crate::hvf_sys::tlbi_vmall_param())
            .expect("invalidate_tlb_all(VMALLE1IS) pre-run");
        vm.invalidate_tlb_all(HvTlbiOp::Aside1is, crate::hvf_sys::tlbi_asid_param(1))
            .expect("invalidate_tlb_all(ASIDE1IS) pre-run");

        let pause_mem = Arc::new(GuestMemory::allocate(RAM_BASE, 16 * 1024 * 1024).unwrap());
        let pl011 = Arc::new(Pl011::new(
            crate::pl011::ConsoleSink::stdout(),
            crate::irq::SpiMux::new(vm.spi_backend()).line(1, 0),
        ));
        let pl031 = Arc::new(Pl031::new());
        let pci_bus = Arc::new(PciBus::new());
        let ecam = crate::boot::ecam_layout_for_pa_bits(vm.ipa_bits());
        let mmio = Arc::new(MmioBus::new(pl011, pl031, pci_bus, ecam));
        vm.paused_flag.store(true, Ordering::Release);
        {
            let (mu, cv) = &*vm.shared;
            let mut st = mu.lock().unwrap();
            st.paused = true;
            st.runtime_mmio = Some(mmio);
            st.runtime_mem = Some(pause_mem);
            st.stage_epoch = st.stage_epoch.wrapping_add(1).max(1);
            st.stage = VcpuStage::Running;
            cv.notify_all();
            while st.parked < 2 {
                st = cv.wait(st).unwrap();
            }
        }
        vm.invalidate_tlb_all(HvTlbiOp::Vmalle1is, crate::hvf_sys::tlbi_vmall_param())
            .expect("invalidate_tlb_all(VMALLE1IS) while paused");
        drop(vm);

        // 2. Verify all 10 HvTlbiOp variants + live Stage-1 4K PTE shootdown via VAE1IS.
        hv_check(unsafe { hv_vm_create(std::ptr::null_mut()) }, "hv_vm_create").unwrap();
        let ram_len = 2 * 1024 * 1024;
        let mem = GuestMemory::allocate(RAM_BASE, ram_len).unwrap();
        hv_check(
            unsafe {
                hv_vm_map(
                    mem.host_ptr().cast(),
                    RAM_BASE,
                    ram_len,
                    HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
                )
            },
            "hv_vm_map",
        )
        .unwrap();

        let mut vcpu: HvVcpu = 0;
        let mut exit_ptr: *const HvVcpuExit = std::ptr::null();
        hv_check(
            unsafe { hv_vcpu_create(&mut vcpu, &mut exit_ptr, std::ptr::null_mut()) },
            "hv_vcpu_create",
        )
        .unwrap();

        for &op in &crate::hvf_sys::HV_TLBI_ALL_OPS {
            invalidate_vcpu_tlb(vcpu, op, 0)
                .unwrap_or_else(|e| panic!("TLBI op {op:?} failed: {e}"));
        }

        // Build 3-level 4 KiB Stage-1 page tables (39-bit VA, T0SZ=25):
        //   VA 0x4000_0000..0x8000_0000 -> 1 GiB identity block (RAM_BASE)
        //   VA 0x0000_0000..0x0000_1000 -> 4 KiB page_a initially, remapped to page_b via TLBI.
        let l1_pa = RAM_BASE + 0x10_000;
        let l2_pa = RAM_BASE + 0x11_000;
        let l3_pa = RAM_BASE + 0x12_000;
        let page_a_pa = RAM_BASE + 0x20_000;
        let page_b_pa = RAM_BASE + 0x21_000;

        let pte_table = |pa: u64| pa | 0b11;
        let pte_block = |pa: u64| pa | (1 << 10) | (3 << 8) | 0b01; // AF | SH_IS | Block
        let pte_page = |pa: u64| pa | (1 << 10) | (3 << 8) | 0b11; // AF | SH_IS | Page

        mem.write_slice(l1_pa, &pte_table(l2_pa).to_le_bytes()).unwrap();
        mem.write_slice(l1_pa + 8, &pte_block(RAM_BASE).to_le_bytes())
            .unwrap();
        mem.write_slice(l2_pa, &pte_table(l3_pa).to_le_bytes()).unwrap();
        mem.write_slice(l3_pa, &pte_page(page_a_pa).to_le_bytes())
            .unwrap();
        mem.write_slice(page_a_pa, &0x1111_2222_3333_4444u64.to_le_bytes())
            .unwrap();
        mem.write_slice(page_b_pa, &0x5555_6666_7777_8888u64.to_le_bytes())
            .unwrap();

        // Guest program at RAM_BASE:
        //   ldr x0, [x2]   (0xf940_0040) -> reads VA 0x0 -> page_a
        //   hvc #0         (0xd400_0002)
        //   ldr x1, [x2]   (0xf940_0041) -> reads VA 0x0 after host PTE update + VAE1IS -> page_b
        //   hvc #0         (0xd400_0002)
        let code: [u32; 4] = [0xf940_0040, 0xd400_0002, 0xf940_0041, 0xd400_0002];
        for (i, insn) in code.iter().enumerate() {
            mem.write_slice(RAM_BASE + (i as u64) * 4, &insn.to_le_bytes())
                .unwrap();
        }
        unsafe {
            extern "C" {
                fn sys_icache_invalidate(start: *mut std::ffi::c_void, len: usize);
            }
            sys_icache_invalidate(mem.host_ptr().cast(), 64);
        }

        let tcr = 25u64
            | (0b01 << 8)
            | (0b01 << 10)
            | (0b11 << 12)
            | (1 << 23)
            | (0b010u64 << 32);
        let default_sctlr = get_sys_reg(vcpu, HV_SYS_SCTLR).unwrap();
        set_sys_reg(vcpu, HV_SYS_MAIR_EL1, 0xff).unwrap();
        set_sys_reg(vcpu, HV_SYS_TCR, tcr).unwrap();
        set_sys_reg(vcpu, HV_SYS_TTBR0, l1_pa).unwrap();
        set_sys_reg(vcpu, HV_SYS_SCTLR, default_sctlr | (1 << 0) | (1 << 2) | (1 << 12)).unwrap();
        set_reg(vcpu, HV_REG_CPSR, PSTATE_EL1H_MASKED).unwrap();
        set_reg(vcpu, HV_REG_PC, RAM_BASE).unwrap();
        set_reg(vcpu, HV_REG_X0 + 2, 0).unwrap();

        hv_check(unsafe { hv_vcpu_run(vcpu) }, "hv_vcpu_run #1").unwrap();
        assert_eq!(get_reg(vcpu, HV_REG_X0).unwrap(), 0x1111_2222_3333_4444);

        // Update L3 PTE from page_a to page_b and invalidate VA 0x0 with HV_TLBI_OP_VAE1IS.
        mem.write_slice(l3_pa, &pte_page(page_b_pa).to_le_bytes())
            .unwrap();
        std::sync::atomic::fence(Ordering::SeqCst);
        invalidate_vcpu_tlb(vcpu, HvTlbiOp::Vae1is, crate::hvf_sys::tlbi_va_param(0, 0))
            .expect("invalidate_vcpu_tlb(VAE1IS)");

        hv_check(unsafe { hv_vcpu_run(vcpu) }, "hv_vcpu_run #2").unwrap();
        assert_eq!(
            get_reg(vcpu, HV_REG_X0 + 1).unwrap(),
            0x5555_6666_7777_8888,
            "guest must observe remapped page_b after hv_vcpu_invalidate_tlb(VAE1IS)"
        );

        unsafe {
            let _ = hv_vcpu_destroy(vcpu);
            let _ = hv_vm_unmap(RAM_BASE, ram_len);
            let _ = hv_vm_destroy();
        }
    }

    #[test]
    fn hvf_capture_epoch_restores_pending_on_when_psci_init_fails() {
        // Failed PSCI_CPU_ON init during snapshot capture must return Err, skip capture,
        // and restore pending_on so a subsequent resume cannot run an uninitialized vCPU.
        let mut capture_called = false;
        let (res, restored) = materialize_pending_psci_for_capture(
            Some((0x4000_2000, 0x55aa)),
            |_pc, _ctx| Err("injected TSO init error".to_string()),
            || {
                capture_called = true;
                Ok::<u64, String>(42)
            },
        );
        assert!(res.is_err());
        assert!(!capture_called);
        assert_eq!(restored, Some((0x4000_2000, 0x55aa)));

        // Successful PSCI_CPU_ON init consumes pending_on even if capture later succeeds or fails.
        let (ok_res, ok_restored) = materialize_pending_psci_for_capture(
            Some((0x4000_2000, 0x55aa)),
            |pc, ctx| {
                assert_eq!((pc, ctx), (0x4000_2000, 0x55aa));
                Ok(())
            },
            || Ok::<u64, String>(99),
        );
        assert_eq!(ok_res.unwrap(), 99);
        assert_eq!(ok_restored, None);

        let (cap_err_res, cap_err_restored) = materialize_pending_psci_for_capture(
            Some((0x4000_2000, 0x55aa)),
            |_pc, _ctx| Ok(()),
            || Err::<u64, String>("capture failed after init".to_string()),
        );
        assert!(cap_err_res.is_err());
        assert_eq!(cap_err_restored, None);

        // No pending_on skips init and captures directly.
        let mut init_called = false;
        let (none_res, none_restored) = materialize_pending_psci_for_capture(
            None,
            |_pc, _ctx| {
                init_called = true;
                Ok(())
            },
            || Ok::<u64, String>(7),
        );
        assert!(!init_called);
        assert_eq!(none_res.unwrap(), 7);
        assert_eq!(none_restored, None);
    }

    #[test]
    fn hvf_restore_granule_resolution_and_slot_validation() {
        let meta_4k = HvfMetaSnapshot {
            flags: 0,
            ipa_granule_bytes: 4096,
        };
        let meta_16k = HvfMetaSnapshot {
            flags: HVF_META_FLAG_TSO_POLICY,
            ipa_granule_bytes: 16384,
        };

        // Legacy snapshots without hvf_meta preserve the requested CLI granule.
        assert_eq!(
            resolve_restore_hvf_ipa_granule(IpaGranule::Auto, None).unwrap(),
            IpaGranule::Auto
        );
        assert_eq!(
            resolve_restore_hvf_ipa_granule(IpaGranule::Granule4K, None).unwrap(),
            IpaGranule::Granule4K
        );
        assert_eq!(
            resolve_restore_hvf_ipa_granule(IpaGranule::Granule16K, None).unwrap(),
            IpaGranule::Granule16K
        );

        // Auto inherits the snapshot's recorded Stage-2 IPA granule; mismatches fail closed.
        assert_eq!(
            resolve_restore_hvf_ipa_granule(IpaGranule::Auto, Some(meta_4k)).unwrap(),
            IpaGranule::Granule4K
        );
        assert_eq!(
            resolve_restore_hvf_ipa_granule(IpaGranule::Granule4K, Some(meta_4k)).unwrap(),
            IpaGranule::Granule4K
        );
        assert!(resolve_restore_hvf_ipa_granule(IpaGranule::Granule16K, Some(meta_4k)).is_err());

        assert_eq!(
            resolve_restore_hvf_ipa_granule(IpaGranule::Auto, Some(meta_16k)).unwrap(),
            IpaGranule::Granule16K
        );
        assert_eq!(
            resolve_restore_hvf_ipa_granule(IpaGranule::Granule16K, Some(meta_16k)).unwrap(),
            IpaGranule::Granule16K
        );
        assert!(resolve_restore_hvf_ipa_granule(IpaGranule::Granule4K, Some(meta_16k)).is_err());

        // Malformed hvf_meta fails closed.
        let bad_gran = HvfMetaSnapshot {
            flags: 0,
            ipa_granule_bytes: 8192,
        };
        let bad_flags = HvfMetaSnapshot {
            flags: 1 << 3,
            ipa_granule_bytes: 4096,
        };
        assert!(resolve_restore_hvf_ipa_granule(IpaGranule::Auto, Some(bad_gran)).is_err());
        assert!(resolve_restore_hvf_ipa_granule(IpaGranule::Auto, Some(bad_flags)).is_err());

        // Warm-slot validation enforces exact match when hvf_meta is present and rejects
        // legacy snapshots on 4K slots while allowing them on default 16K slots.
        assert!(validate_slot_hvf_ipa_granule(ActiveIpaGranule::Granule4K, Some(meta_4k)).is_ok());
        assert!(
            validate_slot_hvf_ipa_granule(ActiveIpaGranule::Granule4K, Some(meta_16k)).is_err()
        );
        assert!(validate_slot_hvf_ipa_granule(ActiveIpaGranule::Granule4K, None).is_err());
        assert!(
            validate_slot_hvf_ipa_granule(ActiveIpaGranule::Granule16K, Some(meta_16k)).is_ok()
        );
        assert!(
            validate_slot_hvf_ipa_granule(ActiveIpaGranule::Granule16K, Some(meta_4k)).is_err()
        );
        assert!(validate_slot_hvf_ipa_granule(ActiveIpaGranule::Granule16K, None).is_ok());
    }

    #[test]
    fn hvf_invalidate_tlb_and_stage_sync_fail_closed_on_shutdown() {
        let _guard = HVF_TEST_LOCK.lock().unwrap();
        if !hvf_entitled() {
            eprintln!("skipping live HVF hardware test (test binary lacks com.apple.security.hypervisor)");
            return;
        }
        if !supports_vcpu_invalidate_tlb() {
            eprintln!("skipping hv_vcpu_invalidate_tlb hardware test (requires macOS 27+)");
            return;
        }

        // 1. Concurrent &self invalidate_tlb_all callers must be serialized cleanly both pre-run
        // and while paused in VcpuStage::Running without epoch corruption.
        let vm = HvfVm::create_empty_slot(2).expect("HvfVm::create_empty_slot(2)");
        std::thread::scope(|s| {
            let t1 = s.spawn(|| {
                for _ in 0..20 {
                    vm.invalidate_tlb_all(HvTlbiOp::Vmalle1is, crate::hvf_sys::tlbi_vmall_param())
                        .expect("concurrent pre-run invalidate_tlb_all #1");
                }
            });
            let t2 = s.spawn(|| {
                for i in 0..20u16 {
                    vm.invalidate_tlb_all(HvTlbiOp::Aside1is, crate::hvf_sys::tlbi_asid_param(i))
                        .expect("concurrent pre-run invalidate_tlb_all #2");
                }
            });
            t1.join().unwrap();
            t2.join().unwrap();
        });

        let pause_mem = Arc::new(GuestMemory::allocate(RAM_BASE, 16 * 1024 * 1024).unwrap());
        let pl011 = Arc::new(Pl011::new(
            crate::pl011::ConsoleSink::stdout(),
            crate::irq::SpiMux::new(vm.spi_backend()).line(1, 0),
        ));
        let pl031 = Arc::new(Pl031::new());
        let pci_bus = Arc::new(PciBus::new());
        let ecam = crate::boot::ecam_layout_for_pa_bits(vm.ipa_bits());
        let mmio = Arc::new(MmioBus::new(pl011, pl031, pci_bus, ecam));
        vm.paused_flag.store(true, Ordering::Release);
        {
            let (mu, cv) = &*vm.shared;
            let mut st = mu.lock().unwrap();
            st.paused = true;
            st.runtime_mmio = Some(mmio);
            st.runtime_mem = Some(pause_mem);
            st.stage_epoch = st.stage_epoch.wrapping_add(1).max(1);
            st.stage = VcpuStage::Running;
            cv.notify_all();
            while st.parked < 2 {
                st = cv.wait(st).unwrap();
            }
        }
        std::thread::scope(|s| {
            let t1 = s.spawn(|| {
                for _ in 0..20 {
                    vm.invalidate_tlb_all(HvTlbiOp::Vmalle1is, crate::hvf_sys::tlbi_vmall_param())
                        .expect("concurrent paused invalidate_tlb_all #1");
                }
            });
            let t2 = s.spawn(|| {
                for i in 0..20u16 {
                    vm.invalidate_tlb_all(HvTlbiOp::Aside1is, crate::hvf_sys::tlbi_asid_param(i))
                        .expect("concurrent paused invalidate_tlb_all #2");
                }
            });
            t1.join().unwrap();
            t2.join().unwrap();
        });

        // Setting shutdown while paused/running must make invalidate_tlb_all fail closed.
        vm.shutdown.store(true, Ordering::Release);
        vm.shared.1.notify_all();
        assert!(
            vm.invalidate_tlb_all(HvTlbiOp::Vmalle1is, 0).is_err(),
            "invalidate_tlb_all must fail closed when shutdown is active"
        );
        drop(vm);

        // 2. VcpuStage::Shutdown must never be overwritten and must reject both invalidate_tlb_all
        // and run_stage_sync even if the atomic shutdown flag is not checked first.
        let mut vm2 = HvfVm::create_empty_slot(1).expect("HvfVm::create_empty_slot(1)");
        vm2.stop_and_join_vcpus();
        assert!(vm2.invalidate_tlb_all(HvTlbiOp::Vmalle1is, 0).is_err());
        assert!(vm2
            .run_stage_sync(VcpuStage::InvalidateTlb(HvTlbiOp::Vmalle1is, 0))
            .is_err());
        assert!(matches!(
            vm2.shared.0.lock().unwrap().stage,
            VcpuStage::Shutdown
        ));

        vm2.shutdown.store(false, Ordering::Release);
        assert!(vm2.invalidate_tlb_all(HvTlbiOp::Vmalle1is, 0).is_err());
        assert!(vm2
            .run_stage_sync(VcpuStage::InvalidateTlb(HvTlbiOp::Vmalle1is, 0))
            .is_err());
        assert!(
            matches!(vm2.shared.0.lock().unwrap().stage, VcpuStage::Shutdown),
            "VcpuStage::Shutdown must not be overwritten by invalidate_tlb_all or run_stage_sync"
        );
        vm2.shutdown.store(true, Ordering::Release);
        drop(vm2);
    }

    #[test]
    fn hvf_mixed_tso_snapshot_policy_and_atomic_restore_state() {
        let _guard = HVF_TEST_LOCK.lock().unwrap();
        if !hvf_entitled() {
            eprintln!("skipping live HVF hardware test (test binary lacks com.apple.security.hypervisor)");
            return;
        }
        let mem = Arc::new(GuestMemory::allocate(RAM_BASE, 16 * 1024 * 1024).unwrap());
        let vm = HvfVm::create_with_options(
            Arc::clone(&mem),
            2,
            HvfVmOptions {
                tso: false,
                ipa_granule: IpaGranule::Granule16K,
            },
        )
        .expect("non-TSO 16K HvfVm");
        if !vm.tso_supported() {
            eprintln!("skipping live HVF mixed-TSO test (host lacks ACTLR_EL1.EnTSO)");
            return;
        }
        vm.configure_vcpu0_boot(RAM_BASE + 0x1000).unwrap();

        let pl011 = Arc::new(Pl011::new(
            crate::pl011::ConsoleSink::stdout(),
            crate::irq::SpiMux::new(vm.spi_backend()).line(1, 0),
        ));
        let pl031 = Arc::new(Pl031::new());
        let pci_bus = Arc::new(PciBus::new());
        let ecam = crate::boot::ecam_layout_for_pa_bits(vm.ipa_bits());
        let mmio = Arc::new(MmioBus::new(pl011, pl031, pci_bus, ecam));
        vm.paused_flag.store(true, Ordering::Release);
        let mut base_snap = {
            let (mu, cv) = &*vm.shared;
            let mut st = mu.lock().unwrap();
            st.paused = true;
            st.runtime_mmio = Some(mmio);
            st.runtime_mem = Some(Arc::clone(&mem));
            st.stage_epoch = st.stage_epoch.wrapping_add(1).max(1);
            st.stage = VcpuStage::Running;
            cv.notify_all();
            while st.parked < 2 {
                st = cv.wait(st).unwrap();
            }
            st.capture_now = unsafe { mach_absolute_time() };
            st.capture_epoch = st.capture_epoch.wrapping_add(1).max(1);
            st.captured = 0;
            st.vcpu_snaps.fill(None);
            cv.notify_all();
            while st.captured < 2 {
                st = cv.wait(st).unwrap();
            }
            let snap0 = st.vcpu_snaps[0].take().unwrap().unwrap();
            let snap1 = st.vcpu_snaps[1].take().unwrap().unwrap();
            let gic_blob = capture_hvf_gic_state().expect("capture_hvf_gic_state");
            VmSnapshot {
                meta: SnapshotMeta {
                    arch_id: ARCH_HVF_AARCH64,
                    gic_version: GicVersion::V3,
                    host_page_size: current_host_page_size(),
                    ipa_bits: vm.ipa_bits(),
                    ecam_base: ecam.base,
                    ecam_size: ecam.size,
                    ram_base: RAM_BASE,
                    ram_size: mem.len() as u64,
                    ram_nonzero_pages: 0,
                    num_cpus: 2,
                    guest_mac: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
                    disk_sizes: Vec::new(),
                },
                vcpus: vec![snap0, snap1],
                vgic: VgicSnapshot {
                    gic_version: GicVersion::V3,
                    nr_irqs: HVF_VGIC_NR_IRQS,
                    dist_u32: Vec::new(),
                    dist_u64: Vec::new(),
                    redist_u32: Vec::new(),
                    redist_u64: Vec::new(),
                    cpu_sysregs: Vec::new(),
                    gicv2_banked_dist: Vec::new(),
                    gicv2_cpu_regs: Vec::new(),
                    level_ppi: Vec::new(),
                    level_spi: Vec::new(),
                    hvf_gic_state: gic_blob,
                },
                devices: DevicesSnapshot {
                    spi_sources: [0u64; crate::irq::MAX_SPIS],
                    pl011: crate::pl011::Pl011Snapshot {
                        rx_fifo: Vec::new(),
                        rsr: 0,
                        ilpr: 0,
                        ibrd: 0,
                        fbrd: 0,
                        lcr_h: 0,
                        cr: 0,
                        ifls: 0,
                        imsc: 0,
                        ris: 0,
                        dmacr: 0,
                    },
                    pl031: crate::pl031::Pl031Snapshot {
                        mr: 0,
                        lr: 0,
                        cr: 1,
                        imsc: 0,
                        ris: 0,
                    },
                    pci: crate::pci::PciBusSnapshot {
                        host_bridge_config: [0u8; 256],
                        slots: Vec::new(),
                    },
                    domain_ip_cache: Vec::new(),
                    virtio_inputs: Vec::new(),
                    virtio_sound: None,
                    vmgenid: None,
                    hvf_meta: Some(HvfMetaSnapshot {
                        flags: 0,
                        ipa_granule_bytes: 16384,
                    }),
                },
            }
        };
        drop(vm);

        // Simulate dynamic guest MSR ACTLR_EL1=EnTSO on vCPU 0 only while vCPU 1 stays 0.
        let actlr_id = tag_reg(REG_TAG_SYS, HV_SYS_ACTLR as u64);
        let set_snap_actlr = |v: &mut VcpuSnapshot, val: u64| {
            let mut found = false;
            for r in &mut v.regs {
                if r.id == actlr_id {
                    r.data = val.to_le_bytes().to_vec();
                    found = true;
                }
            }
            assert!(found, "captured vCPU snapshot must contain ACTLR_EL1");
        };
        set_snap_actlr(&mut base_snap.vcpus[0], HV_ACTLR_ENTSO);
        set_snap_actlr(&mut base_snap.vcpus[1], 0);

        // Neither hvf_meta(flags=0) nor legacy (hvf_meta=None) may bleed single-vCPU EnTSO
        // into VM-wide PSCI_CPU_ON policy.
        assert!(!snapshot_tso_policy(&base_snap));
        let mut mixed_legacy = base_snap.clone();
        mixed_legacy.devices.hvf_meta = None;
        assert!(!snapshot_tso_policy(&mixed_legacy));
        set_snap_actlr(&mut mixed_legacy.vcpus[1], HV_ACTLR_ENTSO);
        assert!(snapshot_tso_policy(&mixed_legacy));

        // 1. Failed restore_state calls (granule mismatch, bad GIC blob, bad vCPU register)
        // must fail closed without mutating VM state.
        let mut vm2 = HvfVm::create_empty_for_restore_with_options(
            2,
            base_snap.meta.ipa_bits,
            HvfVmOptions {
                tso: false,
                ipa_granule: IpaGranule::Granule16K,
            },
        )
        .expect("create_empty_for_restore_with_options(16K)");
        vm2.attach_memory(Arc::clone(&mem)).expect("attach_memory");
        assert!(!vm2.tso_enabled());

        // 1a. Mismatched 4K granule on a 16K VM fails before mutating VM state.
        let mut wrong_gran = base_snap.clone();
        wrong_gran.devices.hvf_meta = Some(HvfMetaSnapshot {
            flags: HVF_META_FLAG_TSO_POLICY,
            ipa_granule_bytes: 4096,
        });
        assert!(vm2.restore_state(&wrong_gran).is_err());
        assert!(!vm2.tso_enabled());

        // 1b. Corrupt GIC state blob fails inside hv_gic_set_state without mutating VM state.
        let mut bad_gic = base_snap.clone();
        bad_gic.devices.hvf_meta = Some(HvfMetaSnapshot {
            flags: HVF_META_FLAG_TSO_POLICY,
            ipa_granule_bytes: 16384,
        });
        bad_gic.vgic.hvf_gic_state = vec![0xff; 8];
        assert!(vm2.restore_state(&bad_gic).is_err());
        assert!(!vm2.tso_enabled());

        // 1c. Invalid ACTLR_EL1 value fails inside ConfigureRestore without mutating VM state.
        let mut bad_actlr = base_snap.clone();
        bad_actlr.devices.hvf_meta = Some(HvfMetaSnapshot {
            flags: HVF_META_FLAG_TSO_POLICY,
            ipa_granule_bytes: 16384,
        });
        set_snap_actlr(&mut bad_actlr.vcpus[0], 0xdead);
        assert!(vm2.restore_state(&bad_actlr).is_err());
        assert!(!vm2.tso_enabled());

        // 2. Restoring the mixed-TSO snapshot preserves per-vCPU ACTLR_EL1 while keeping
        // VM-wide tso_enabled == false.
        vm2.restore_state(&base_snap)
            .expect("restore mixed-TSO snapshot");
        assert!(
            !vm2.tso_enabled(),
            "dynamic per-vCPU EnTSO must not bleed into VM-wide PSCI_CPU_ON TSO policy"
        );
        let pl011_2 = Arc::new(Pl011::new(
            crate::pl011::ConsoleSink::stdout(),
            crate::irq::SpiMux::new(vm2.spi_backend()).line(1, 0),
        ));
        let pl031_2 = Arc::new(Pl031::new());
        let pci_bus_2 = Arc::new(PciBus::new());
        let mmio_2 = Arc::new(MmioBus::new(pl011_2, pl031_2, pci_bus_2, ecam));
        vm2.paused_flag.store(true, Ordering::Release);
        {
            let (mu, cv) = &*vm2.shared;
            let mut st = mu.lock().unwrap();
            st.paused = true;
            st.runtime_mmio = Some(mmio_2);
            st.runtime_mem = Some(Arc::clone(&mem));
            st.stage_epoch = st.stage_epoch.wrapping_add(1).max(1);
            st.stage = VcpuStage::Running;
            cv.notify_all();
            while st.parked < 2 {
                st = cv.wait(st).unwrap();
            }
            st.capture_now = unsafe { mach_absolute_time() };
            st.capture_epoch = st.capture_epoch.wrapping_add(1).max(1);
            st.captured = 0;
            st.vcpu_snaps.fill(None);
            cv.notify_all();
            while st.captured < 2 {
                st = cv.wait(st).unwrap();
            }
            let s0 = st.vcpu_snaps[0].take().unwrap().unwrap();
            let s1 = st.vcpu_snaps[1].take().unwrap().unwrap();
            let get_actlr = |s: &VcpuSnapshot| -> Option<u64> {
                s.regs
                    .iter()
                    .find(|r| r.id == actlr_id)
                    .map(|r| u64::from_le_bytes(r.data[..8].try_into().unwrap()))
            };
            assert_eq!(
                get_actlr(&s0),
                Some(HV_ACTLR_ENTSO),
                "vCPU 0 must retain its dynamic EnTSO=1 across snapshot restore"
            );
            assert_eq!(
                get_actlr(&s1),
                Some(0),
                "vCPU 1 must retain its EnTSO=0 across snapshot restore"
            );
        }
        drop(vm2);
    }

    #[test]
    fn hvf_vma2_pv_hvc_classification_and_gating() {
        assert!(is_apple_pv_hvc(0xc100_0000));
        assert!(is_apple_pv_hvc(0xc100_4740));
        assert!(is_apple_pv_hvc(0xc100_ffff));
        assert!(!is_apple_pv_hvc(PSCI_VERSION));
        assert!(!is_apple_pv_hvc(PSCI_CPU_ON64));
        assert!(!is_apple_pv_hvc(SMCCC_VERSION));
        assert!(!is_apple_pv_hvc(0xc101_0000));

        assert_eq!(apple_pv_hvc_result(true, 0xc100_4740), Some(PSCI_RET_SUCCESS));
        assert_eq!(apple_pv_hvc_result(false, 0xc100_4740), None);
        assert_eq!(apple_pv_hvc_result(true, PSCI_VERSION), None);
    }
}
