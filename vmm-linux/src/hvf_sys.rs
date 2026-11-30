#![cfg(all(target_os = "macos", target_arch = "aarch64"))]
#![allow(dead_code)]

use std::ffi::c_void;

pub type HvReturn = i32;
pub type HvIpa = u64;
pub type HvMemoryFlags = u64;
pub type HvVcpu = u64;
pub type HvVmConfig = *mut c_void;
pub type HvVcpuConfig = *mut c_void;
pub type HvGicConfig = *mut c_void;
pub type HvGicState = *mut c_void;

// Return codes from <arm64/hv/hv_kern_types.h>.
pub const HV_SUCCESS: HvReturn = 0;
pub const HV_ERROR: HvReturn = 0xfae9_4001u32 as i32;
pub const HV_BUSY: HvReturn = 0xfae9_4002u32 as i32;
pub const HV_BAD_ARGUMENT: HvReturn = 0xfae9_4003u32 as i32;
pub const HV_ILLEGAL_GUEST_STATE: HvReturn = 0xfae9_4004u32 as i32;
pub const HV_NO_RESOURCES: HvReturn = 0xfae9_4005u32 as i32;
pub const HV_NO_DEVICE: HvReturn = 0xfae9_4006u32 as i32;
pub const HV_DENIED: HvReturn = 0xfae9_4007u32 as i32;
pub const HV_EXISTS: HvReturn = 0xfae9_4008u32 as i32;
pub const HV_UNSUPPORTED: HvReturn = 0xfae9_400fu32 as i32;

// Memory flags from <arm64/hv/hv_kern_types.h>.
pub const HV_MEMORY_READ: HvMemoryFlags = 1 << 0;
pub const HV_MEMORY_WRITE: HvMemoryFlags = 1 << 1;
pub const HV_MEMORY_EXEC: HvMemoryFlags = 1 << 2;

// Exit reasons from <Hypervisor/hv_vcpu_types.h>.
pub const HV_EXIT_CANCELED: u32 = 0;
pub const HV_EXIT_EXCEPTION: u32 = 1;
pub const HV_EXIT_VTIMER: u32 = 2;
pub const HV_EXIT_UNKNOWN: u32 = 3;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct HvVcpuExitException {
    pub syndrome: u64,
    pub virtual_address: u64,
    pub physical_address: HvIpa,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct HvVcpuExit {
    pub reason: u32,
    pub exception: HvVcpuExitException,
}

const _: () = assert!(std::mem::size_of::<HvVcpuExit>() == 32);

// GPR / core register enum from <Hypervisor/hv_vcpu_types.h> (OS_ENUM(hv_reg, uint32_t, ...)).
pub const HV_REG_X0: u32 = 0;
pub const HV_REG_X30: u32 = 30;
pub const HV_REG_PC: u32 = 31;
pub const HV_REG_FPCR: u32 = 32;
pub const HV_REG_FPSR: u32 = 33;
pub const HV_REG_CPSR: u32 = 34;

// SIMD&FP Q0..Q31 enum from <Hypervisor/hv_vcpu_types.h>.
pub const HV_SIMD_Q0: u32 = 0;
pub const HV_SIMD_Q31: u32 = 31;

// System registers from <Hypervisor/hv_vcpu_types.h> (OS_ENUM(hv_sys_reg, uint16_t, ...)).
pub const HV_SYS_DBGBVR0: u16 = 0x8004;
pub const HV_SYS_DBGBCR0: u16 = 0x8005;
pub const HV_SYS_DBGWVR0: u16 = 0x8006;
pub const HV_SYS_DBGWCR0: u16 = 0x8007;
pub const HV_SYS_MDCCINT: u16 = 0x8010;
pub const HV_SYS_MDSCR: u16 = 0x8012;
pub const HV_SYS_MIDR: u16 = 0xc000;
pub const HV_SYS_MPIDR: u16 = 0xc005;
pub const HV_SYS_ID_PFR0: u16 = 0xc020;
pub const HV_SYS_ID_PFR1: u16 = 0xc021;
pub const HV_SYS_ID_DFR0: u16 = 0xc028;
pub const HV_SYS_ID_ISAR0: u16 = 0xc030;
pub const HV_SYS_ID_ISAR1: u16 = 0xc031;
pub const HV_SYS_ID_MMFR0: u16 = 0xc038;
pub const HV_SYS_ID_MMFR1: u16 = 0xc039;
pub const HV_SYS_ID_MMFR2: u16 = 0xc03a;
pub const HV_SYS_SCTLR: u16 = 0xc080;
pub const HV_SYS_ACTLR: u16 = 0xc081;
pub const HV_SYS_CPACR: u16 = 0xc082;
pub const HV_SYS_SMPRI: u16 = 0xc094;
pub const HV_SYS_SMCR: u16 = 0xc096;
pub const HV_SYS_TTBR0: u16 = 0xc100;
pub const HV_SYS_TTBR1: u16 = 0xc101;
pub const HV_SYS_TCR: u16 = 0xc102;
pub const HV_SYS_APIAKEYLO: u16 = 0xc108;
pub const HV_SYS_APIAKEYHI: u16 = 0xc109;
pub const HV_SYS_APIBKEYLO: u16 = 0xc10a;
pub const HV_SYS_APIBKEYHI: u16 = 0xc10b;
pub const HV_SYS_APDAKEYLO: u16 = 0xc110;
pub const HV_SYS_APDAKEYHI: u16 = 0xc111;
pub const HV_SYS_APDBKEYLO: u16 = 0xc112;
pub const HV_SYS_APDBKEYHI: u16 = 0xc113;
pub const HV_SYS_APGAKEYLO: u16 = 0xc118;
pub const HV_SYS_APGAKEYHI: u16 = 0xc119;
pub const HV_SYS_SPSR_EL1: u16 = 0xc200;
pub const HV_SYS_ELR_EL1: u16 = 0xc201;
pub const HV_SYS_SP_EL0: u16 = 0xc208;
pub const HV_SYS_AFSR0: u16 = 0xc288;
pub const HV_SYS_AFSR1: u16 = 0xc289;
pub const HV_SYS_ESR_EL1: u16 = 0xc290;
pub const HV_SYS_FAR_EL1: u16 = 0xc300;
pub const HV_SYS_PAR_EL1: u16 = 0xc3a0;
pub const HV_SYS_MAIR_EL1: u16 = 0xc510;
pub const HV_SYS_AMAIR_EL1: u16 = 0xc518;
pub const HV_SYS_VBAR_EL1: u16 = 0xc600;
pub const HV_SYS_CONTEXTIDR: u16 = 0xc681;
pub const HV_SYS_TPIDR_EL1: u16 = 0xc684;
pub const HV_SYS_SCXTNUM_EL1: u16 = 0xc687;
pub const HV_SYS_CNTKCTL: u16 = 0xc708;
pub const HV_SYS_CSSELR: u16 = 0xd000;
pub const HV_SYS_TPIDR_EL0: u16 = 0xde82;
pub const HV_SYS_TPIDRRO_EL0: u16 = 0xde83;
pub const HV_SYS_TPIDR2_EL0: u16 = 0xde85;
pub const HV_SYS_SCXTNUM_EL0: u16 = 0xde87;
pub const HV_SYS_CNTP_TVAL: u16 = 0xdf10;
pub const HV_SYS_CNTP_CTL: u16 = 0xdf11;
pub const HV_SYS_CNTP_CVAL: u16 = 0xdf12;
pub const HV_SYS_CNTV_CTL: u16 = 0xdf19;
pub const HV_SYS_CNTV_CVAL: u16 = 0xdf1a;
pub const HV_SYS_SP_EL1: u16 = 0xe208;

// GIC ICC registers from <Hypervisor/hv_gic_types.h> (OS_ENUM(hv_gic_icc_reg, uint16_t, ...)).
pub const HV_GIC_ICC_PMR: u16 = 0xc230;
pub const HV_GIC_ICC_BPR0: u16 = 0xc643;
pub const HV_GIC_ICC_AP0R0: u16 = 0xc644;
pub const HV_GIC_ICC_AP1R0: u16 = 0xc648;
pub const HV_GIC_ICC_RPR: u16 = 0xc65b;
pub const HV_GIC_ICC_BPR1: u16 = 0xc663;
pub const HV_GIC_ICC_CTLR: u16 = 0xc664;
pub const HV_GIC_ICC_SRE: u16 = 0xc665;
pub const HV_GIC_ICC_IGRPEN0: u16 = 0xc666;
pub const HV_GIC_ICC_IGRPEN1: u16 = 0xc667;

// GIC reserved interrupt IDs from <Hypervisor/hv_gic_types.h>.
pub const HV_GIC_INT_VTIMER: u16 = 27;
pub const HV_GIC_INT_PTIMER: u16 = 30;

// GIC distributor / redistributor register offsets for diagnostics and NISV fallback.
pub const HV_GICD_CTLR: u16 = 0x0000;
pub const HV_GICR_TYPER: u32 = 0x0008;

pub fn hv_err_name(rc: HvReturn) -> &'static str {
    match rc {
        HV_SUCCESS => "HV_SUCCESS",
        HV_ERROR => "HV_ERROR",
        HV_BUSY => "HV_BUSY",
        HV_BAD_ARGUMENT => "HV_BAD_ARGUMENT",
        HV_ILLEGAL_GUEST_STATE => "HV_ILLEGAL_GUEST_STATE",
        HV_NO_RESOURCES => "HV_NO_RESOURCES",
        HV_NO_DEVICE => "HV_NO_DEVICE",
        HV_DENIED => "HV_DENIED",
        HV_EXISTS => "HV_EXISTS",
        HV_UNSUPPORTED => "HV_UNSUPPORTED",
        _ => "HV_UNKNOWN",
    }
}

pub fn hv_check(rc: HvReturn, op: &str) -> Result<(), String> {
    if rc == HV_SUCCESS {
        Ok(())
    } else {
        Err(format!("{op} failed: {} ({:#010x})", hv_err_name(rc), rc as u32))
    }
}

extern "C" {
    pub fn os_release(obj: *mut c_void);
    pub fn mach_absolute_time() -> u64;
}

#[link(name = "Hypervisor", kind = "framework")]
extern "C" {
    // VM configuration & lifecycle
    pub fn hv_vm_config_create() -> HvVmConfig;
    pub fn hv_vm_config_get_max_ipa_size(ipa_bit_length: *mut u32) -> HvReturn;
    pub fn hv_vm_config_get_default_ipa_size(ipa_bit_length: *mut u32) -> HvReturn;
    pub fn hv_vm_config_set_ipa_size(config: HvVmConfig, ipa_bit_length: u32) -> HvReturn;
    pub fn hv_vm_config_get_ipa_size(config: HvVmConfig, ipa_bit_length: *mut u32) -> HvReturn;

    pub fn hv_vm_get_max_vcpu_count(max_vcpu_count: *mut u32) -> HvReturn;
    pub fn hv_vm_create(config: HvVmConfig) -> HvReturn;
    pub fn hv_vm_destroy() -> HvReturn;
    pub fn hv_vm_map(addr: *mut c_void, ipa: HvIpa, size: usize, flags: HvMemoryFlags) -> HvReturn;
    pub fn hv_vm_unmap(ipa: HvIpa, size: usize) -> HvReturn;
    pub fn hv_vm_protect(ipa: HvIpa, size: usize, flags: HvMemoryFlags) -> HvReturn;

    // vCPU configuration & execution
    pub fn hv_vcpu_config_create() -> HvVcpuConfig;
    pub fn hv_vcpu_create(
        vcpu: *mut HvVcpu,
        exit: *mut *const HvVcpuExit,
        config: HvVcpuConfig,
    ) -> HvReturn;
    pub fn hv_vcpu_destroy(vcpu: HvVcpu) -> HvReturn;
    pub fn hv_vcpu_run(vcpu: HvVcpu) -> HvReturn;
    pub fn hv_vcpus_exit(vcpus: *const HvVcpu, vcpu_count: u32) -> HvReturn;

    pub fn hv_vcpu_get_reg(vcpu: HvVcpu, reg: u32, value: *mut u64) -> HvReturn;
    pub fn hv_vcpu_set_reg(vcpu: HvVcpu, reg: u32, value: u64) -> HvReturn;
    #[link_name = "hv_vcpu_get_simd_fp_reg"]
    fn hv_vcpu_get_simd_fp_reg_raw(vcpu: HvVcpu, reg: u32, value: *mut u8) -> HvReturn;
    #[link_name = "hv_vcpu_set_simd_fp_reg"]
    fn hv_vcpu_set_simd_fp_reg_raw();
    pub fn hv_vcpu_get_sys_reg(vcpu: HvVcpu, reg: u16, value: *mut u64) -> HvReturn;
    pub fn hv_vcpu_set_sys_reg(vcpu: HvVcpu, reg: u16, value: u64) -> HvReturn;

    pub fn hv_vcpu_get_vtimer_mask(vcpu: HvVcpu, masked: *mut bool) -> HvReturn;
    pub fn hv_vcpu_set_vtimer_mask(vcpu: HvVcpu, masked: bool) -> HvReturn;
    pub fn hv_vcpu_get_vtimer_offset(vcpu: HvVcpu, offset: *mut u64) -> HvReturn;
    pub fn hv_vcpu_set_vtimer_offset(vcpu: HvVcpu, offset: u64) -> HvReturn;

    // Hardware GICv3 (macOS 15+)
    pub fn hv_gic_get_distributor_size(size: *mut usize) -> HvReturn;
    pub fn hv_gic_get_distributor_base_alignment(align: *mut usize) -> HvReturn;
    pub fn hv_gic_get_redistributor_region_size(size: *mut usize) -> HvReturn;
    pub fn hv_gic_get_redistributor_size(size: *mut usize) -> HvReturn;
    pub fn hv_gic_get_redistributor_base_alignment(align: *mut usize) -> HvReturn;
    pub fn hv_gic_get_spi_interrupt_range(base: *mut u32, count: *mut u32) -> HvReturn;
    pub fn hv_gic_get_intid(interrupt: u16, intid: *mut u32) -> HvReturn;

    pub fn hv_gic_config_create() -> HvGicConfig;
    pub fn hv_gic_config_set_distributor_base(config: HvGicConfig, base: HvIpa) -> HvReturn;
    pub fn hv_gic_config_set_redistributor_base(config: HvGicConfig, base: HvIpa) -> HvReturn;
    pub fn hv_gic_create(config: HvGicConfig) -> HvReturn;
    pub fn hv_gic_set_spi(intid: u32, level: bool) -> HvReturn;
    pub fn hv_gic_get_redistributor_base(vcpu: HvVcpu, base: *mut HvIpa) -> HvReturn;
    pub fn hv_gic_get_distributor_reg(reg: u16, value: *mut u64) -> HvReturn;
    pub fn hv_gic_set_distributor_reg(reg: u16, value: u64) -> HvReturn;
    pub fn hv_gic_get_redistributor_reg(vcpu: HvVcpu, reg: u32, value: *mut u64) -> HvReturn;
    pub fn hv_gic_set_redistributor_reg(vcpu: HvVcpu, reg: u32, value: u64) -> HvReturn;
    pub fn hv_gic_get_icc_reg(vcpu: HvVcpu, reg: u16, value: *mut u64) -> HvReturn;
    pub fn hv_gic_set_icc_reg(vcpu: HvVcpu, reg: u16, value: u64) -> HvReturn;
    pub fn hv_gic_set_state(data: *const c_void, size: usize) -> HvReturn;

    pub fn hv_gic_state_create() -> HvGicState;
    pub fn hv_gic_state_get_size(state: HvGicState, size: *mut usize) -> HvReturn;
    pub fn hv_gic_state_get_data(state: HvGicState, data: *mut c_void) -> HvReturn;
}

#[repr(C, align(16))]
struct Aligned16([u8; 16]);

/// Reads a 128-bit SIMD&FP register `Q0..Q31` into a 16-byte buffer.
#[inline]
pub unsafe fn hv_vcpu_get_simd_fp_reg(vcpu: HvVcpu, reg: u32, out: &mut [u8; 16]) -> HvReturn {
    let mut aligned = Aligned16([0u8; 16]);
    let rc = hv_vcpu_get_simd_fp_reg_raw(vcpu, reg, aligned.0.as_mut_ptr());
    if rc == HV_SUCCESS {
        *out = aligned.0;
    }
    rc
}

/// Writes a 128-bit SIMD&FP register `Q0..Q31` using the exact AAPCS64 vector ABI
/// (`x0 = vcpu`, `w1 = reg`, `q0 = value` -> `w0 = hv_return_t`).
#[inline]
pub unsafe fn hv_vcpu_set_simd_fp_reg(vcpu: HvVcpu, reg: u32, bytes: &[u8; 16]) -> HvReturn {
    let aligned = Aligned16(*bytes);
    let func = hv_vcpu_set_simd_fp_reg_raw as *const () as usize;
    let rc: u64;
    std::arch::asm!(
        "ldr q0, [x2]",
        "blr x3",
        inout("x0") vcpu => rc,
        in("w1") reg,
        in("x2") aligned.0.as_ptr(),
        in("x3") func,
        clobber_abi("C"),
    );
    rc as u32 as HvReturn
}
