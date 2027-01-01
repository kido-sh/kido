//! Dynamic multi-build Apple `vma2` kernelcache resolver with upfront validation.
//!
//! Resolves `FairPlayIOKit` dead-region cave bounds (timebase trampolines and
//! EL1 ISA-compat shim), compatibility patch sites, full-OS service sites,
//! FIPS HMAC sites, virtual timebase anchors, and non-PAuth hook addresses
//! directly from any unpacked `MH_FILESET` kernelcache using `LC_FILESET_ENTRY`
//! segment bounds, `LC_SYMTAB` symbols, and bounded masked AArch64 pattern scans.
//!
//! Fails closed before mutating a single byte if any required symbol, cave
//! bound, or instruction signature is missing or ambiguous.

use crate::vma2::macho::{
    find_fileset_segment, find_text_exec_file_range, parse_macho_kernelcache, parse_macho_uuid,
    resolve_fileset_symbols,
};

pub const INSN_MOV_X0_0: u32 = 0xd280_0000;
pub const INSN_MOV_W0_0: u32 = 0x5280_0000;
pub const INSN_MOV_W0_2: u32 = 0x5280_0040;
pub const INSN_NOP: u32 = 0xd503_201f;
pub const INSN_RET: u32 = 0xd65f_03c0;
pub const INSN_BTI_C: u32 = 0xd503_245f;
pub const INSN_PACIBSP: u32 = 0xd503_237f;
pub const INSN_MOV_W8_1: u32 = 0x5280_0028;
pub const INSN_STRB_W8_X9_90: u32 = 0x3902_4128;
pub const INSN_ORR_W8_W8_PFM64: u32 = 0x3213_0108;

const INSN_MRS_IMPDEF_8_3: u32 = 0xd53e_f860;
const INSN_MRS_IMPDEF_2_5: u32 = 0xd53e_f2a0;
const INSN_MSR_IMPDEF_8_3: u32 = 0xd51e_f860;
const INSN_MSR_IMPDEF_2_5: u32 = 0xd51e_f2a0;

pub const TIMEBASE_CAVE_BUDGET: usize = 0x0001_0000;
pub const ISA_COMPAT_SHIM_BUDGET: usize = 0x4000;

/// Verified pre-patch / post-patch instruction tuple at a resolved kernelcache VA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPatchSite {
    pub label: &'static str,
    pub va: u64,
    pub expect: Vec<u32>,
    pub replace: Vec<u32>,
}

/// Disjoint `FairPlayIOKit` dead-region caves reserved for runtime payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Vma2CaveLayout {
    pub fairplay_start_va: u64,
    pub timebase_cave_va: u64,
    pub timebase_cave_max: usize,
    pub isa_compat_shim_va: u64,
    pub isa_compat_shim_size: usize,
}

/// Non-PAuth ARMv8.2-A / GICv2 / cache-coherency hook virtual addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Vma2IsaCompatAddrs {
    pub sleh_sync_ec0_hook_va: u64,
    pub el0_sync_vector_va: u64,
    pub cs_validate_page_va: u64,
    pub pe_fiq_init_va: u64,
    pub sleh_irq_va: u64,
    pub fiq_ack_va: u64,
    pub fiq_finish_va: u64,
    pub gicv2_deferred_ipi_va: u64,
    pub gicv2_cancel_deferred_ipi_va: u64,
    pub cleanpoc_internal_va: u64,
    pub cleanpoc_nobarrier_va: u64,
    pub wimg_to_pte_va: u64,
    pub pmap_set_cache_attr_va: u64,
    pub pmap_batch_cache_attr_va: u64,
    pub bzero_phys_post_a_va: u64,
    pub bzero_phys_post_b_va: u64,
    pub tlb_region_full_va: u64,
    pub tlb_region_pages_va: u64,
    pub low_reset_vector_va: u64,
}

/// Dynamically resolved kernelcache profile (zero build-hardcoded VAs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vma2ResolvedProfile {
    pub uuid: Option<[u8; 16]>,
    pub virt_base: u64,
    pub caves: Vma2CaveLayout,
    pub commpage_user_timebase_va: u64,
    pub isa_compat: Option<Vma2IsaCompatAddrs>,
    pub kvm_compat_sites: Vec<VerifiedPatchSite>,
    pub full_os_service_sites: Vec<VerifiedPatchSite>,
    pub fips_hmac_sites: Vec<VerifiedPatchSite>,
}

/// Subset of patches selected for a given boot invocation.
#[derive(Debug, Clone, Copy)]
pub struct Vma2PatchPlan {
    pub apply_kvm_patches: bool,
    pub full_os_patches: bool,
    pub isa_compat: bool,
    pub need_timebase_patch: bool,
}

impl Vma2PatchPlan {
    pub fn any_patch(&self) -> bool {
        self.apply_kvm_patches || self.isa_compat || self.need_timebase_patch
    }
}

/// Leaf 16-byte block involution replacement for `AppleVPKeyStore::_hw_crypt`.
const HW_CRYPT_REPLACE: [u32; 30] = [
    INSN_BTI_C,
    0x7200_0c9f,
    0x5400_0341,
    0x7100_001f,
    0x9a83_1045,
    0x9a82_1066,
    0xd288_2648,
    0xf2aa_c9a8,
    0xf2cc_8de8,
    0xf2ed_6d28,
    0xd288_28a9,
    0xf2a6_6629,
    0xf2c8_4629,
    0xf2e6_46c9,
    0xb400_0081,
    0xa940_2c2a,
    0xca0a_0108,
    0xca0b_0129,
    0x2a04_03e7,
    0x3400_00e7,
    0xa8c1_2caa,
    0xca08_014a,
    0xca09_016b,
    0xa881_2cca,
    0x7100_40e7,
    0x54ff_ff61,
    0x5280_0020,
    INSN_RET,
    INSN_MOV_W0_0,
    INSN_RET,
];

/// Expected masked 30-word prologue of `AppleVPKeyStore::_hw_crypt`
/// (masking the `ADRP + LDR` `__stack_chk_guard` pair at words 8..9).
const HW_CRYPT_PROLOGUE_MASKED: [(u32, u32); 30] = [
    (INSN_BTI_C, 0xffff_ffff),
    (INSN_PACIBSP, 0xffff_ffff),
    (0xd102_c3ff, 0xffff_ffff),
    (0xa907_5ff8, 0xffff_ffff),
    (0xa908_57f6, 0xffff_ffff),
    (0xa909_4ff4, 0xffff_ffff),
    (0xa90a_7bfd, 0xffff_ffff),
    (0x9102_83fd, 0xffff_ffff),
    (0x9000_0008, 0x9f00_001f), // adrp x8, __stack_chk_guard@PAGE
    (0xf940_0108, 0xffc0_03ff), // ldr x8, [x8, #imm]
    (0xf940_0108, 0xffff_ffff),
    (0xf81c_83a8, 0xffff_ffff),
    (0xa905_7fff, 0xffff_ffff),
    (0x7200_0c98, 0xffff_ffff),
    (0x5400_0a81, 0xffff_ffff),
    (0xaa00_03f4, 0xffff_ffff),
    (0xb400_0061, 0xffff_ffff),
    (0x3dc0_0020, 0xffff_ffff),
    (0x3d80_17e0, 0xffff_ffff),
    (0xf804_83ff, 0xffff_ffff),
    (0x6f00_e400, 0xffff_ffff),
    (0x3c83_83e0, 0xffff_ffff),
    (0x3c82_83e0, 0xffff_ffff),
    (0x5280_2008, 0xffff_ffff),
    (0xb900_27e8, 0xffff_ffff),
    (0x5280_fa08, 0xffff_ffff),
    (0xb900_4be8, 0xffff_ffff),
    (0x7100_029f, 0xffff_ffff),
    (0x9a83_1040, 0xffff_ffff),
    (0x2a04_03f6, 0xffff_ffff),
];

// Masked 9-instruction AArch64 patterns (anchor at index 3, window [-3..+6)) for
// the 17 non-PAuth / GICv2 / cache-coherency / reset sites that are not
// directly named in LC_SYMTAB.
const PAT_SLEH_SYNC_EC0_HOOK: [(u32, u32); 9] = [
    (0x3500_0008, 0x7f00_001f),
    (0x531a_7e88, 0xffff_ffff),
    (0x3500_0008, 0x7f00_001f),
    (0x9000_0008, 0x9f00_001f),
    (0xf940_0108, 0xffc0_03ff),
    (0x3400_0008, 0x7f00_001f),
    (0x5280_0040, 0xffff_ffff),
    (0xaa13_03e1, 0xffff_ffff),
    (0x5280_0002, 0xffff_ffff),
];
const PAT_CS_VALIDATE_PAGE: [(u32, u32); 9] = [
    (0x9400_0000, 0xfc00_0000),
    (0x9000_0008, 0x9f00_001f),
    (0xb940_0108, 0xffc0_03ff),
    (0x3400_0000, 0x7f00_001f),
    (0x3400_0008, 0x7f00_001f),
    (0xb940_03e8, 0xffc0_03ff),
    (0xb940_03e9, 0xffc0_03ff),
    (0xb940_03ea, 0xffc0_03ff),
    (0xb940_03eb, 0xffc0_03ff),
];
const PAT_PE_FIQ_INIT: [(u32, u32); 9] = [
    (0xf900_02c0, 0xffc0_03ff),
    (0x3400_0000, 0x7f00_001f),
    (0xf900_02f3, 0xffc0_03ff),
    (0xd538_00a8, 0xffff_ffff),
    (0x1200_3d00, 0xffff_ffff),
    (0xf940_02e8, 0xffc0_03ff),
    (0x3400_0008, 0x7f00_001f),
    (0xd280_0009, 0xffff_ffff),
    (0xf940_02ca, 0xffc0_03ff),
];
const PAT_SLEH_IRQ: [(u32, u32); 9] = [
    (0x9100_03fd, 0xffc0_03ff),
    (0x5280_0061, 0xffff_ffff),
    (0x9400_0000, 0xfc00_0000),
    (0x9000_0008, 0x9f00_001f),
    (0xf940_0100, 0xffc0_03ff),
    (0xf940_0010, 0xffc0_03ff),
    (0xaa00_03f1, 0xffff_ffff),
    (0xf2f9_b431, 0xffff_ffff),
    (0xdac1_1a30, 0xffff_ffff),
];
const PAT_FIQ_ACK: [(u32, u32); 9] = [
    (0x5301_7d08, 0xffff_ffff),
    (0x121f_0101, 0xffff_ffff),
    (0x9400_0000, 0xfc00_0000),
    (0xd538_c814, 0xffff_ffff),
    (0xd538_d093, 0xffff_ffff),
    (0xf940_0268, 0xffc0_03ff),
    (0x1280_0009, 0xffff_ffff),
    (0xb900_0109, 0xffc0_03ff),
    (0x9400_0000, 0xfc00_0000),
];
const PAT_FIQ_FINISH: [(u32, u32); 9] = [
    (0x9400_0000, 0xfc00_0000),
    (0xf10f_fe9f, 0xffff_ffff),
    (0x5400_0000, 0xff00_001f),
    (0xd518_c834, 0xffff_ffff),
    (0xd503_3fdf, 0xffff_ffff),
    (0x9000_0008, 0x9f00_001f),
    (0xb940_0108, 0xffc0_03ff),
    (0x3500_0008, 0x7f00_001f),
    (0x9000_0008, 0x9f00_001f),
];
const PAT_GICV2_DEFERRED_IPI: [(u32, u32); 9] = [
    (0x9100_03fd, 0xffc0_03ff),
    (0x7100_203f, 0xffff_ffff),
    (0x5400_0002, 0xff00_001f),
    (0x3500_0002, 0x7f00_001f),
    (0x52a0_0028, 0xffff_ffff),
    (0x1ac1_2108, 0xffff_ffff),
    (0x5290_0029, 0xffff_ffff),
    (0x2a09_0108, 0xffff_ffff),
    (0xf940_0009, 0xffc0_03ff),
];
const PAT_CLEANPOC_INTERNAL: [(u32, u32); 9] = [
    (0xd65f_03c0, 0xffff_ffff),
    (0xd503_3f9f, 0xffff_ffff),
    (0xd65f_03c0, 0xffff_ffff),
    (0xd503_3f9f, 0xffff_ffff),
    (0xd280_0fe9, 0xffff_ffff),
    (0x8a09_0002, 0xffff_ffff),
    (0x8a29_0000, 0xffff_ffff),
    (0x8b02_0021, 0xffff_ffff),
    (0xd100_0421, 0xffff_ffff),
];
const PAT_CLEANPOC_NOBARRIER: [(u32, u32); 9] = [
    (0x9400_0000, 0xfc00_0000),
    (0x1400_0000, 0xfc00_0000),
    (0x1400_0000, 0xfc00_0000),
    (0xd280_0fe9, 0xffff_ffff),
    (0x8a09_0002, 0xffff_ffff),
    (0x8a29_0000, 0xffff_ffff),
    (0x8b02_0021, 0xffff_ffff),
    (0xd100_0421, 0xffff_ffff),
    (0xd347_fc21, 0xffff_ffff),
];
const PAT_WIMG_TO_PTE: [(u32, u32); 9] = [
    (0x5280_0003, 0xffff_ffff),
    (0x9400_0000, 0xfc00_0000),
    (0x1400_0000, 0xfc00_0000),
    (0xaa00_03e8, 0xffff_ffff),
    (0xd280_0380, 0xffff_ffff),
    (0xf2e0_0c00, 0xffff_ffff),
    (0x1200_1d08, 0xffff_ffff),
    (0x7100_551f, 0xffff_ffff),
    (0x5400_000c, 0xff00_001f),
];
const PAT_PMAP_SET_CACHE_ATTR: [(u32, u32); 9] = [
    (0x7a40_1900, 0xffff_ffff),
    (0x5400_0000, 0xff00_001f),
    (0xd503_3f9f, 0xffff_ffff),
    (0x7100_5b3f, 0xffff_ffff),
    (0x5400_0001, 0xff00_001f),
    (0x7100_5adf, 0xffff_ffff),
    (0x5400_0000, 0xff00_001f),
    (0xaa13_03e0, 0xffff_ffff),
    (0x9400_0000, 0xfc00_0000),
];
const PAT_PMAP_BATCH_CACHE_ATTR: [(u32, u32); 9] = [
    (0xf940_03e8, 0xffc0_03ff),
    (0x2a00_0108, 0xffff_ffff),
    (0xf900_03e8, 0xffc0_03ff),
    (0x7100_5aff, 0xffff_ffff),
    (0x7a56_0b24, 0xffff_ffff),
    (0x1a9f_07e8, 0xffff_ffff),
    (0xaa16_03f9, 0xffff_ffff),
    (0x2a19_0119, 0xffff_ffff),
    (0xf940_0368, 0xffc0_03ff),
];
const PAT_BZERO_PHYS_POST_A: [(u32, u32); 9] = [
    (0x1400_0000, 0xfc00_0000),
    (0xaa02_03e1, 0xffff_ffff),
    (0x9400_0000, 0xfc00_0000),
    (0x3400_0019, 0x7f00_001f),
    (0xaa15_03e0, 0xffff_ffff),
    (0x9400_0000, 0xfc00_0000),
    (0xd538_d088, 0xffff_ffff),
    (0xb940_0109, 0xffc0_03ff),
    (0x3400_0009, 0x7f00_001f),
];
const PAT_BZERO_PHYS_POST_B: [(u32, u32); 9] = [
    (0x1400_0000, 0xfc00_0000),
    (0x5280_0001, 0xffff_ffff),
    (0x9400_0000, 0xfc00_0000),
    (0x3400_0019, 0x7f00_001f),
    (0x1400_0000, 0xfc00_0000),
    (0xa948_7bfd, 0xffff_ffff),
    (0xa947_4ff4, 0xffff_ffff),
    (0xa946_57f6, 0xffff_ffff),
    (0xa945_5ff8, 0xffff_ffff),
];
const PAT_TLB_REGION_FULL: [(u32, u32); 9] = [
    (0xf940_0129, 0xffc0_03ff),
    (0x9ac9_242a, 0xffff_ffff),
    (0x7940_0048, 0xffc0_03ff),
    (0xf148_015f, 0xffff_ffff),
    (0x5400_0009, 0xff00_001f),
    (0x3400_0008, 0x7f00_001f),
    (0x3940_0049, 0xffc0_03ff),
    (0x7100_0d3f, 0xffff_ffff),
    (0x5400_0001, 0xff00_001f),
];
const PAT_TLB_REGION_PAGES: [(u32, u32); 9] = [
    (0xd508_831f, 0xffff_ffff),
    (0xd65f_03c0, 0xffff_ffff),
    (0xf100_095f, 0xffff_ffff),
    (0x5400_0003, 0xff00_001f),
    (0x5100_054a, 0xffff_ffff),
    (0x5ac0_114b, 0xffff_ffff),
    (0x5280_03cc, 0xffff_ffff),
    (0x4b0b_018c, 0xffff_ffff),
    (0x5299_99ad, 0xffff_ffff),
];
const PAT_LOW_RESET_VECTOR: [(u32, u32); 9] = [
    (0x0000_0000, 0x0000_0000),
    (0x0000_0000, 0x0000_0000),
    (0x0000_0000, 0x0000_0000),
    (0xd510_109f, 0xffff_ffff), // msr oslar_el1, xzr (LowResetVectorBase)
    (0xd503_4fdf, 0xffff_ffff), // msr daifset, #15
    (0x9000_0013, 0x9f00_001f), // adrp x19, ...
    (0x9100_0273, 0xffc0_03ff), // add x19, x19, #imm
    (0xd538_00af, 0xffff_ffff), // mrs x15, mpidr_el1
    (0x9240_1de0, 0xffff_ffff), // and x0, x15, #0xff
];

#[inline]
fn align_up_u64(val: u64, align: u64) -> Result<u64, String> {
    val.checked_add(align - 1)
        .map(|v| v & !(align - 1))
        .ok_or_else(|| format!("alignment overflow for {val:#x}"))
}

#[inline]
fn align_down_u64(val: u64, align: u64) -> u64 {
    val & !(align - 1)
}

#[inline]
fn read_u32_at(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn va_to_checked_offset(
    kc_len: usize,
    kc_virt_base: u64,
    va: u64,
    byte_len: usize,
    label: &str,
) -> Result<usize, String> {
    let rel = va.checked_sub(kc_virt_base).ok_or_else(|| {
        format!("{label}: VA {va:#x} below kernelcache base {kc_virt_base:#x}")
    })?;
    let fo = usize::try_from(rel)
        .map_err(|_| format!("{label}: offset {rel:#x} overflows usize"))?;
    if (fo & 3) != 0 {
        return Err(format!("{label}: unaligned VA {va:#x}"));
    }
    if fo.checked_add(byte_len).is_none_or(|end| end > kc_len) {
        return Err(format!(
            "{label}: range {va:#x}+{byte_len:#x} exceeds kernelcache ({kc_len:#x} bytes)"
        ));
    }
    Ok(fo)
}

fn read_words_va(
    kc: &[u8],
    kc_virt_base: u64,
    va: u64,
    count: usize,
    label: &str,
) -> Result<Vec<u32>, String> {
    let fo = va_to_checked_offset(kc.len(), kc_virt_base, va, count * 4, label)?;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        out.push(read_u32_at(kc, fo + i * 4));
    }
    Ok(out)
}

fn decode_b_or_bl_target(pc_va: u64, insn: u32, expect_bl: bool) -> Option<u64> {
    let expected_top = if expect_bl { 0x9400_0000 } else { 0x1400_0000 };
    if (insn & 0xfc00_0000) != expected_top {
        return None;
    }
    let mut imm26 = (insn & 0x03ff_ffff) as i64;
    if (imm26 & (1 << 25)) != 0 {
        imm26 -= 1 << 26;
    }
    let target = (pc_va as i128) + ((imm26 as i128) << 2);
    u64::try_from(target).ok()
}

fn encode_b(from_va: u64, to_va: u64) -> Result<u32, String> {
    if ((from_va | to_va) & 3) != 0 {
        return Err(format!("unaligned branch {from_va:#x} -> {to_va:#x}"));
    }
    let delta = (to_va as i128) - (from_va as i128);
    if !(-(1i128 << 27)..(1i128 << 27)).contains(&delta) {
        return Err(format!(
            "branch {from_va:#x} -> {to_va:#x} out of +-128 MiB range"
        ));
    }
    Ok(0x1400_0000 | (((delta >> 2) as u32) & 0x03ff_ffff))
}

fn scan_window_masked(
    kc: &[u8],
    kc_virt_base: u64,
    start_va: u64,
    window_bytes: usize,
    pattern: &[(u32, u32)],
    anchor_idx: usize,
    label: &str,
) -> Result<u64, String> {
    if pattern.is_empty() || anchor_idx >= pattern.len() {
        return Err(format!("{label}: invalid pattern length"));
    }
    let start_fo = va_to_checked_offset(kc.len(), kc_virt_base, start_va, window_bytes, label)?;
    let nwords = window_bytes / 4;
    if nwords < pattern.len() {
        return Err(format!("{label}: search window smaller than pattern"));
    }
    let mut hits = Vec::new();
    for i in 0..=(nwords - pattern.len()) {
        let base_fo = start_fo + i * 4;
        let mut matched = true;
        for (k, &(val, mask)) in pattern.iter().enumerate() {
            if (read_u32_at(kc, base_fo + k * 4) & mask) != val {
                matched = false;
                break;
            }
        }
        if matched {
            hits.push(start_va + ((i + anchor_idx) as u64) * 4);
        }
    }
    match hits.as_slice() {
        [only] => Ok(*only),
        [] => Err(format!(
            "vma2 resolver: pattern '{label}' not found in {start_va:#x}..{:#x}",
            start_va + window_bytes as u64
        )),
        many => Err(format!(
            "vma2 resolver: pattern '{label}' ambiguous ({} hits in {start_va:#x}..{:#x})",
            many.len(),
            start_va + window_bytes as u64
        )),
    }
}

fn scan_unique_bl_in_window(
    kc: &[u8],
    kc_virt_base: u64,
    start_va: u64,
    window_bytes: usize,
    target_va: u64,
    label: &str,
) -> Result<(u64, u32), String> {
    let start_fo = va_to_checked_offset(kc.len(), kc_virt_base, start_va, window_bytes, label)?;
    let nwords = window_bytes / 4;
    let mut hits = Vec::new();
    for i in 0..nwords {
        let va = start_va + (i as u64) * 4;
        let w = read_u32_at(kc, start_fo + i * 4);
        if decode_b_or_bl_target(va, w, true) == Some(target_va) {
            hits.push((va, w));
        }
    }
    match hits.as_slice() {
        [only] => Ok(*only),
        [] => Err(format!(
            "vma2 resolver: '{label}' BL to {target_va:#x} not found in {start_va:#x}..{:#x}",
            start_va + window_bytes as u64
        )),
        many => Err(format!(
            "vma2 resolver: '{label}' BL to {target_va:#x} ambiguous ({} hits)",
            many.len()
        )),
    }
}

fn verify_site_words(
    kc: &[u8],
    kc_virt_base: u64,
    site: &VerifiedPatchSite,
    tag: &str,
) -> Result<(), String> {
    if site.expect.len() != site.replace.len() {
        return Err(format!(
            "vma2 profile {tag} site '{}' expect/replace length mismatch",
            site.label
        ));
    }
    let fo = va_to_checked_offset(
        kc.len(),
        kc_virt_base,
        site.va,
        site.expect.len() * 4,
        site.label,
    )?;
    for (i, &exp) in site.expect.iter().enumerate() {
        let off = fo + i * 4;
        let got = read_u32_at(kc, off);
        if got != exp {
            return Err(format!(
                "vma2 profile {tag} pre-mutation check failed at '{}' ({:#x}): expected {exp:#010x}, found {got:#010x}",
                site.label,
                site.va + (i as u64) * 4
            ));
        }
    }
    Ok(())
}

fn ranges_overlap(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    match (a_start.checked_add(a_len), b_start.checked_add(b_len)) {
        (Some(a_end), Some(b_end)) => a_start < b_end && b_start < a_end,
        _ => true,
    }
}

/// Derives the disjoint `FairPlayIOKit` dead-region caves directly from its
/// `LC_FILESET_ENTRY` `__TEXT_EXEC` segment bounds.
fn derive_fairplay_caves(kc: &[u8], fairplay_start_va: u64) -> Result<Vma2CaveLayout, String> {
    let fp_te = find_fileset_segment(kc, "com.apple.driver.FairPlayIOKit", "__TEXT_EXEC")
        .ok_or_else(|| "vma2 resolver: FairPlayIOKit missing __TEXT_EXEC segment".to_string())?;

    let fp_te_end = fp_te
        .vmaddr
        .checked_add(fp_te.vmsize)
        .ok_or_else(|| "vma2 resolver: FairPlayIOKit __TEXT_EXEC end overflow".to_string())?;

    if fairplay_start_va < fp_te.vmaddr || fairplay_start_va + 16 > fp_te_end {
        return Err(format!(
            "vma2 resolver: FairPlayIOKit::start ({fairplay_start_va:#x}) outside __TEXT_EXEC ({:#x}..{fp_te_end:#x})",
            fp_te.vmaddr
        ));
    }

    let timebase_cave_va = align_up_u64(fairplay_start_va + 0x4000, 0x1_0000)?;
    let shim_raw = fp_te_end
        .checked_sub(0x7_7000)
        .ok_or_else(|| "vma2 resolver: FairPlayIOKit __TEXT_EXEC too small for caves".to_string())?;
    let isa_compat_shim_va = align_down_u64(shim_raw, 0x4000);

    if timebase_cave_va + (TIMEBASE_CAVE_BUDGET as u64) > isa_compat_shim_va {
        return Err(format!(
            "vma2 resolver: FairPlayIOKit __TEXT_EXEC too tight ({timebase_cave_va:#x}+{TIMEBASE_CAVE_BUDGET:#x} > {isa_compat_shim_va:#x})"
        ));
    }
    if isa_compat_shim_va < fp_te.vmaddr
        || isa_compat_shim_va + (ISA_COMPAT_SHIM_BUDGET as u64) > fp_te_end
    {
        return Err(format!(
            "vma2 resolver: EL1 shim cave {isa_compat_shim_va:#x}+{ISA_COMPAT_SHIM_BUDGET:#x} outside FairPlayIOKit __TEXT_EXEC ({:#x}..{fp_te_end:#x})",
            fp_te.vmaddr
        ));
    }

    Ok(Vma2CaveLayout {
        fairplay_start_va,
        timebase_cave_va,
        timebase_cave_max: TIMEBASE_CAVE_BUDGET,
        isa_compat_shim_va,
        isa_compat_shim_size: ISA_COMPAT_SHIM_BUDGET,
    })
}

fn resolve_isa_compat_addrs(
    kc: &[u8],
    kc_virt_base: u64,
    exec_start: usize,
    exec_end: usize,
    impdef_first_va: u64,
    cancel_deferred_ipi_sym: u64,
) -> Result<Vma2IsaCompatAddrs, String> {
    let patterns: [(&str, &[(u32, u32); 9]); 17] = [
        ("isa_compat_sleh_sync_ec0_hook", &PAT_SLEH_SYNC_EC0_HOOK),
        ("isa_compat_cs_validate_page", &PAT_CS_VALIDATE_PAGE),
        ("isa_compat_pe_fiq_init", &PAT_PE_FIQ_INIT),
        ("isa_compat_sleh_irq", &PAT_SLEH_IRQ),
        ("isa_compat_fiq_ack", &PAT_FIQ_ACK),
        ("isa_compat_fiq_finish", &PAT_FIQ_FINISH),
        ("isa_compat_gicv2_deferred_ipi", &PAT_GICV2_DEFERRED_IPI),
        ("isa_compat_cleanpoc_internal", &PAT_CLEANPOC_INTERNAL),
        ("isa_compat_cleanpoc_nobarrier", &PAT_CLEANPOC_NOBARRIER),
        ("isa_compat_wimg_to_pte", &PAT_WIMG_TO_PTE),
        ("isa_compat_pmap_set_cache_attr", &PAT_PMAP_SET_CACHE_ATTR),
        ("isa_compat_pmap_batch_cache_attr", &PAT_PMAP_BATCH_CACHE_ATTR),
        ("isa_compat_bzero_phys_post_a", &PAT_BZERO_PHYS_POST_A),
        ("isa_compat_bzero_phys_post_b", &PAT_BZERO_PHYS_POST_B),
        ("isa_compat_tlb_region_full", &PAT_TLB_REGION_FULL),
        ("isa_compat_tlb_region_pages", &PAT_TLB_REGION_PAGES),
        ("isa_compat_low_reset_vector", &PAT_LOW_RESET_VECTOR),
    ];

    let mut found: [Vec<u64>; 17] = Default::default();
    let scan_start = (exec_start + 3) & !3;
    let scan_end = exec_end & !3;
    let nwords = (scan_end.saturating_sub(scan_start)) / 4;
    if nwords < 9 {
        return Err("vma2 resolver: __TEXT_EXEC too small for ISA-compat pattern scan".to_string());
    }

    // Single pass across __TEXT_EXEC for all 17 masked 9-word patterns.
    for i in 3..(nwords - 5) {
        let w_anchor = read_u32_at(kc, scan_start + i * 4);
        for (pidx, &(_, pat)) in patterns.iter().enumerate() {
            if (w_anchor & pat[3].1) != pat[3].0 {
                continue;
            }
            let base = scan_start + (i - 3) * 4;
            let mut ok = true;
            for (k, &(val, mask)) in pat.iter().enumerate() {
                if k == 3 {
                    continue;
                }
                if (read_u32_at(kc, base + k * 4) & mask) != val {
                    ok = false;
                    break;
                }
            }
            if ok {
                found[pidx].push(kc_virt_base + (scan_start + i * 4) as u64);
            }
        }
    }

    let mut vas = [0u64; 17];
    for (pidx, &(label, _)) in patterns.iter().enumerate() {
        match found[pidx].as_slice() {
            [only] => vas[pidx] = *only,
            [] => return Err(format!("vma2 resolver: '{label}' not found in __TEXT_EXEC")),
            many => {
                return Err(format!(
                    "vma2 resolver: '{label}' ambiguous ({} hits in __TEXT_EXEC)",
                    many.len()
                ))
            }
        }
    }

    // Resolve EL0_SYNC vector (VBAR_EL1 + 0x400): unique 2 KiB-aligned vector
    // table whose +0x400 slot branches immediately ahead of `el0_vec_impdef_0`.
    let mut vbar_hits = Vec::new();
    let vbar_start = (scan_start + 0x7ff) & !0x7ff;
    let mut fo = vbar_start;
    while fo + 0x404 <= scan_end {
        let vec_va = kc_virt_base + (fo + 0x400) as u64;
        let w = read_u32_at(kc, fo + 0x400);
        if let Some(tgt) = decode_b_or_bl_target(vec_va, w, false) {
            if tgt <= impdef_first_va && impdef_first_va < tgt + 0x200 {
                vbar_hits.push(vec_va);
            }
        }
        fo += 0x800;
    }
    let el0_sync_vector_va = match vbar_hits.as_slice() {
        [only] => *only,
        [] => {
            return Err(format!(
                "vma2 resolver: EL0_SYNC vector branching to {impdef_first_va:#x} not found"
            ))
        }
        many => {
            return Err(format!(
                "vma2 resolver: EL0_SYNC vector ambiguous ({} hits)",
                many.len()
            ))
        }
    };

    Ok(Vma2IsaCompatAddrs {
        sleh_sync_ec0_hook_va: vas[0],
        el0_sync_vector_va,
        cs_validate_page_va: vas[1],
        pe_fiq_init_va: vas[2],
        sleh_irq_va: vas[3],
        fiq_ack_va: vas[4],
        fiq_finish_va: vas[5],
        gicv2_deferred_ipi_va: vas[6],
        gicv2_cancel_deferred_ipi_va: cancel_deferred_ipi_sym + 4,
        cleanpoc_internal_va: vas[7],
        cleanpoc_nobarrier_va: vas[8],
        wimg_to_pte_va: vas[9],
        pmap_set_cache_attr_va: vas[10],
        pmap_batch_cache_attr_va: vas[11],
        bzero_phys_post_a_va: vas[12],
        bzero_phys_post_b_va: vas[13],
        tlb_region_full_va: vas[14],
        tlb_region_pages_va: vas[15],
        low_reset_vector_va: vas[16],
    })
}

impl Vma2ResolvedProfile {
    /// Formats the Mach-O `LC_UUID` (if present) for concise diagnostic logs.
    pub fn uuid_string(&self) -> String {
        match self.uuid {
            Some(u) => format!(
                "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
                u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
            ),
            None => "unknown".to_string(),
        }
    }

    #[cfg(test)]
    pub(crate) fn empty_for_test(virt_base: u64) -> Self {
        Self {
            uuid: None,
            virt_base,
            caves: Vma2CaveLayout::default(),
            commpage_user_timebase_va: 0,
            isa_compat: None,
            kvm_compat_sites: Vec::new(),
            full_os_service_sites: Vec::new(),
            fips_hmac_sites: Vec::new(),
        }
    }

    /// Resolves every anchor (KVM compat, full-OS services, FIPS HMAC,
    /// timebase, and all 18 non-PAuth anchors) from `kc`.
    #[cfg(test)]
    pub fn resolve_full(kc: &[u8]) -> Result<Self, String> {
        Self::resolve(
            kc,
            &Vma2PatchPlan {
                apply_kvm_patches: true,
                full_os_patches: true,
                isa_compat: true,
                need_timebase_patch: true,
            },
        )
    }

    /// Dynamically resolves all patch sites, cave bounds, and hook anchors
    /// needed for `plan` from an unpacked 64-bit `MH_FILESET` kernelcache.
    pub fn resolve(kc: &[u8], plan: &Vma2PatchPlan) -> Result<Self, String> {
        let kc_info = parse_macho_kernelcache(kc)?;
        let uuid = parse_macho_uuid(kc);
        let virt_base = kc_info.virt_base;

        if !plan.any_patch() {
            return Ok(Self {
                uuid,
                virt_base,
                caves: Vma2CaveLayout::default(),
                commpage_user_timebase_va: 0,
                isa_compat: None,
                kvm_compat_sites: Vec::new(),
                full_os_service_sites: Vec::new(),
                fips_hmac_sites: Vec::new(),
            });
        }

        let (exec_start, exec_end) = find_text_exec_file_range(kc)
            .ok_or_else(|| "vma2 resolver: kernelcache missing __TEXT_EXEC segment".to_string())?;

        // 1. Single-pass symbol lookup across all LC_FILESET_ENTRY members.
        let sym_queries: Vec<(Option<&str>, &str)> = vec![
            (
                Some("com.apple.driver.FairPlayIOKit"),
                "__ZN30com_apple_driver_FairPlayIOKit5startEP9IOService",
            ), // 0
            (None, "_IOFindBSDRoot"),                               // 1
            (None, "_corecrypto_kext_start"),                       // 2
            (None, "__darwin_trap_ignition_get_blob"),              // 3
            (None, "_IOTaskHasEntitlement"),                        // 4
            (None, "_IOSystemShutdownNotification"),                // 5
            (None, "_is_root_hash_authentication_required"),        // 6
            (None, "_apfs_vfsop_mount"),                            // 7
            (None, "__ZN17IOPCIConfigurator13addHostBridgeEP15IOPCIHostBridge"), // 8
            (Some("com.apple.driver.AppleVPKeyStore"), "_avp_late_init"), // 9
            (None, "_xart_startup"),                                // 10
            (Some("com.apple.driver.AppleVPKeyStore"), "__ZN13AppleKeyStore10secureRootEv"), // 11
            (
                Some("com.apple.IOTextEncryptionFamily"),
                "__ZN24AppleFairplayTextCrypter5startEP9IOService",
            ), // 12
            (None, "__ZN18AppleMobileApNonce5startEP9IOService"),   // 13
            (None, "__ZN11AppleImage45startEP9IOService"),          // 14
            (Some("com.apple.driver.AppleVPKeyStore"), "_hw_crypt"), // 15
            (None, "__ZN24AppleVirtualPlatformXART14initialize_keyEv"), // 16
            (None, "__ZN24AppleVirtualPlatformXART4loadEv"),        // 17
            (None, "__ZN24AppleVirtualPlatformXART4saveEv"),        // 18
            (None, "__ZN13AppleARMGICv217cancelDeferredIPIEj"),     // 19
        ];

        // Resolve minimal required symbol subset depending on plan.
        let need_kvm = plan.apply_kvm_patches;
        let need_full_os = plan.apply_kvm_patches && plan.full_os_patches;
        let need_isa_compat = plan.isa_compat;
        let need_fips = plan.apply_kvm_patches;

        let mut active_queries: Vec<(usize, (Option<&str>, &str))> = Vec::with_capacity(20);
        active_queries.push((0, sym_queries[0])); // FairPlayIOKit::start (caves)
        if need_kvm {
            active_queries.push((1, sym_queries[1])); // _IOFindBSDRoot (bsd_init anchor)
        }
        if need_fips {
            active_queries.push((2, sym_queries[2])); // _corecrypto_kext_start
        }
        if need_kvm {
            for (idx, &q) in sym_queries.iter().enumerate().take(9).skip(3) {
                active_queries.push((idx, q));
            }
        }
        if need_full_os {
            for (idx, &q) in sym_queries.iter().enumerate().take(19).skip(9) {
                active_queries.push((idx, q));
            }
        }
        if need_isa_compat {
            active_queries.push((19, sym_queries[19]));
        }

        let query_pairs: Vec<(Option<&str>, &str)> = active_queries.iter().map(|&(_, q)| q).collect();
        let resolved_vals = resolve_fileset_symbols(kc, &query_pairs)?;
        let mut syms = [0u64; 20];
        for (i, &(slot, _)) in active_queries.iter().enumerate() {
            syms[slot] = resolved_vals[i];
        }

        // 2. Derive FairPlayIOKit caves from LC_FILESET_ENTRY bounds.
        let caves = derive_fairplay_caves(kc, syms[0])?;

        // 3. Single pass over __TEXT_EXEC for globally unique sites:
        //    - EL0 vector IMPDEF sysregs (4 + 4 + 1 + 1 = 10)
        //    - _COMM_PAGE_USER_TIMEBASE (1)
        //    - BL _IOFindBSDRoot (1)
        let mut impdef_rd_8_3 = Vec::new();
        let mut impdef_rd_2_5 = Vec::new();
        let mut impdef_wr_8_3 = Vec::new();
        let mut impdef_wr_2_5 = Vec::new();
        let mut commpage_hits = Vec::new();
        let mut iofind_bl_hits = Vec::new();

        let iofind_va = syms[1];
        let scan_start = (exec_start + 3) & !3;
        let scan_end = exec_end & !3;
        let mut fo = scan_start;
        while fo + 4 <= scan_end {
            let w = read_u32_at(kc, fo);
            let va = virt_base + fo as u64;
            if need_kvm || need_isa_compat {
                match w {
                    INSN_MRS_IMPDEF_8_3 => impdef_rd_8_3.push(va),
                    INSN_MRS_IMPDEF_2_5 => impdef_rd_2_5.push(va),
                    INSN_MSR_IMPDEF_8_3 => impdef_wr_8_3.push(va),
                    INSN_MSR_IMPDEF_2_5 => impdef_wr_2_5.push(va),
                    _ => {}
                }
            }
            if plan.need_timebase_patch
                && w == INSN_MOV_W8_1
                && fo + 8 <= scan_end
                && read_u32_at(kc, fo + 4) == INSN_STRB_W8_X9_90
            {
                commpage_hits.push(va);
            }
            if iofind_va != 0 && decode_b_or_bl_target(va, w, true) == Some(iofind_va) {
                iofind_bl_hits.push((va, w));
            }
            fo += 4;
        }

        let commpage_user_timebase_va = if plan.need_timebase_patch {
            match commpage_hits.as_slice() {
                [only] => *only,
                [] => {
                    return Err(
                        "vma2 resolver: _COMM_PAGE_USER_TIMEBASE site not found in __TEXT_EXEC"
                            .to_string(),
                    )
                }
                many => {
                    return Err(format!(
                        "vma2 resolver: _COMM_PAGE_USER_TIMEBASE ambiguous ({} hits)",
                        many.len()
                    ))
                }
            }
        } else {
            0
        };

        let iofind_bl_va = if iofind_va != 0 {
            match iofind_bl_hits.as_slice() {
                [(only_va, _)] => *only_va,
                [] => {
                    return Err(format!(
                        "vma2 resolver: BL _IOFindBSDRoot ({iofind_va:#x}) not found in __TEXT_EXEC"
                    ))
                }
                many => {
                    return Err(format!(
                        "vma2 resolver: BL _IOFindBSDRoot ambiguous ({} hits)",
                        many.len()
                    ))
                }
            }
        } else {
            0
        };

        // 4. Build KVM compatibility patch sites.
        let mut kvm_compat_sites = Vec::new();
        if (need_kvm || need_isa_compat)
            && (impdef_rd_8_3.len() != 4
                || impdef_rd_2_5.len() != 4
                || impdef_wr_8_3.len() != 1
                || impdef_wr_2_5.len() != 1)
        {
            return Err(format!(
                "vma2 resolver: EL0 IMPDEF sysreg count mismatch: got ({}, {}, {}, {}), expected (4, 4, 1, 1)",
                impdef_rd_8_3.len(),
                impdef_rd_2_5.len(),
                impdef_wr_8_3.len(),
                impdef_wr_2_5.len()
            ));
        }
        if need_kvm {
            let rd_labels = [
                ("el0_vec_impdef_0", "el0_vec_impdef_1"),
                ("el0_vec_impdef_2", "el0_vec_impdef_3"),
                ("el0_vec_impdef_4", "el0_vec_impdef_5"),
                ("el0_vec_impdef_6", "el0_vec_impdef_7"),
            ];
            for i in 0..4 {
                kvm_compat_sites.push(VerifiedPatchSite {
                    label: rd_labels[i].0,
                    va: impdef_rd_8_3[i],
                    expect: vec![INSN_MRS_IMPDEF_8_3],
                    replace: vec![INSN_MOV_X0_0],
                });
                kvm_compat_sites.push(VerifiedPatchSite {
                    label: rd_labels[i].1,
                    va: impdef_rd_2_5[i],
                    expect: vec![INSN_MRS_IMPDEF_2_5],
                    replace: vec![INSN_MOV_X0_0],
                });
            }
            kvm_compat_sites.push(VerifiedPatchSite {
                label: "el0_vec_impdef_wr0",
                va: impdef_wr_8_3[0],
                expect: vec![INSN_MSR_IMPDEF_8_3],
                replace: vec![INSN_NOP],
            });
            kvm_compat_sites.push(VerifiedPatchSite {
                label: "el0_vec_impdef_wr1",
                va: impdef_wr_2_5[0],
                expect: vec![INSN_MSR_IMPDEF_2_5],
                replace: vec![INSN_NOP],
            });

            // __darwin_trap_ignition_get_blob + 4
            let ign_va = syms[3] + 4;
            let ign_w = read_words_va(kc, virt_base, ign_va, 2, "ignition_get_blob")?;
            if ign_w[0] != INSN_PACIBSP || (ign_w[1] & 0xff80_03ff) != 0xd100_03ff {
                return Err(format!(
                    "vma2 resolver: unexpected ignition_get_blob prologue at {ign_va:#x}: [{:#010x}, {:#010x}]",
                    ign_w[0], ign_w[1]
                ));
            }
            kvm_compat_sites.push(VerifiedPatchSite {
                label: "ignition_get_blob",
                va: ign_va,
                expect: ign_w,
                replace: vec![INSN_MOV_W0_2, INSN_RET],
            });

            // di_root_ramfile_timeout inside _IOTaskHasEntitlement + 0x800..+0xc00
            let di_va = scan_window_masked(
                kc,
                virt_base,
                syms[4] + 0x800,
                0x400,
                &[
                    (0xf940_0100, 0xffc0_03ff), // ldr x0, [x8, #imm]
                    (0x9280_0001, 0xffff_ffff), // mov x1, #-1
                    (0x5280_0002, 0xffff_ffff), // mov w2, #1
                    (0x9400_0000, 0xfc00_0000), // bl ...
                ],
                1,
                "di_root_ramfile_timeout",
            )?;
            kvm_compat_sites.push(VerifiedPatchSite {
                label: "di_root_ramfile_timeout",
                va: di_va,
                expect: vec![0x9280_0001],
                replace: vec![0xd2a8_0001],
            });

            // post_mountroot_waitquiet inside _IOSystemShutdownNotification + 0..+0x200
            let pmw_va = scan_window_masked(
                kc,
                virt_base,
                syms[5],
                0x200,
                &[
                    (0xd295_8001, 0xffff_ffff),
                    (0xf2bf_8461, 0xffff_ffff),
                    (0xf2c0_00c1, 0xffff_ffff),
                ],
                0,
                "post_mountroot_waitquiet",
            )?;
            kvm_compat_sites.push(VerifiedPatchSite {
                label: "post_mountroot_waitquiet",
                va: pmw_va,
                expect: vec![0xd295_8001, 0xf2bf_8461, 0xf2c0_00c1],
                replace: vec![0xd2a8_0001, INSN_NOP, INSN_NOP],
            });

            // bsd_init_secure_root_cb: ADRP x0; ADD x0, x0, #imm; BL ...; ADRP x8; LDR x0, [x8, #imm]; LDR w8, [x0, #0x70]
            let sroot_cb_va = scan_window_masked(
                kc,
                virt_base,
                iofind_bl_va + 0x20,
                0x80,
                &[
                    (0x9000_0000, 0x9f00_001f), // adrp x0, ...
                    (0x9100_0000, 0xffc0_03ff), // add x0, x0, #imm
                    (0x9400_0000, 0xfc00_0000), // bl ...
                    (0x9000_0008, 0x9f00_001f), // adrp x8, ...
                    (0xf940_0100, 0xffc0_03ff), // ldr x0, [x8, #imm]
                    (0xb940_7008, 0xffff_ffff), // ldr w8, [x0, #0x70]
                ],
                2,
                "bsd_init_secure_root_cb",
            )?;
            let sroot_cb_w = read_words_va(kc, virt_base, sroot_cb_va, 1, "bsd_init_secure_root_cb")?;
            kvm_compat_sites.push(VerifiedPatchSite {
                label: "bsd_init_secure_root_cb",
                va: sroot_cb_va,
                expect: sroot_cb_w,
                replace: vec![INSN_NOP],
            });

            // bsd_init_arv_rootvp: mov x8, x0; mov x0, x20; nop; cbnz w8, ...; tbnz w25, #0, ...
            let arv_va = scan_window_masked(
                kc,
                virt_base,
                iofind_bl_va + 0x200,
                0x140,
                &[
                    (0xaa00_03e8, 0xffff_ffff),
                    (0xaa14_03e0, 0xffff_ffff),
                    (INSN_NOP, 0xffff_ffff),
                    (0x3500_0008, 0x7f00_001f), // cbnz w8, ...
                    (0x3700_0019, 0x7ff8_001f), // tbnz w25, #0, ...
                ],
                3,
                "bsd_init_arv_rootvp",
            )?;
            let arv_w = read_words_va(kc, virt_base, arv_va, 1, "bsd_init_arv_rootvp")?;
            kvm_compat_sites.push(VerifiedPatchSite {
                label: "bsd_init_arv_rootvp",
                va: arv_va,
                expect: arv_w,
                replace: vec![INSN_NOP],
            });

            // apfs_sealed_root_auth: _is_root_hash_authentication_required + 4
            let auth_va = syms[6] + 4;
            let auth_w = read_words_va(kc, virt_base, auth_va, 2, "apfs_sealed_root_auth")?;
            if auth_w[0] != INSN_PACIBSP || (auth_w[1] & 0xff80_03ff) != 0xd100_03ff {
                return Err(format!(
                    "vma2 resolver: unexpected apfs_sealed_root_auth prologue at {auth_va:#x}: [{:#010x}, {:#010x}]",
                    auth_w[0], auth_w[1]
                ));
            }
            kvm_compat_sites.push(VerifiedPatchSite {
                label: "apfs_sealed_root_auth",
                va: auth_va,
                expect: auth_w,
                replace: vec![INSN_MOV_W0_0, INSN_RET],
            });

            // apfs_sealed_root_snapshot inside _apfs_vfsop_mount + 0xd00..+0x1100
            let snap_va = scan_window_masked(
                kc,
                virt_base,
                syms[7] + 0xd00,
                0x400,
                &[
                    (0xaa1b_03e0, 0xffff_ffff), // mov x0, x27
                    (0x9400_0000, 0xfc00_0000), // bl ...
                    (0x3600_0000, 0x7ff8_001f), // tbz w0, #0, ...
                    (0x5280_0039, 0xffff_ffff), // mov w25, #1
                    (0xb940_6be8, 0xffff_ffff), // ldr w8, [sp, #0x68]
                ],
                2,
                "apfs_sealed_root_snapshot",
            )?;
            let snap_w = read_words_va(kc, virt_base, snap_va, 1, "apfs_sealed_root_snapshot")?;
            kvm_compat_sites.push(VerifiedPatchSite {
                label: "apfs_sealed_root_snapshot",
                va: snap_va,
                expect: snap_w,
                replace: vec![INSN_NOP],
            });

            // IOPCIConfigurator::addHostBridge PFM64
            let pfm_va = scan_window_masked(
                kc,
                virt_base,
                syms[8],
                0x600,
                &[
                    (0xb940_9268, 0xffff_ffff),
                    (0x1212_7908, 0xffff_ffff),
                    (0xb900_9268, 0xffff_ffff),
                ],
                0,
                "iopci_add_host_bridge_pfm64",
            )?;
            kvm_compat_sites.push(VerifiedPatchSite {
                label: "iopci_add_host_bridge_pfm64",
                va: pfm_va,
                expect: vec![0xb940_9268, 0x1212_7908, 0xb900_9268],
                replace: vec![0xb940_9268, INSN_ORR_W8_W8_PFM64, 0xb900_9268],
            });
        }

        // 5. Build full-OS service patch sites.
        let mut full_os_service_sites = Vec::new();
        if need_full_os {
            // _avp_late_init: immediately after BL _xart_startup, branch to epilogue.
            let (xart_bl_va, _) = scan_unique_bl_in_window(
                kc,
                virt_base,
                syms[9],
                0x140,
                syms[10],
                "avp_late_init_xart_bl",
            )?;
            let skip_va = xart_bl_va + 4;
            let skip_w = read_words_va(kc, virt_base, skip_va, 2, "avp_late_init_skip_wait")?;
            if (skip_w[0] & 0x9f00_001f) != 0x9000_0000 || (skip_w[1] & 0xffc0_03ff) != 0x9100_0000
            {
                return Err(format!(
                    "vma2 resolver: unexpected _avp_late_init instructions at {skip_va:#x}: [{:#010x}, {:#010x}]",
                    skip_w[0], skip_w[1]
                ));
            }
            let epilogue_va = scan_window_masked(
                kc,
                virt_base,
                skip_va,
                0x100,
                &[
                    (0xa943_7bfd, 0xffff_ffff),
                    (0xa942_4ff4, 0xffff_ffff),
                    (0xa941_57f6, 0xffff_ffff),
                    (0xa8c4_5ff8, 0xffff_ffff),
                    (0xd65f_0fff, 0xffff_ffff),
                ],
                0,
                "avp_late_init_epilogue",
            )?;
            let branch_to_epi = encode_b(skip_va, epilogue_va)?;
            full_os_service_sites.push(VerifiedPatchSite {
                label: "avp_late_init_skip_wait",
                va: skip_va,
                expect: skip_w.clone(),
                replace: vec![branch_to_epi, skip_w[1]],
            });

            // Function-entry `return false` stubs: [BTI C, PACIBSP, prologue_w2] -> [BTI C, MOV W0,#0, RET]
            let stub_false_specs = [
                ("applekeystore_secure_root", syms[11], 0xa9bd_57f6u32),
                ("fairplay_text_crypter_start", syms[12], 0xd100_c3ffu32),
                ("fairplay_iokit_start", syms[0], 0xa9be_4ff4u32),
                ("mobile_apnonce_start", syms[13], 0xd102_83ffu32),
            ];
            for (label, va, exp_w2) in stub_false_specs {
                let w = read_words_va(kc, virt_base, va, 3, label)?;
                if w != [INSN_BTI_C, INSN_PACIBSP, exp_w2] {
                    return Err(format!(
                        "vma2 resolver: unexpected prologue at '{label}' ({va:#x}): [{:#010x}, {:#010x}, {:#010x}]",
                        w[0], w[1], w[2]
                    ));
                }
                full_os_service_sites.push(VerifiedPatchSite {
                    label,
                    va,
                    expect: w,
                    replace: vec![INSN_BTI_C, INSN_MOV_W0_0, INSN_RET],
                });
            }

            // AppleImage4::start: skip waitForMatchingService("IOAESAccelerator", -1)
            let img4_va = scan_window_masked(
                kc,
                virt_base,
                syms[14],
                0x100,
                &[
                    (0xaa13_03e0, 0xffff_ffff), // mov x0, x19
                    (0x9400_0000, 0xfc00_0000), // bl waitForMatchingService
                    (0xb940_02a8, 0xffc0_03ff), // ldr w8, [x21, #imm]
                    (0x2a28_03e8, 0xffff_ffff), // mvn w8, w8
                    (0xb900_02a8, 0xffc0_03ff), // str w8, [x21, #imm]
                ],
                0,
                "appleimage4_skip_aes_wait",
            )?;
            let img4_w = read_words_va(kc, virt_base, img4_va, 3, "appleimage4_skip_aes_wait")?;
            full_os_service_sites.push(VerifiedPatchSite {
                label: "appleimage4_skip_aes_wait",
                va: img4_va,
                expect: img4_w.clone(),
                replace: vec![img4_w[0], INSN_NOP, img4_w[2]],
            });

            // AppleVPKeyStore::_hw_crypt (30-word masked prologue check)
            let hwc_va = syms[15];
            let hwc_w = read_words_va(kc, virt_base, hwc_va, 30, "avp_keystore_hw_crypt")?;
            for (idx, (&got, &(val, mask))) in
                hwc_w.iter().zip(HW_CRYPT_PROLOGUE_MASKED.iter()).enumerate()
            {
                if (got & mask) != val {
                    return Err(format!(
                        "vma2 resolver: _hw_crypt prologue mismatch at +{:#x}: got {got:#010x}",
                        idx * 4
                    ));
                }
            }
            full_os_service_sites.push(VerifiedPatchSite {
                label: "avp_keystore_hw_crypt",
                va: hwc_va,
                expect: hwc_w,
                replace: HW_CRYPT_REPLACE.to_vec(),
            });

            // AppleVirtualPlatformXART::{initialize_key, load, save}: return immediately.
            let xart_specs = [
                ("avp_xart_init_key", syms[16]),
                ("avp_xart_load", syms[17]),
                ("avp_xart_save", syms[18]),
            ];
            for (label, va) in xart_specs {
                let w = read_words_va(kc, virt_base, va, 3, label)?;
                if w[0] != INSN_BTI_C || w[1] != INSN_PACIBSP || (w[2] & 0xff80_03ff) != 0xd100_03ff
                {
                    return Err(format!(
                        "vma2 resolver: unexpected prologue at '{label}' ({va:#x}): [{:#010x}, {:#010x}, {:#010x}]",
                        w[0], w[1], w[2]
                    ));
                }
                full_os_service_sites.push(VerifiedPatchSite {
                    label,
                    va,
                    expect: w.clone(),
                    replace: vec![INSN_BTI_C, INSN_RET, w[2]],
                });
            }
        }

        // 6. Resolve corecrypto FIPS HMAC check sites inside _corecrypto_kext_start.
        let mut fips_hmac_sites = Vec::new();
        if need_fips {
            let cc_va = syms[2];
            let fips0 = scan_window_masked(
                kc,
                virt_base,
                cc_va,
                0x200,
                &[
                    (0xf849_c261, 0xffff_ffff), // ldur x1, [x19, #0x9c]
                    (0x9400_0000, 0xfc00_0000), // bl ...
                    (0x3500_0000, 0x7f00_001f), // cbnz w0, ...
                    (0x9400_0000, 0xfc00_0000), // bl ...
                    (0x9400_0000, 0xfc00_0000), // bl ...
                ],
                2,
                "corecrypto_fips_hmac_0",
            )?;
            let fips1 = scan_window_masked(
                kc,
                virt_base,
                cc_va + 0x200,
                0x400,
                &[
                    (0xd73f_0911, 0xffff_ffff), // blraa x8, x17
                    (0x3500_0000, 0x7f00_001f), // cbnz w0, ...
                    (0x9101_83e0, 0xffff_ffff), // add x0, sp, #0x60
                    (0x9101_63e2, 0xffff_ffff), // add x2, sp, #0x58
                ],
                1,
                "corecrypto_fips_hmac_1",
            )?;
            let fips2 = scan_window_masked(
                kc,
                virt_base,
                cc_va + 0x200,
                0x400,
                &[
                    (0x9280_0001, 0xffff_ffff), // mov x1, #-1
                    (0x9400_0000, 0xfc00_0000), // bl ...
                    (0x3500_0000, 0x7f00_001f), // cbnz w0, ...
                    (0x9000_0000, 0x9f00_001f), // adrp x0, ...
                    (0x9100_0000, 0xffc0_03ff), // add x0, x0, #imm
                ],
                2,
                "corecrypto_fips_hmac_2",
            )?;
            for (label, va) in [
                ("corecrypto_fips_hmac_0", fips0),
                ("corecrypto_fips_hmac_1", fips1),
                ("corecrypto_fips_hmac_2", fips2),
            ] {
                let w = read_words_va(kc, virt_base, va, 1, label)?;
                fips_hmac_sites.push(VerifiedPatchSite {
                    label,
                    va,
                    expect: w,
                    replace: vec![INSN_NOP],
                });
            }
        }

        // 7. Resolve non-PAuth / GICv2 / cache-coherency anchors when requested.
        let isa_compat = if need_isa_compat {
            Some(resolve_isa_compat_addrs(
                kc,
                virt_base,
                exec_start,
                exec_end,
                impdef_rd_8_3[0],
                syms[19],
            )?)
        } else {
            None
        };

        let profile = Self {
            uuid,
            virt_base,
            caves,
            commpage_user_timebase_va,
            isa_compat,
            kvm_compat_sites,
            full_os_service_sites,
            fips_hmac_sites,
        };
        profile.validate_cave_disjointness()?;
        Ok(profile)
    }

    /// Verifies that all `FairPlayIOKit` dead-region caves are non-overlapping.
    pub fn validate_cave_disjointness(&self) -> Result<(), String> {
        let c = &self.caves;
        let regions: [(&str, u64, u64); 3] = [
            ("fairplay_start", c.fairplay_start_va, 16),
            ("timebase_cave", c.timebase_cave_va, c.timebase_cave_max as u64),
            ("isa_compat_shim", c.isa_compat_shim_va, c.isa_compat_shim_size as u64),
        ];
        for i in 0..regions.len() {
            for j in (i + 1)..regions.len() {
                let (na, sa, la) = regions[i];
                let (nb, sb, lb) = regions[j];
                if ranges_overlap(sa, la, sb, lb) {
                    return Err(format!(
                        "vma2 profile {} cave overlap: {na} ({sa:#x}+{la:#x}) overlaps {nb} ({sb:#x}+{lb:#x})",
                        self.uuid_string()
                    ));
                }
            }
        }
        Ok(())
    }

    /// Validates all selected kernelcache addresses, cave bounds, and expected
    /// pre-patch instruction words BEFORE mutating a single byte of `kc`.
    pub fn validate_before_mutation(
        &self,
        kc: &[u8],
        kc_virt_base: u64,
        plan: &Vma2PatchPlan,
    ) -> Result<(), String> {
        self.validate_cave_disjointness()?;

        if !plan.any_patch() {
            return Ok(());
        }

        let tag = self.uuid_string();
        if kc_virt_base != self.virt_base {
            return Err(format!(
                "vma2 profile {tag} expects kernelcache virt_base {:#x}, got {kc_virt_base:#x}",
                self.virt_base
            ));
        }

        let (exec_start, exec_end) = find_text_exec_file_range(kc).ok_or_else(|| {
            format!("vma2 profile {tag}: kernelcache missing __TEXT_EXEC segment")
        })?;

        if plan.apply_kvm_patches {
            for site in &self.kvm_compat_sites {
                verify_site_words(kc, kc_virt_base, site, &tag)?;
            }
            if plan.full_os_patches {
                for site in &self.full_os_service_sites {
                    verify_site_words(kc, kc_virt_base, site, &tag)?;
                }
            }
            for site in &self.fips_hmac_sites {
                verify_site_words(kc, kc_virt_base, site, &tag)?;
            }
        }

        if plan.need_timebase_patch {
            let cave_fo = va_to_checked_offset(
                kc.len(),
                kc_virt_base,
                self.caves.timebase_cave_va,
                self.caves.timebase_cave_max,
                "timebase_cave",
            )?;
            if cave_fo < exec_start || cave_fo + self.caves.timebase_cave_max > exec_end {
                return Err(format!(
                    "vma2 profile {tag}: timebase cave {:#x} outside __TEXT_EXEC",
                    self.caves.timebase_cave_va
                ));
            }
            let cp_site = VerifiedPatchSite {
                label: "commpage_user_timebase",
                va: self.commpage_user_timebase_va,
                expect: vec![INSN_MOV_W8_1, INSN_STRB_W8_X9_90],
                replace: vec![INSN_MOV_W8_1, INSN_STRB_W8_X9_90],
            };
            verify_site_words(kc, kc_virt_base, &cp_site, &tag)?;
        }

        if plan.isa_compat {
            let compat = self.isa_compat.ok_or_else(|| {
                format!("vma2 profile {tag}: missing resolved ISA-compat anchor table")
            })?;
            let shim_fo = va_to_checked_offset(
                kc.len(),
                kc_virt_base,
                self.caves.isa_compat_shim_va,
                self.caves.isa_compat_shim_size,
                "isa_compat_shim_cave",
            )?;
            if shim_fo < exec_start || shim_fo + self.caves.isa_compat_shim_size > exec_end {
                return Err(format!(
                    "vma2 profile {tag}: EL1 shim cave {:#x} outside __TEXT_EXEC",
                    self.caves.isa_compat_shim_va
                ));
            }
            let fp_site = VerifiedPatchSite {
                label: "isa_compat_fairplay_start",
                va: self.caves.fairplay_start_va,
                expect: vec![INSN_BTI_C, INSN_PACIBSP, 0xa9be_4ff4],
                replace: vec![INSN_BTI_C, INSN_MOV_W0_0, INSN_RET],
            };
            verify_site_words(kc, kc_virt_base, &fp_site, &tag)?;
            let anchors: [(&str, u64, u32, u32); 4] = [
                ("isa_compat_sleh_sync_ec0", compat.sleh_sync_ec0_hook_va, 0x9000_0008, 0x9f00_001f),
                ("isa_compat_el0_sync_vector", compat.el0_sync_vector_va, 0x1400_0000, 0xfc00_0000),
                ("isa_compat_cs_validate_page", compat.cs_validate_page_va, 0x3400_0000, 0x7f00_001f),
                ("isa_compat_low_reset_vector", compat.low_reset_vector_va, 0xd510_109f, 0xffff_ffff),
            ];
            for (label, va, exp_val, exp_mask) in anchors {
                let fo = va_to_checked_offset(kc.len(), kc_virt_base, va, 4, label)?;
                let got = read_u32_at(kc, fo);
                if (got & exp_mask) != exp_val {
                    return Err(format!(
                        "vma2 profile {tag} pre-mutation check failed at '{label}' ({va:#x}): expected ({exp_val:#010x} & {exp_mask:#010x}), found {got:#010x}"
                    ));
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const MH_MAGIC_64: u32 = 0xfeed_facf;
    const LC_SYMTAB: u32 = 0x2;
    const LC_UNIXTHREAD: u32 = 0x5;
    const LC_SEGMENT_64: u32 = 0x19;
    const LC_UUID: u32 = 0x1b;
    const LC_FILESET_ENTRY: u32 = 0x8000_0035;
    const ARM_THREAD_STATE64: u32 = 6;

    fn write_seg_cmd(buf: &mut [u8], off: usize, name: &str, vmaddr: u64, vmsize: u64, fileoff: u64, filesize: u64) {
        buf[off..off + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&72u32.to_le_bytes());
        let nb = name.as_bytes();
        buf[off + 8..off + 8 + nb.len()].copy_from_slice(nb);
        buf[off + 24..off + 32].copy_from_slice(&vmaddr.to_le_bytes());
        buf[off + 32..off + 40].copy_from_slice(&vmsize.to_le_bytes());
        buf[off + 40..off + 48].copy_from_slice(&fileoff.to_le_bytes());
        buf[off + 48..off + 56].copy_from_slice(&filesize.to_le_bytes());
        let prot: u32 = if name == "__TEXT_EXEC" { 5 } else { 3 };
        buf[off + 56..off + 60].copy_from_slice(&prot.to_le_bytes());
        buf[off + 60..off + 64].copy_from_slice(&prot.to_le_bytes());
    }

    fn write_words(buf: &mut [u8], vbase: u64, va: u64, words: &[u32]) {
        let fo = (va - vbase) as usize;
        for (i, &w) in words.iter().enumerate() {
            buf[fo + i * 4..fo + (i + 1) * 4].copy_from_slice(&w.to_le_bytes());
        }
    }

    fn encode_bl(from_va: u64, to_va: u64) -> u32 {
        let delta = (to_va as i128) - (from_va as i128);
        0x9400_0000 | (((delta >> 2) as u32) & 0x03ff_ffff)
    }

    /// Builds a self-contained synthetic `MH_FILESET` Mach-O kernelcache with
    /// shifted virtual addresses to test dynamic resolution end-to-end without
    /// any external binary fixture.
    pub(crate) fn make_synthetic_fileset_kc(vbase: u64, shift: u64) -> Vec<u8> {
        let te_fo: usize = 0x10_0000;
        let te_size: usize = 0x26_0000;
        let data_fo: usize = te_fo + te_size;
        let data_size: usize = 0x2_0000;
        let linkedit_fo: usize = data_fo + data_size;
        let total_len: usize = linkedit_fo + 0x1_0000;
        let mut kc = vec![0u8; total_len];

        let fp_te_fo = te_fo + 0x4_0000 + shift as usize;
        let fp_te_va = vbase + fp_te_fo as u64;
        let fp_te_sz = 0x19_c324u64;
        let fp_data_fo = data_fo + 0x4000;
        let fp_data_va = vbase + fp_data_fo as u64;
        let fp_data_sz = 0xc118u64;

        let fp_start_va = fp_te_va + 0x7988;
        let code_va = vbase + te_fo as u64 + 0x4000;
        let iofind_va = code_va + 0x1000;
        let bsd_hook_va = code_va + 0x1200;
        let ign_va = code_va + 0x2000;
        let iotask_va = code_va + 0x3000;
        let shutdown_va = code_va + 0x4000;
        let auth_va = code_va + 0x4400;
        let apfs_mount_va = code_va + 0x5000;
        let iopci_va = code_va + 0x7000;
        let avp_late_va = code_va + 0x8000;
        let xart_start_va = code_va + 0x8400;
        let aks_sr_va = code_va + 0x8800;
        let fptc_va = code_va + 0x8900;
        let apnonce_va = code_va + 0x8a00;
        let img4_va = code_va + 0x8b00;
        let hwc_va = code_va + 0x8d00;
        let xart_init_va = code_va + 0x9000;
        let xart_load_va = code_va + 0x9100;
        let xart_save_va = code_va + 0x9200;
        let cc_start_va = code_va + 0xa000;
        let cancel_ipi_va = code_va + 0xb000;
        let gicv2_shared_va = code_va + 0xb080;
        let gicv2_banked_va = code_va + 0xb100;
        let commpage_va = code_va + 0xb200;
        let timer_sites_va = code_va + 0xb300;
        let vbar_va = (code_va + 0xc000) & !0x7ff;
        let impdef_base = vbar_va + 0x4000;

        // Place sub-headers inside __TEXT area.
        let sub_kernel_fo = 0x4000usize;
        let sub_fp_fo = 0x5000usize;
        let sub_avp_fo = 0x6000usize;
        let sub_fptc_fo = 0x7000usize;

        // Build symtabs inside linkedit region.
        let mut cur_le = linkedit_fo;
        let mut emit_sub_macho = |kc: &mut [u8],
                                  hdr_fo: usize,
                                  segs: &[(&str, u64, u64, u64, u64)],
                                  syms: &[(&str, u64)]| {
            let ncmds = segs.len() + 1;
            kc[hdr_fo..hdr_fo + 4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
            kc[hdr_fo + 16..hdr_fo + 20].copy_from_slice(&(ncmds as u32).to_le_bytes());
            let mut p = hdr_fo + 32;
            for &(nm, va, vs, fo, fs) in segs {
                write_seg_cmd(kc, p, nm, va, vs, fo, fs);
                p += 72;
            }
            let symoff = cur_le;
            let nsyms = syms.len();
            let stroff = symoff + nsyms * 16;
            let mut strbuf = vec![0u8];
            for (i, &(name, val)) in syms.iter().enumerate() {
                let strx = strbuf.len() as u32;
                strbuf.extend_from_slice(name.as_bytes());
                strbuf.push(0);
                let ent = symoff + i * 16;
                kc[ent..ent + 4].copy_from_slice(&strx.to_le_bytes());
                kc[ent + 8..ent + 16].copy_from_slice(&val.to_le_bytes());
            }
            kc[stroff..stroff + strbuf.len()].copy_from_slice(&strbuf);
            cur_le = (stroff + strbuf.len() + 15) & !15;

            kc[p..p + 4].copy_from_slice(&LC_SYMTAB.to_le_bytes());
            kc[p + 4..p + 8].copy_from_slice(&24u32.to_le_bytes());
            kc[p + 8..p + 12].copy_from_slice(&(symoff as u32).to_le_bytes());
            kc[p + 12..p + 16].copy_from_slice(&(nsyms as u32).to_le_bytes());
            kc[p + 16..p + 20].copy_from_slice(&(stroff as u32).to_le_bytes());
            kc[p + 20..p + 24].copy_from_slice(&(strbuf.len() as u32).to_le_bytes());
        };

        emit_sub_macho(
            &mut kc,
            sub_kernel_fo,
            &[],
            &[
                ("_IOFindBSDRoot", iofind_va),
                ("_corecrypto_kext_start", cc_start_va),
                ("__darwin_trap_ignition_get_blob", ign_va),
                ("_IOTaskHasEntitlement", iotask_va),
                ("_IOSystemShutdownNotification", shutdown_va),
                ("_is_root_hash_authentication_required", auth_va),
                ("_apfs_vfsop_mount", apfs_mount_va),
                ("__ZN17IOPCIConfigurator13addHostBridgeEP15IOPCIHostBridge", iopci_va),
                ("_xart_startup", xart_start_va),
                ("__ZN18AppleMobileApNonce5startEP9IOService", apnonce_va),
                ("__ZN11AppleImage45startEP9IOService", img4_va),
                ("__ZN24AppleVirtualPlatformXART14initialize_keyEv", xart_init_va),
                ("__ZN24AppleVirtualPlatformXART4loadEv", xart_load_va),
                ("__ZN24AppleVirtualPlatformXART4saveEv", xart_save_va),
                ("__ZN13AppleARMGICv217cancelDeferredIPIEj", cancel_ipi_va),
                ("__ZN13AppleARMGICv219initSharedInterfaceEv", gicv2_shared_va),
                ("__ZN13AppleARMGICv219initBankedInterfaceEv", gicv2_banked_va),
            ],
        );
        emit_sub_macho(
            &mut kc,
            sub_fp_fo,
            &[
                ("__TEXT_EXEC", fp_te_va, fp_te_sz, fp_te_fo as u64, fp_te_sz),
                ("__DATA", fp_data_va, fp_data_sz, fp_data_fo as u64, 0x8000),
            ],
            &[(
                "__ZN30com_apple_driver_FairPlayIOKit5startEP9IOService",
                fp_start_va,
            )],
        );
        emit_sub_macho(
            &mut kc,
            sub_avp_fo,
            &[],
            &[
                ("_avp_late_init", avp_late_va),
                ("__ZN13AppleKeyStore10secureRootEv", aks_sr_va),
                ("_hw_crypt", hwc_va),
            ],
        );
        emit_sub_macho(
            &mut kc,
            sub_fptc_fo,
            &[],
            &[(
                "__ZN24AppleFairplayTextCrypter5startEP9IOService",
                fptc_va,
            )],
        );

        // Outer Mach-O header: 3 segments + LC_UUID + LC_UNIXTHREAD + 4 LC_FILESET_ENTRY = 9 cmds.
        kc[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        kc[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
        kc[16..20].copy_from_slice(&9u32.to_le_bytes());
        let mut p = 32usize;
        write_seg_cmd(&mut kc, p, "__TEXT", vbase, te_fo as u64, 0, te_fo as u64);
        p += 72;
        write_seg_cmd(
            &mut kc,
            p,
            "__TEXT_EXEC",
            vbase + te_fo as u64,
            te_size as u64,
            te_fo as u64,
            te_size as u64,
        );
        p += 72;
        write_seg_cmd(
            &mut kc,
            p,
            "__DATA",
            vbase + data_fo as u64,
            data_size as u64,
            data_fo as u64,
            data_size as u64,
        );
        p += 72;
        // LC_UUID
        kc[p..p + 4].copy_from_slice(&LC_UUID.to_le_bytes());
        kc[p + 4..p + 8].copy_from_slice(&24u32.to_le_bytes());
        kc[p + 8..p + 24].copy_from_slice(&[0x42u8; 16]);
        p += 24;
        // LC_UNIXTHREAD
        kc[p..p + 4].copy_from_slice(&LC_UNIXTHREAD.to_le_bytes());
        kc[p + 4..p + 8].copy_from_slice(&288u32.to_le_bytes());
        kc[p + 8..p + 12].copy_from_slice(&ARM_THREAD_STATE64.to_le_bytes());
        kc[p + 16 + 32 * 8..p + 16 + 32 * 8 + 8].copy_from_slice(&code_va.to_le_bytes());
        p += 288;
        // 4 LC_FILESET_ENTRY commands
        for (bid, foff) in [
            ("com.apple.kernel", sub_kernel_fo),
            ("com.apple.driver.FairPlayIOKit", sub_fp_fo),
            ("com.apple.driver.AppleVPKeyStore", sub_avp_fo),
            ("com.apple.IOTextEncryptionFamily", sub_fptc_fo),
        ] {
            let cmdsz = (32 + bid.len() + 1 + 7) & !7;
            kc[p..p + 4].copy_from_slice(&LC_FILESET_ENTRY.to_le_bytes());
            kc[p + 4..p + 8].copy_from_slice(&(cmdsz as u32).to_le_bytes());
            kc[p + 8..p + 16].copy_from_slice(&(vbase + foff as u64).to_le_bytes());
            kc[p + 16..p + 24].copy_from_slice(&(foff as u64).to_le_bytes());
            kc[p + 24..p + 28].copy_from_slice(&32u32.to_le_bytes());
            kc[p + 32..p + 32 + bid.len()].copy_from_slice(bid.as_bytes());
            p += cmdsz;
        }
        kc[20..24].copy_from_slice(&((p - 32) as u32).to_le_bytes()); // sizeofcmds

        // Populate expected instructions at every site.
        write_words(&mut kc, vbase, vbar_va + 0x400, &[encode_b(vbar_va + 0x400, impdef_base).unwrap()]);
        for i in 0..4u64 {
            write_words(&mut kc, vbase, impdef_base + 0x10 + i * 0x240, &[INSN_MRS_IMPDEF_8_3]);
            write_words(&mut kc, vbase, impdef_base + 0x1c + i * 0x240, &[INSN_MRS_IMPDEF_2_5]);
        }
        write_words(&mut kc, vbase, impdef_base + 0x1000, &[INSN_MSR_IMPDEF_8_3, INSN_NOP, INSN_MSR_IMPDEF_2_5]);
        write_words(&mut kc, vbase, commpage_va, &[INSN_MOV_W8_1, INSN_STRB_W8_X9_90]);
        write_words(&mut kc, vbase, timer_sites_va, &[0xd53b_e040, 0xd51b_e301]);
        write_words(&mut kc, vbase, cancel_ipi_va, &[INSN_BTI_C, INSN_PACIBSP, 0xd100_83ff]);
        write_words(&mut kc, vbase, gicv2_shared_va, &[INSN_BTI_C, 0xb940_a808]);
        write_words(&mut kc, vbase, gicv2_banked_va, &[INSN_BTI_C, 0x5280_8008]);
        write_words(&mut kc, vbase, bsd_hook_va, &[encode_bl(bsd_hook_va, iofind_va)]);
        write_words(
            &mut kc,
            vbase,
            bsd_hook_va + 0x48,
            &[0xd000_0000, 0x9100_0000, 0x9400_1234, 0xd000_0008, 0xf940_0100, 0xb940_7008],
        );
        write_words(
            &mut kc,
            vbase,
            bsd_hook_va + 0x290,
            &[0xaa00_03e8, 0xaa14_03e0, INSN_NOP, 0x3500_4168, 0x3700_0119],
        );
        write_words(&mut kc, vbase, ign_va, &[INSN_BTI_C, INSN_PACIBSP, 0xd102_c3ff]);
        write_words(&mut kc, vbase, iotask_va + 0x9dc, &[0xf940_1100, 0x9280_0001, 0x5280_0002, 0x9400_0100]);
        write_words(&mut kc, vbase, shutdown_va + 0x6c, &[0xd295_8001, 0xf2bf_8461, 0xf2c0_00c1]);
        write_words(&mut kc, vbase, auth_va, &[INSN_BTI_C, INSN_PACIBSP, 0xd102_03ff]);
        write_words(&mut kc, vbase, apfs_mount_va + 0xe88, &[0xaa1b_03e0, 0x9400_0010, 0x3600_16c0, 0x5280_0039, 0xb940_6be8]);
        write_words(&mut kc, vbase, iopci_va + 0x368, &[0xb940_9268, 0x1212_7908, 0xb900_9268]);
        write_words(&mut kc, vbase, avp_late_va + 0x70, &[encode_bl(avp_late_va + 0x70, xart_start_va), 0x9000_1000, 0x9100_4000]);
        write_words(&mut kc, vbase, avp_late_va + 0x158, &[0xa943_7bfd, 0xa942_4ff4, 0xa941_57f6, 0xa8c4_5ff8, 0xd65f_0fff]);
        write_words(&mut kc, vbase, aks_sr_va, &[INSN_BTI_C, INSN_PACIBSP, 0xa9bd_57f6]);
        write_words(&mut kc, vbase, fptc_va, &[INSN_BTI_C, INSN_PACIBSP, 0xd100_c3ff]);
        write_words(&mut kc, vbase, fptc_va + 0x3c, &[0x5280_03c8]);
        write_words(&mut kc, vbase, fp_start_va, &[INSN_BTI_C, INSN_PACIBSP, 0xa9be_4ff4]);
        write_words(&mut kc, vbase, apnonce_va, &[INSN_BTI_C, INSN_PACIBSP, 0xd102_83ff]);
        write_words(&mut kc, vbase, img4_va + 0x44, &[0xaa13_03e0, 0x9400_3509, 0xb94c_faa8, 0x2a28_03e8, 0xb90c_faa8]);
        let hwc_words: Vec<u32> = HW_CRYPT_PROLOGUE_MASKED.iter().map(|&(v, _)| v).collect();
        write_words(&mut kc, vbase, hwc_va, &hwc_words);
        write_words(&mut kc, vbase, xart_init_va, &[INSN_BTI_C, INSN_PACIBSP, 0xd102_43ff]);
        write_words(&mut kc, vbase, xart_load_va, &[INSN_BTI_C, INSN_PACIBSP, 0xd101_c3ff]);
        write_words(&mut kc, vbase, xart_save_va, &[INSN_BTI_C, INSN_PACIBSP, 0xd101_83ff]);
        write_words(&mut kc, vbase, cc_start_va + 0x64, &[0xf849_c261, 0x9400_0020, 0x3500_2040, 0x9400_0030, 0x9400_0040]);
        write_words(&mut kc, vbase, cc_start_va + 0x418, &[0xd73f_0911, 0x3500_0280, 0x9101_83e0, 0x9101_63e2]);
        write_words(&mut kc, vbase, cc_start_va + 0x428, &[0x9280_0001, 0x9400_0050, 0x3500_0200, 0xd000_0100, 0x9100_0800]);

        // Populate all 17 masked ISA-compat patterns at disjoint VAs.
        let compat_pats: [&[(u32, u32); 9]; 17] = [
            &PAT_SLEH_SYNC_EC0_HOOK,
            &PAT_CS_VALIDATE_PAGE,
            &PAT_PE_FIQ_INIT,
            &PAT_SLEH_IRQ,
            &PAT_FIQ_ACK,
            &PAT_FIQ_FINISH,
            &PAT_GICV2_DEFERRED_IPI,
            &PAT_CLEANPOC_INTERNAL,
            &PAT_CLEANPOC_NOBARRIER,
            &PAT_WIMG_TO_PTE,
            &PAT_PMAP_SET_CACHE_ATTR,
            &PAT_PMAP_BATCH_CACHE_ATTR,
            &PAT_BZERO_PHYS_POST_A,
            &PAT_BZERO_PHYS_POST_B,
            &PAT_TLB_REGION_FULL,
            &PAT_TLB_REGION_PAGES,
            &PAT_LOW_RESET_VECTOR,
        ];
        for (i, pat) in compat_pats.iter().enumerate() {
            let base = impdef_base + 0x2000 + (i as u64) * 0x100;
            let words: Vec<u32> = pat.iter().map(|&(v, _)| v).collect();
            write_words(&mut kc, vbase, base, &words);
        }
        // Satisfy exact pre-patch anchors expected by isa_compat::apply_isa_compat_vma2_support.
        let pat_anchor = |idx: usize| impdef_base + 0x2000 + (idx as u64) * 0x100 + 12;
        write_words(&mut kc, vbase, pat_anchor(1), &[0x3400_03c0]); // cs_validate_page
        write_words(&mut kc, vbase, pat_anchor(6), &[0x3500_0242]); // gicv2_deferred_ipi
        write_words(
            &mut kc,
            vbase,
            pat_anchor(7) + 0x18,
            &[0xd347_fc21, 0xd50b_7e20, 0x9102_0000],
        );
        write_words(
            &mut kc,
            vbase,
            pat_anchor(8) + 0x14,
            &[0xd347_fc21, 0xd50b_7e20, 0x9102_0000],
        );
        write_words(&mut kc, vbase, pat_anchor(10), &[0x7100_5b3f, 0x54ff_f661, 0x7100_5adf, 0x54ff_f620]);
        write_words(&mut kc, vbase, pat_anchor(12), &[0x34ff_e4b9]);
        write_words(&mut kc, vbase, pat_anchor(13), &[0x34ff_e2b9]);
        write_words(&mut kc, vbase, pat_anchor(15), &[0x5400_0483]);

        kc
    }

    #[test]
    fn dynamic_resolver_handles_shifted_synthetic_filesets_and_fails_closed() {
        let vbase = 0xffff_fe00_0700_4000u64;
        let kc_a = make_synthetic_fileset_kc(vbase, 0);
        let kc_b = make_synthetic_fileset_kc(vbase, 0x2_c000);

        let prof_a = Vma2ResolvedProfile::resolve_full(&kc_a).unwrap();
        let prof_b = Vma2ResolvedProfile::resolve_full(&kc_b).unwrap();

        assert_eq!(prof_a.virt_base, vbase);
        assert_eq!(prof_b.virt_base, vbase);
        assert_ne!(prof_a.caves.fairplay_start_va, prof_b.caves.fairplay_start_va);
        assert_ne!(prof_a.caves.isa_compat_shim_va, prof_b.caves.isa_compat_shim_va);
        assert_eq!(prof_a.kvm_compat_sites.len(), 18);
        assert_eq!(prof_a.full_os_service_sites.len(), 10);
        assert_eq!(prof_a.fips_hmac_sites.len(), 3);
        assert!(prof_a.isa_compat.is_some());

        let full_plan = Vma2PatchPlan {
            apply_kvm_patches: true,
            full_os_patches: true,
            isa_compat: true,
            need_timebase_patch: true,
        };
        prof_a.validate_before_mutation(&kc_a, vbase, &full_plan).unwrap();
        prof_b.validate_before_mutation(&kc_b, vbase, &full_plan).unwrap();

        // Wrong virt_base must fail closed.
        assert!(prof_a
            .validate_before_mutation(&kc_a, vbase + 0x4000, &full_plan)
            .is_err());

        // Ambiguous _COMM_PAGE_USER_TIMEBASE must fail closed during resolution.
        let mut kc_dup = kc_a.clone();
        write_words(&mut kc_dup, vbase, prof_a.commpage_user_timebase_va + 0x40, &[INSN_MOV_W8_1, INSN_STRB_W8_X9_90]);
        let err = Vma2ResolvedProfile::resolve_full(&kc_dup).unwrap_err();
        assert!(err.contains("ambiguous"), "unexpected err: {err}");

        // Corrupted full-OS site must fail closed before mutation.
        let mut kc_corrupt = kc_a.clone();
        let target_site = &prof_a.full_os_service_sites[0];
        write_words(&mut kc_corrupt, vbase, target_site.va, &[0xdead_beef]);
        let err = prof_a
            .validate_before_mutation(&kc_corrupt, vbase, &full_plan)
            .unwrap_err();
        assert!(err.contains(target_site.label), "unexpected err: {err}");
    }

    #[test]
    fn optional_real_kernelcaches_resolve_dynamically() {
        let full_plan = Vma2PatchPlan {
            apply_kvm_patches: true,
            full_os_patches: true,
            isa_compat: true,
            need_timebase_patch: true,
        };

        if let Ok(p) = std::env::var("KIDO_VMA2_TEST_KC_26B131") {
            let kc = std::fs::read(&p).expect("read KIDO_VMA2_TEST_KC_26B131");
            let prof = Vma2ResolvedProfile::resolve_full(&kc).expect("resolve 26B131");
            prof.validate_before_mutation(&kc, prof.virt_base, &full_plan)
                .expect("validate 26B131");

            // Ground-truth parity assertions for 26B131.
            assert_eq!(prof.virt_base, 0xffff_fe00_0700_4000);
            assert_eq!(prof.caves.fairplay_start_va, 0xffff_fe00_08c6_2a58);
            assert_eq!(prof.caves.timebase_cave_va, 0xffff_fe00_08c7_0000);
            assert_eq!(prof.caves.isa_compat_shim_va, 0xffff_fe00_08d8_0000);
            assert_eq!(prof.commpage_user_timebase_va, 0xffff_fe00_0a0b_7034);
            let compat = prof.isa_compat.expect("26B131 isa_compat");
            assert_eq!(compat.sleh_sync_ec0_hook_va, 0xffff_fe00_0a0a_450c);
            assert_eq!(compat.el0_sync_vector_va, 0xffff_fe00_09ec_8400);
            assert_eq!(compat.cs_validate_page_va, 0xffff_fe00_0a52_fe20);
            assert_eq!(compat.gicv2_cancel_deferred_ipi_va, 0xffff_fe00_07fb_1408);
            assert_eq!(compat.tlb_region_pages_va, 0xffff_fe00_0a08_25f0);
            assert_eq!(compat.low_reset_vector_va, 0xffff_fe00_09ed_0400);
        }

        if let Ok(p) = std::env::var("KIDO_VMA2_TEST_KC_26C91") {
            let kc = std::fs::read(&p).expect("read KIDO_VMA2_TEST_KC_26C91");
            let prof = Vma2ResolvedProfile::resolve_full(&kc).expect("resolve 26C91");
            prof.validate_before_mutation(&kc, prof.virt_base, &full_plan)
                .expect("validate 26C91");

            assert_eq!(prof.virt_base, 0xffff_fe00_0700_4000);
            assert_eq!(prof.caves.fairplay_start_va, 0xffff_fe00_08c9_05e8);
            assert_eq!(prof.kvm_compat_sites.len(), 18);
            assert_eq!(prof.full_os_service_sites.len(), 10);
            assert_eq!(prof.fips_hmac_sites.len(), 3);
            let compat = prof.isa_compat.expect("26C91 isa_compat");
            assert_eq!(compat.el0_sync_vector_va, 0xffff_fe00_09f0_0400);
            assert_eq!(compat.low_reset_vector_va, 0xffff_fe00_09f0_8400);
        }
    }
}
