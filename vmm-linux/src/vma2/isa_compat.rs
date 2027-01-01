//! Capability-driven ARMv8.2-A non-PAuth offline translator, EL1 shim injector,
//! and verified GICv2 / cache-coherency / WIMG kernelcache patchers for `vma2`.
//!
//! Every binary patch verifies the expected pre-patch instruction word(s) and
//! fails closed with a diagnostic error on mismatch.

use std::path::Path;

use vma2_xlate::a76::{verify_bytes, ExecSpace};
use vma2_xlate::macho::rewrite_macho_text_exec;

use crate::boot::GicVersion;
use crate::vma2::macho::find_fileset_symbol;
use crate::vma2::profile::{Vma2ResolvedProfile, ISA_COMPAT_SHIM_BUDGET};

const KSHIM_MAGIC: &[u8; 8] = b"KIDOEL1\0";
const KSHIM_VERSION: u32 = 2;
const KSHIM_HEADER_LEN: usize = 48;
const KSHIM_REQUIRED_SLOTS: u32 = 13;
const SHIM_REGION_SIZE: usize = ISA_COMPAT_SHIM_BUDGET;
const DISPATCH_LEN: usize = 40;

/// Host ARM64 ISA capabilities driving non-PAuth ARMv8.2-A translation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostIsaCaps {
    pub has_pauth: bool,
}

impl HostIsaCaps {
    #[inline]
    pub const fn needs_isa_compat(self) -> bool {
        !self.has_pauth
    }
}

/// Loads a pure-ARMv8.0-A EL1 shim container built from `vmm-linux/vma2-xlate/el1_shim`.
fn read_el1_shim_blob(el1_shim_override: Option<&Path>) -> Result<Vec<u8>, String> {
    let path = el1_shim_override.ok_or_else(|| {
        "ISA-compat mode on non-PAuth ARMv8.2 hosts requires --vma2-el1-shim <path> \
         (build from source with `make -C vmm-linux/vma2-xlate/el1_shim vma2-26c91`)"
            .to_string()
    })?;
    std::fs::read(path).map_err(|e| format!("read --vma2-el1-shim '{}': {e}", path.display()))
}

/// Fixed entry-table slot indices at `SHIM_VA + slot * 4`.
const SLOT_EL0_SYNC_FAST_PATH: u32 = 1;
const SLOT_PLATFORM_FIQ: u32 = 2;
const SLOT_PLATFORM_IRQ: u32 = 3;
const SLOT_PLATFORM_ACK: u32 = 4;
const SLOT_PLATFORM_FINISH: u32 = 5;
const SLOT_GICV2_SHARED: u32 = 6;
const SLOT_GICV2_BANKED: u32 = 7;
const SLOT_CLEAN_POC: u32 = 8;
const SLOT_CLEAN_POC_NOBARRIER: u32 = 9;
const SLOT_WIMG_TO_PTE: u32 = 10;
const SLOT_BZERO_PHYS_POST: u32 = 11;
const SLOT_SECONDARY_RESET_POC: u32 = 12;

const INSN_NOP: u32 = 0xd503_201f;
const INSN_BTI_C: u32 = 0xd503_245f;
const INSN_PACIBSP: u32 = 0xd503_237f;
const INSN_MOV_W0_0: u32 = 0x5280_0000;
const INSN_RET: u32 = 0xd65f_03c0;

#[derive(Debug, Clone, Copy)]
pub struct KshimBlob<'a> {
    pub shim_va: u64,
    pub entry_slots: u32,
    pub kernel_uuid: [u8; 16],
    pub support: &'a [u8],
    pub dispatch: &'a [u8],
}

fn format_uuid(u: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
        u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
    )
}

impl<'a> KshimBlob<'a> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, String> {
        if raw.len() < KSHIM_HEADER_LEN {
            return Err(format!(
                "EL1 shim container truncated ({} < {KSHIM_HEADER_LEN} bytes)",
                raw.len()
            ));
        }
        if &raw[0..8] != KSHIM_MAGIC {
            return Err("invalid EL1 shim container magic (expected KIDOEL1\\0)".to_string());
        }
        let version = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if version != KSHIM_VERSION {
            return Err(format!(
                "unsupported EL1 shim container version {version} (expected {KSHIM_VERSION})"
            ));
        }
        let entry_slots = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        if entry_slots != KSHIM_REQUIRED_SLOTS {
            return Err(format!(
                "EL1 shim entry table has {entry_slots} slots (expected exactly {KSHIM_REQUIRED_SLOTS})"
            ));
        }
        let shim_va = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        if (shim_va & 3) != 0 {
            return Err(format!("EL1 shim VA {shim_va:#x} is not 4-byte aligned"));
        }
        let support_len = u32::from_le_bytes(raw[24..28].try_into().unwrap()) as usize;
        let dispatch_len = u32::from_le_bytes(raw[28..32].try_into().unwrap()) as usize;
        let kernel_uuid: [u8; 16] = raw[32..48].try_into().unwrap();
        if kernel_uuid == [0u8; 16] {
            return Err("EL1 shim container missing kernel LC_UUID binding (all-zero)".to_string());
        }
        if support_len == 0
            || support_len > SHIM_REGION_SIZE
            || (support_len & 3) != 0
            || support_len < (entry_slots as usize) * 4
        {
            return Err(format!(
                "invalid EL1 shim support size {support_len} (max {SHIM_REGION_SIZE})"
            ));
        }
        if dispatch_len != DISPATCH_LEN {
            return Err(format!(
                "invalid EL1 shim dispatch size {dispatch_len} (expected {DISPATCH_LEN})"
            ));
        }
        let total = KSHIM_HEADER_LEN
            .checked_add(support_len)
            .and_then(|v| v.checked_add(dispatch_len))
            .ok_or_else(|| "EL1 shim container size overflow".to_string())?;
        if raw.len() != total {
            return Err(format!(
                "EL1 shim container length mismatch: {} bytes (expected {total})",
                raw.len()
            ));
        }

        let support = &raw[KSHIM_HEADER_LEN..KSHIM_HEADER_LEN + support_len];
        let dispatch = &raw[KSHIM_HEADER_LEN + support_len..total];

        let sup_ver = verify_bytes(support, ExecSpace::Kernel);
        if !sup_ver.is_clean() {
            return Err(format!(
                "EL1 shim support blob contains {} forbidden ARMv8.3+ instruction(s) (first at +{:#x}: {:#010x})",
                sup_ver.remaining_rewritable,
                sup_ver.first_remaining_offset.unwrap_or(0),
                sup_ver.first_remaining_word.unwrap_or(0)
            ));
        }
        let disp_ver = verify_bytes(dispatch, ExecSpace::Kernel);
        if !disp_ver.is_clean() {
            return Err(format!(
                "EL1 shim dispatch blob contains {} forbidden ARMv8.3+ instruction(s) (first at +{:#x}: {:#010x})",
                disp_ver.remaining_rewritable,
                disp_ver.first_remaining_offset.unwrap_or(0),
                disp_ver.first_remaining_word.unwrap_or(0)
            ));
        }

        Ok(Self {
            shim_va,
            entry_slots,
            kernel_uuid,
            support,
            dispatch,
        })
    }

    pub fn slot_va(&self, slot: u32) -> Result<u64, String> {
        if slot >= self.entry_slots {
            return Err(format!(
                "EL1 shim slot {slot} out of range (slots={})",
                self.entry_slots
            ));
        }
        self.shim_va
            .checked_add(u64::from(slot) * 4)
            .ok_or_else(|| "EL1 shim slot VA overflow".to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IsaCompatPatchSummary {
    pub text_exec_rewritten: u64,
    pub shim_support_bytes: usize,
    pub gicv2_hooks_applied: bool,
    pub verified_sites: usize,
}

fn va_to_fo(kc_len: usize, kc_virt_base: u64, va: u64, byte_len: usize, label: &str) -> Result<usize, String> {
    let rel = va.checked_sub(kc_virt_base).ok_or_else(|| {
        format!("{label}: VA {va:#x} below kernelcache base {kc_virt_base:#x}")
    })?;
    let fo = usize::try_from(rel)
        .map_err(|_| format!("{label}: offset {rel:#x} exceeds usize"))?;
    if (fo & 3) != 0 {
        return Err(format!("{label}: unaligned VA {va:#x}"));
    }
    if fo.checked_add(byte_len).is_none_or(|end| end > kc_len) {
        return Err(format!(
            "{label}: VA {va:#x} (+{byte_len} bytes) outside kernelcache ({kc_len} bytes)"
        ));
    }
    Ok(fo)
}

fn read_u32_va(kc: &[u8], kc_virt_base: u64, va: u64, label: &str) -> Result<u32, String> {
    let fo = va_to_fo(kc.len(), kc_virt_base, va, 4, label)?;
    Ok(u32::from_le_bytes(kc[fo..fo + 4].try_into().unwrap()))
}

fn verify_words(
    kc: &[u8],
    kc_virt_base: u64,
    label: &str,
    va: u64,
    expect: &[u32],
) -> Result<usize, String> {
    let fo = va_to_fo(kc.len(), kc_virt_base, va, expect.len() * 4, label)?;
    for (idx, &exp) in expect.iter().enumerate() {
        let off = fo + idx * 4;
        let got = u32::from_le_bytes(kc[off..off + 4].try_into().unwrap());
        if got != exp {
            let word_va = va + (idx as u64) * 4;
            return Err(format!(
                "{label}: pre-patch mismatch at {word_va:#x}: expected {exp:#010x}, found {got:#010x}"
            ));
        }
    }
    Ok(fo)
}

fn patch_words_verified(
    kc: &mut [u8],
    kc_virt_base: u64,
    label: &str,
    va: u64,
    expect: &[u32],
    replace: &[u32],
) -> Result<(), String> {
    if expect.len() != replace.len() {
        return Err(format!(
            "{label}: expect len {} != replace len {}",
            expect.len(),
            replace.len()
        ));
    }
    let fo = verify_words(kc, kc_virt_base, label, va, expect)?;
    for (idx, &rep) in replace.iter().enumerate() {
        let off = fo + idx * 4;
        kc[off..off + 4].copy_from_slice(&rep.to_le_bytes());
    }
    Ok(())
}

pub fn encode_a64_branch(src_va: u64, dst_va: u64, link: bool) -> Result<u32, String> {
    if ((src_va | dst_va) & 3) != 0 {
        return Err(format!(
            "unaligned A64 branch {src_va:#x} -> {dst_va:#x}"
        ));
    }
    let delta = (dst_va as i128) - (src_va as i128);
    if !(-(1i128 << 27)..(1i128 << 27)).contains(&delta) {
        return Err(format!(
            "A64 branch {src_va:#x} -> {dst_va:#x} out of +-128 MiB range (delta={delta:#x})"
        ));
    }
    let imm26 = ((delta >> 2) as u32) & 0x03ff_ffff;
    let op = if link { 0x9400_0000 } else { 0x1400_0000 };
    Ok(op | imm26)
}

fn patch_branch_verified(
    kc: &mut [u8],
    kc_virt_base: u64,
    label: &str,
    va: u64,
    expect: u32,
    dst_va: u64,
    link: bool,
) -> Result<(), String> {
    let insn = encode_a64_branch(va, dst_va, link)?;
    patch_words_verified(kc, kc_virt_base, label, va, &[expect], &[insn])
}

/// Applies the full non-PAuth ARMv8.2-A translation, EL1 shim injection,
/// GICv2 interrupt bindings, dynamic 64-byte cache-line PoC / WIMG coherency,
/// and TLBI-range patches to a `vma2` kernelcache in place using dynamically
/// resolved kernelcache anchors.
///
/// Fails closed if any expected instruction word or symbol does not match.
pub fn apply_isa_compat_vma2_support(
    kc: &mut [u8],
    kc_virt_base: u64,
    profile: &Vma2ResolvedProfile,
    gic_version: GicVersion,
    el1_shim_override: Option<&Path>,
) -> Result<IsaCompatPatchSummary, String> {
    let compat = profile
        .isa_compat
        .ok_or_else(|| "ISA-compat translation requires resolved anchor table".to_string())?;
    let expected_shim_va = profile.caves.isa_compat_shim_va;

    let shim_raw = read_el1_shim_blob(el1_shim_override)?;
    let shim = KshimBlob::parse(&shim_raw)?;
    if shim.shim_va != expected_shim_va {
        return Err(format!(
            "EL1 shim linked for {:#x}, expected {expected_shim_va:#x} (pass --vma2-el1-shim built for this kernelcache)",
            shim.shim_va
        ));
    }
    match profile.uuid {
        Some(kc_uuid) if kc_uuid == shim.kernel_uuid => {}
        Some(kc_uuid) => {
            return Err(format!(
                "EL1 shim built for kernel LC_UUID {}, but kernelcache LC_UUID is {} (pass --vma2-el1-shim built for this kernelcache)",
                format_uuid(&shim.kernel_uuid),
                format_uuid(&kc_uuid),
            ));
        }
        None => {
            return Err(format!(
                "kernelcache missing LC_UUID required to verify EL1 shim binding ({})",
                format_uuid(&shim.kernel_uuid),
            ));
        }
    }

    // 1. Offline 1:1 ARMv8.3+ -> ARMv8.2-A rewrite across __TEXT_EXEC with full verification.
    let xlate_report = rewrite_macho_text_exec(kc, ExecSpace::Kernel)
        .map_err(|e| format!("ISA-compat __TEXT_EXEC rewrite failed: {e}"))?;
    let mut verified_sites = 0usize;

    // 2. Stub FairPlayIOKit entry canonically at +0 (matching full-OS and
    //    timebase guards) so its cipher body at expected_shim_va is never executed,
    //    then copy the verified EL1 shim + GICv2 + cache-ops binary into the 16 KiB RX cave.
    patch_words_verified(
        kc,
        kc_virt_base,
        "FairPlayIOKit::start",
        profile.caves.fairplay_start_va,
        &[INSN_BTI_C, INSN_PACIBSP, 0xa9be_4ff4],
        &[INSN_BTI_C, INSN_MOV_W0_0, INSN_RET],
    )?;
    verified_sites += 1;

    let cave_fo = va_to_fo(
        kc.len(),
        kc_virt_base,
        shim.shim_va,
        SHIM_REGION_SIZE,
        "EL1 shim RX cave",
    )?;
    kc[cave_fo..cave_fo + shim.support.len()].copy_from_slice(shim.support);
    for off in (cave_fo + shim.support.len()..cave_fo + SHIM_REGION_SIZE).step_by(4) {
        kc[off..off + 4].copy_from_slice(&INSN_NOP.to_le_bytes());
    }

    // 3. Hook sleh_synchronous EC=0 (40-byte dispatch block) and EL0_SYNC vector fast-path.
    let disp_fo = va_to_fo(
        kc.len(),
        kc_virt_base,
        compat.sleh_sync_ec0_hook_va,
        DISPATCH_LEN,
        "sleh_synchronous EC=0",
    )?;
    let ec0_w = read_u32_va(
        kc,
        kc_virt_base,
        compat.sleh_sync_ec0_hook_va,
        "sleh_synchronous EC=0",
    )?;
    if (ec0_w & 0x9f00_001f) != 0x9000_0008 {
        return Err(format!(
            "sleh_synchronous EC=0: unexpected opening instruction at {:#x}: {ec0_w:#010x}",
            compat.sleh_sync_ec0_hook_va
        ));
    }
    kc[disp_fo..disp_fo + DISPATCH_LEN].copy_from_slice(shim.dispatch);
    verified_sites += 1;

    let el0_vec_w = read_u32_va(
        kc,
        kc_virt_base,
        compat.el0_sync_vector_va,
        "EL0_SYNC vector",
    )?;
    if (el0_vec_w & 0xfc00_0000) != 0x1400_0000 {
        return Err(format!(
            "EL0_SYNC vector: expected B instruction at {:#x}, found {el0_vec_w:#010x}",
            compat.el0_sync_vector_va
        ));
    }
    patch_branch_verified(
        kc,
        kc_virt_base,
        "EL0_SYNC vector",
        compat.el0_sync_vector_va,
        el0_vec_w,
        shim.slot_va(SLOT_EL0_SYNC_FAST_PATH)?,
        false,
    )?;
    verified_sites += 1;

    // 4. Allow lazily rewritten EL0 arm64e code pages in cs_validate_page.
    patch_words_verified(
        kc,
        kc_virt_base,
        "cs_validate_page",
        compat.cs_validate_page_va,
        &[0x3400_03c0],
        &[0x1400_001e],
    )?;
    verified_sites += 1;

    // 5. GICv2 bindings (only when host KVM provides VGICv2).
    let gicv2_hooks_applied = gic_version == GicVersion::V2;
    if gicv2_hooks_applied {
        patch_branch_verified(
            kc,
            kc_virt_base,
            "PE FIQ init (GICv2)",
            compat.pe_fiq_init_va,
            0xd538_00a8,
            shim.slot_va(SLOT_PLATFORM_FIQ)?,
            false,
        )?;
        let sleh_irq_w = read_u32_va(kc, kc_virt_base, compat.sleh_irq_va, "sleh_irq (GICv2)")?;
        if (sleh_irq_w & 0x9f00_001f) != 0x9000_0008 {
            return Err(format!(
                "sleh_irq (GICv2): unexpected ADRP x8 at {:#x}: {sleh_irq_w:#010x}",
                compat.sleh_irq_va
            ));
        }
        patch_branch_verified(
            kc,
            kc_virt_base,
            "sleh_irq (GICv2)",
            compat.sleh_irq_va,
            sleh_irq_w,
            shim.slot_va(SLOT_PLATFORM_IRQ)?,
            false,
        )?;
        patch_branch_verified(
            kc,
            kc_virt_base,
            "sleh_fiq ack (GICv2)",
            compat.fiq_ack_va,
            0xd538_c814,
            shim.slot_va(SLOT_PLATFORM_ACK)?,
            true,
        )?;
        patch_branch_verified(
            kc,
            kc_virt_base,
            "sleh_fiq finish (GICv2)",
            compat.fiq_finish_va,
            0xd518_c834,
            shim.slot_va(SLOT_PLATFORM_FINISH)?,
            true,
        )?;

        let shared_va = find_fileset_symbol(
            kc,
            None,
            "__ZN13AppleARMGICv219initSharedInterfaceEv",
        )?;
        patch_branch_verified(
            kc,
            kc_virt_base,
            "AppleARMGICv2::initSharedInterface",
            shared_va + 4,
            0xb940_a808,
            shim.slot_va(SLOT_GICV2_SHARED)?,
            false,
        )?;

        let banked_va = find_fileset_symbol(
            kc,
            None,
            "__ZN13AppleARMGICv219initBankedInterfaceEv",
        )?;
        patch_branch_verified(
            kc,
            kc_virt_base,
            "AppleARMGICv2::initBankedInterface",
            banked_va + 4,
            0x5280_8008,
            shim.slot_va(SLOT_GICV2_BANKED)?,
            false,
        )?;

        // Deferred IPI on AppleARMGICv2: dispatch immediate SGI #1 instead of panicking.
        patch_words_verified(
            kc,
            kc_virt_base,
            "AppleARMGICv2 deferred IPI",
            compat.gicv2_deferred_ipi_va,
            &[0x3500_0242],
            &[INSN_NOP],
        )?;
        // Verify AppleARMGICv2::cancelDeferredIPI entry starts with BTI/PAC or stack setup before stubbing.
        let cancel_word = read_u32_va(
            kc,
            kc_virt_base,
            compat.gicv2_cancel_deferred_ipi_va,
            "AppleARMGICv2::cancelDeferredIPI",
        )?;
        if cancel_word != 0xd503_245f && cancel_word != 0xd503_237f && cancel_word != 0xd100_83ff {
            return Err(format!(
                "AppleARMGICv2::cancelDeferredIPI: unexpected pre-patch word at {:#x}: {cancel_word:#010x}",
                compat.gicv2_cancel_deferred_ipi_va
            ));
        }
        patch_words_verified(
            kc,
            kc_virt_base,
            "AppleARMGICv2::cancelDeferredIPI",
            compat.gicv2_cancel_deferred_ipi_va,
            &[cancel_word],
            &[INSN_RET],
        )?;
        verified_sites += 8;
    }

    // 6. Dynamic 64-byte D-cache PoC maintenance, WIMG non-WB coherency,
    //    bzero_phys post-clean, and TLBI-range fallback to page/ASID invalidation.
    verify_words(
        kc,
        kc_virt_base,
        "CleanPoC_DcacheRegion_internal anchor",
        compat.cleanpoc_internal_va + 0x18,
        &[0xd347_fc21, 0xd50b_7e20, 0x9102_0000],
    )?;
    verify_words(
        kc,
        kc_virt_base,
        "CleanPoC_DcacheRegion_internal head",
        compat.cleanpoc_internal_va,
        &[0xd503_3f9f, 0xd280_0fe9],
    )?;
    patch_branch_verified(
        kc,
        kc_virt_base,
        "CleanPoC_DcacheRegion_internal",
        compat.cleanpoc_internal_va,
        0xd503_3f9f,
        shim.slot_va(SLOT_CLEAN_POC)?,
        false,
    )?;

    verify_words(
        kc,
        kc_virt_base,
        "CleanPoC_DcacheRegion_nobarrier anchor",
        compat.cleanpoc_nobarrier_va + 0x14,
        &[0xd347_fc21, 0xd50b_7e20, 0x9102_0000],
    )?;
    patch_branch_verified(
        kc,
        kc_virt_base,
        "CleanPoC_DcacheRegion_nobarrier",
        compat.cleanpoc_nobarrier_va,
        0xd280_0fe9,
        shim.slot_va(SLOT_CLEAN_POC_NOBARRIER)?,
        false,
    )?;

    verify_words(
        kc,
        kc_virt_base,
        "_wimg_to_pte prologue",
        compat.wimg_to_pte_va,
        &[0xaa00_03e8, 0xd280_0380, 0xf2e0_0c00, 0x1200_1d08],
    )?;
    patch_branch_verified(
        kc,
        kc_virt_base,
        "_wimg_to_pte",
        compat.wimg_to_pte_va,
        0xaa00_03e8,
        shim.slot_va(SLOT_WIMG_TO_PTE)?,
        false,
    )?;

    patch_words_verified(
        kc,
        kc_virt_base,
        "_pmap_set_cache_attributes_priv",
        compat.pmap_set_cache_attr_va,
        &[0x7100_5b3f, 0x54ff_f661, 0x7100_5adf, 0x54ff_f620],
        &[0x721e_073f, 0x54ff_f660, INSN_NOP, INSN_NOP],
    )?;
    patch_words_verified(
        kc,
        kc_virt_base,
        "_pmap_batch_set_cache_attributes_internal",
        compat.pmap_batch_cache_attr_va,
        &[0x7100_5aff, 0x7a56_0b24, 0x1a9f_07e8],
        &[0x721e_06ff, 0x1a9f_07e8, INSN_NOP],
    )?;
    patch_branch_verified(
        kc,
        kc_virt_base,
        "_bzero_phys_internal post A",
        compat.bzero_phys_post_a_va,
        0x34ff_e4b9,
        shim.slot_va(SLOT_BZERO_PHYS_POST)?,
        false,
    )?;
    patch_branch_verified(
        kc,
        kc_virt_base,
        "_bzero_phys_internal post B",
        compat.bzero_phys_post_b_va,
        0x34ff_e2b9,
        shim.slot_va(SLOT_BZERO_PHYS_POST)?,
        false,
    )?;
    patch_words_verified(
        kc,
        kc_virt_base,
        "flush_mmu_tlb_region_asid_async threshold",
        compat.tlb_region_full_va,
        &[0xf148_015f],
        &[0xf104_015f],
    )?;
    patch_words_verified(
        kc,
        kc_virt_base,
        "flush_mmu_tlb_region_asid_async loop",
        compat.tlb_region_pages_va,
        &[0x5400_0483],
        &[0x1400_0024],
    )?;
    patch_branch_verified(
        kc,
        kc_virt_base,
        "LowResetVectorBase MMU-off PoC clean",
        compat.low_reset_vector_va,
        0xd510_109f,
        shim.slot_va(SLOT_SECONDARY_RESET_POC)?,
        false,
    )?;
    verified_sites += 10;

    // 7. Avoid IOResources 30s stalls waiting for disabled FairPlayIOKit and absent
    //    AppleVirtualPlatformSealedRegisters / SecureRoot services.
    let fp_crypter_va = find_fileset_symbol(
        kc,
        Some("com.apple.IOTextEncryptionFamily"),
        "__ZN24AppleFairplayTextCrypter5startEP9IOService",
    )?;
    verify_words(
        kc,
        kc_virt_base,
        "AppleFairplayTextCrypter::start timeout anchor",
        fp_crypter_va + 0x3c,
        &[0x5280_03c8],
    )?;
    verify_words(
        kc,
        kc_virt_base,
        "AppleFairplayTextCrypter::start prologue",
        fp_crypter_va,
        &[0xd503_245f, 0xd503_237f, 0xd100_c3ff],
    )?;
    patch_words_verified(
        kc,
        kc_virt_base,
        "AppleFairplayTextCrypter::start",
        fp_crypter_va + 4,
        &[0xd503_237f, 0xd100_c3ff],
        &[INSN_MOV_W0_0, INSN_RET],
    )?;

    let avp_late_va = find_fileset_symbol(
        kc,
        Some("com.apple.driver.AppleVPKeyStore"),
        "_avp_late_init",
    )?;
    let avp_epilogue_va = avp_late_va + 0x158;
    verify_words(
        kc,
        kc_virt_base,
        "_avp_late_init epilogue",
        avp_epilogue_va,
        &[0xa943_7bfd, 0xa942_4ff4],
    )?;
    let epi_ret = read_u32_va(kc, kc_virt_base, avp_epilogue_va + 0x10, "_avp_late_init ret")?;
    if epi_ret != INSN_RET && epi_ret != 0xd65f_0fff {
        return Err(format!(
            "_avp_late_init epilogue ret mismatch at {:#x}: {epi_ret:#010x}",
            avp_epilogue_va + 0x10
        ));
    }
    let avp_skip_w = read_u32_va(
        kc,
        kc_virt_base,
        avp_late_va + 0x74,
        "_avp_late_init skip SealedRegisters wait",
    )?;
    if (avp_skip_w & 0x9f00_001f) != 0x9000_0000 {
        return Err(format!(
            "_avp_late_init: unexpected ADRP x0 at {:#x}: {avp_skip_w:#010x}",
            avp_late_va + 0x74
        ));
    }
    patch_branch_verified(
        kc,
        kc_virt_base,
        "_avp_late_init skip SealedRegisters wait",
        avp_late_va + 0x74,
        avp_skip_w,
        avp_epilogue_va,
        false,
    )?;

    let secure_root_va = find_fileset_symbol(
        kc,
        Some("com.apple.driver.AppleVPKeyStore"),
        "__ZN13AppleKeyStore10secureRootEv",
    )?;
    verify_words(
        kc,
        kc_virt_base,
        "AppleKeyStore::secureRoot prologue",
        secure_root_va,
        &[0xd503_245f, 0xd503_237f, 0xa9bd_57f6],
    )?;
    patch_words_verified(
        kc,
        kc_virt_base,
        "AppleKeyStore::secureRoot",
        secure_root_va + 4,
        &[0xd503_237f, 0xa9bd_57f6],
        &[INSN_MOV_W0_0, INSN_RET],
    )?;
    verified_sites += 3;

    Ok(IsaCompatPatchSummary {
        text_exec_rewritten: xlate_report.stats.total_rewritten(),
        shim_support_bytes: shim.support.len(),
        gicv2_hooks_applied,
        verified_sites,
    })
}

/// Translates an in-memory `arm64e` `AuxKC` (`MH_FILESET`) `__TEXT_EXEC` segment
/// in place for non-PAuth ARMv8.2-A hosts and verifies zero forbidden ARMv8.3+
/// instructions remain.
pub fn translate_auxkc(auxkc: &mut [u8]) -> Result<u64, String> {
    let report = rewrite_macho_text_exec(auxkc, ExecSpace::Kernel)
        .map_err(|e| format!("ISA-compat AuxKC __TEXT_EXEC rewrite failed: {e}"))?;
    if !report.header.is_fileset() {
        return Err(format!(
            "ISA-compat AuxKC expected MH_FILESET (12), got filetype {}",
            report.header.filetype
        ));
    }
    Ok(report.stats.total_rewritten())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_isa_caps_derives_isa_compat_from_pauth() {
        assert!(HostIsaCaps { has_pauth: false }.needs_isa_compat());
        assert!(!HostIsaCaps { has_pauth: true }.needs_isa_compat());
    }

    fn make_synthetic_kshim_blob(shim_va: u64, uuid: [u8; 16]) -> Vec<u8> {
        let mut support = Vec::new();
        for _ in 0..KSHIM_REQUIRED_SLOTS {
            support.extend_from_slice(&INSN_NOP.to_le_bytes());
        }
        support.extend_from_slice(&INSN_RET.to_le_bytes());
        let mut dispatch = Vec::new();
        for _ in 0..(DISPATCH_LEN / 4) {
            dispatch.extend_from_slice(&INSN_NOP.to_le_bytes());
        }
        let mut blob = Vec::with_capacity(KSHIM_HEADER_LEN + support.len() + dispatch.len());
        blob.extend_from_slice(KSHIM_MAGIC);
        blob.extend_from_slice(&KSHIM_VERSION.to_le_bytes());
        blob.extend_from_slice(&KSHIM_REQUIRED_SLOTS.to_le_bytes());
        blob.extend_from_slice(&shim_va.to_le_bytes());
        blob.extend_from_slice(&(support.len() as u32).to_le_bytes());
        blob.extend_from_slice(&(dispatch.len() as u32).to_le_bytes());
        blob.extend_from_slice(&uuid);
        blob.extend_from_slice(&support);
        blob.extend_from_slice(&dispatch);
        blob
    }

    #[test]
    fn kshim_parser_validates_slots_uuid_and_requires_explicit_shim_path() {
        let uuid = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00,
        ];
        let blob = make_synthetic_kshim_blob(0xffff_fe00_08da_c000, uuid);
        let shim = KshimBlob::parse(&blob).unwrap();
        assert_eq!(shim.shim_va & 3, 0);
        assert_eq!(shim.entry_slots, KSHIM_REQUIRED_SLOTS);
        assert_eq!(
            format_uuid(&shim.kernel_uuid),
            "11223344-5566-7788-99aa-bbccddeeff00"
        );
        assert!(shim.support.len() <= SHIM_REGION_SIZE);
        assert_eq!(shim.dispatch.len(), DISPATCH_LEN);
        assert_eq!(shim.slot_va(SLOT_EL0_SYNC_FAST_PATH).unwrap(), shim.shim_va + 4);
        assert_eq!(shim.slot_va(SLOT_BZERO_PHYS_POST).unwrap(), shim.shim_va + 44);
        assert_eq!(shim.slot_va(SLOT_SECONDARY_RESET_POC).unwrap(), shim.shim_va + 48);
        assert!(shim.slot_va(KSHIM_REQUIRED_SLOTS).is_err());

        let missing_err = read_el1_shim_blob(None).unwrap_err();
        assert!(missing_err.contains("--vma2-el1-shim"));
    }

    #[test]
    fn kshim_parser_rejects_bad_magic_version_slots_uuid_and_forbidden_instructions() {
        let default_blob = make_synthetic_kshim_blob(0xffff_fe00_08da_c000, [0x42u8; 16]);
        let mut bad_magic = default_blob.clone();
        bad_magic[0] = b'X';
        assert!(KshimBlob::parse(&bad_magic).is_err());

        // Reject legacy v1 header version.
        let mut bad_ver = default_blob.clone();
        bad_ver[8..12].copy_from_slice(&1u32.to_le_bytes());
        assert!(KshimBlob::parse(&bad_ver).is_err());

        // Reject slot counts != 13 so slot 12 (DC CIVAC reset hook) can never be dropped.
        let mut bad_slots = default_blob.clone();
        bad_slots[12..16].copy_from_slice(&12u32.to_le_bytes());
        assert!(KshimBlob::parse(&bad_slots).is_err());

        // Reject all-zero kernel UUID.
        let mut zero_uuid = default_blob.clone();
        zero_uuid[32..48].fill(0);
        assert!(KshimBlob::parse(&zero_uuid).is_err());

        // Inject a PAC instruction (RETAA = 0xD65F0BFF) into support payload; must fail closed.
        let mut with_pac = default_blob;
        with_pac[KSHIM_HEADER_LEN..KSHIM_HEADER_LEN + 4]
            .copy_from_slice(&0xd65f_0bffu32.to_le_bytes());
        assert!(KshimBlob::parse(&with_pac).is_err());
    }

    #[test]
    fn encode_a64_branch_matches_expected_opcodes_and_bounds() {
        // Forward +16 bytes -> imm26 = 4
        assert_eq!(
            encode_a64_branch(0xffff_fe00_09ec_8400, 0xffff_fe00_09ec_8410, false).unwrap(),
            0x1400_0004
        );
        // Backward -4 bytes with link -> imm26 = 0x03ff_ffff
        assert_eq!(
            encode_a64_branch(0xffff_fe00_09ec_8404, 0xffff_fe00_09ec_8400, true).unwrap(),
            0x97ff_ffff
        );
        // Out of +-128 MiB range must fail closed.
        assert!(encode_a64_branch(0x1000, 0x1000 + (1 << 27), false).is_err());
    }

    #[test]
    fn patch_words_verified_fails_closed_without_partial_write() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0x1111_1111u32.to_le_bytes());
        buf.extend_from_slice(&0x2222_2222u32.to_le_bytes());
        let err = patch_words_verified(
            &mut buf,
            0x1000,
            "test-site",
            0x1000,
            &[0x1111_1111, 0x9999_9999],
            &[INSN_NOP, INSN_RET],
        )
        .unwrap_err();
        assert!(err.contains("pre-patch mismatch"));
        // First word must remain untouched when second word fails verification.
        assert_eq!(u32::from_le_bytes(buf[0..4].try_into().unwrap()), 0x1111_1111);
    }

    #[test]
    fn translate_auxkc_rewrites_pauth_instructions_and_rejects_non_fileset() {
        let mut buf = vec![0u8; 0x8000];
        // Minimal 64-bit ARM64E MH_FILESET with one __TEXT_EXEC segment at fileoff 0x4000.
        buf[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes()); // MH_MAGIC_64
        buf[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
        buf[8..12].copy_from_slice(&0xc000_0002u32.to_le_bytes()); // CPU_SUBTYPE_ARM64E | kernel
        buf[12..16].copy_from_slice(&12u32.to_le_bytes()); // MH_FILESET
        buf[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds
        buf[20..24].copy_from_slice(&72u32.to_le_bytes()); // sizeofcmds
        let sc = 32usize;
        buf[sc..sc + 4].copy_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
        buf[sc + 4..sc + 8].copy_from_slice(&72u32.to_le_bytes());
        buf[sc + 8..sc + 19].copy_from_slice(b"__TEXT_EXEC");
        buf[sc + 24..sc + 32].copy_from_slice(&0x4000u64.to_le_bytes()); // vmaddr
        buf[sc + 32..sc + 40].copy_from_slice(&0x4000u64.to_le_bytes()); // vmsize
        buf[sc + 40..sc + 48].copy_from_slice(&0x4000u64.to_le_bytes()); // fileoff
        buf[sc + 48..sc + 56].copy_from_slice(&0x4000u64.to_le_bytes()); // filesize
        buf[sc + 56..sc + 60].copy_from_slice(&5u32.to_le_bytes()); // maxprot RX
        buf[sc + 60..sc + 64].copy_from_slice(&5u32.to_le_bytes()); // initprot RX
        // Fill __TEXT_EXEC with NOPs + PACIBSP (HINT) + BLRAAZ X8 + RETAA.
        for off in (0x4000..0x8000).step_by(4) {
            buf[off..off + 4].copy_from_slice(&INSN_NOP.to_le_bytes());
        }
        buf[0x4000..0x4004].copy_from_slice(&INSN_PACIBSP.to_le_bytes());
        buf[0x4004..0x4008].copy_from_slice(&0xd63f_091fu32.to_le_bytes()); // BLRAAZ X8
        buf[0x4008..0x400c].copy_from_slice(&0xd65f_0bffu32.to_le_bytes()); // RETAA

        let rewritten = translate_auxkc(&mut buf).expect("AuxKC rewrite must succeed");
        assert_eq!(rewritten, 2);
        assert_eq!(u32::from_le_bytes(buf[0x4000..0x4004].try_into().unwrap()), INSN_PACIBSP);
        assert_eq!(u32::from_le_bytes(buf[0x4004..0x4008].try_into().unwrap()), 0xd63f_0100); // BLR X8
        assert_eq!(u32::from_le_bytes(buf[0x4008..0x400c].try_into().unwrap()), INSN_RET);

        // Non-MH_FILESET Mach-O must fail closed.
        buf[12..16].copy_from_slice(&11u32.to_le_bytes()); // MH_KEXT_BUNDLE
        assert!(translate_auxkc(&mut buf).is_err());
    }
}
