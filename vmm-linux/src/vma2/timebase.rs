//! Virtual 24 MHz Apple Silicon timebase patcher for non-24 MHz ARM64 KVM hosts.
//!
//! Apple macOS userspace runtimes (including `libswift_Concurrency.dylib`) assume
//! the 24 MHz Apple Silicon generic timer timebase (`numer=125, denom=3`). On
//! hosts with a different `CNTFRQ_EL0` (such as 1 GHz ARMv8.6+ SoCs or 54 MHz
//! Raspberry Pi 5), this module patches `__TEXT_EXEC` `MRS CNTVCT_EL0` and
//! `MSR CNTV_TVAL_EL0` sites to branch through exact rational-scaling AArch64
//! trampolines in the dead `FairPlayIOKit` code cave, and disables direct
//! userspace `CNTVCT_EL0` reads via `_COMM_PAGE_USER_TIMEBASE = 0`.

use crate::vma2::macho::find_text_exec_file_range;
use crate::vma2::profile::Vma2ResolvedProfile;

pub const APPLE_TIMEBASE_HZ: u64 = 24_000_000;
#[cfg(test)]
const HOST_1GHZ_TIMEBASE_HZ: u64 = 1_000_000_000;
#[cfg(test)]
const HOST_RPI5_54MHZ_TIMEBASE_HZ: u64 = 54_000_000;

const INSN_BTI_C: u32 = 0xd503_245f;
const INSN_MOV_W0_0: u32 = 0x5280_0000;
const INSN_RET: u32 = 0xd65f_03c0;
const INSN_MOV_W8_1: u32 = 0x5280_0028;
const INSN_MOV_W8_0: u32 = 0x5280_0008;
const INSN_STRB_W8_X9_90: u32 = 0x3902_4128;

const INSN_SYSREG_MASK: u32 = 0xffff_ffe0;
const INSN_MRS_CNTVCT_VAL: u32 = 0xd53b_e040;
const INSN_MSR_CNTV_TVAL_VAL: u32 = 0xd51b_e300;
const INSN_MRS_CNTPCT_VAL: u32 = 0xd53b_e020;
const INSN_MRS_CNTVCTSS_VAL: u32 = 0xd53b_e0c0;
const INSN_MRS_CNTV_CVAL_VAL: u32 = 0xd53b_e340;
const INSN_MSR_CNTV_CVAL_VAL: u32 = 0xd51b_e340;
const INSN_MRS_NZCV_X14: u32 = 0xd53b_420e;
const INSN_MSR_NZCV_X14: u32 = 0xd51b_420e;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimebaseRatio {
    pub host_hz: u64,
    pub guest_hz: u64,
    pub num: u64,
    pub den: u64,
}

impl TimebaseRatio {
    /// Computes the reduced rational scaling factor `guest_hz / host_hz = num / den`
    /// for scaling `CNTVCT_EL0` (`x * num / den`) and `CNTV_TVAL_EL0` (`t * den / num`).
    pub fn from_host_hz(host_hz: u64) -> Result<Self, String> {
        if host_hz == 0 {
            return Err("invalid host CNTFRQ_EL0 frequency (0 Hz)".to_string());
        }
        if host_hz == APPLE_TIMEBASE_HZ {
            return Err("host CNTFRQ_EL0 is already 24 MHz; virtual timebase patch not needed".to_string());
        }
        let g = gcd_u64(APPLE_TIMEBASE_HZ, host_hz);
        let num = APPLE_TIMEBASE_HZ / g;
        let den = host_hz / g;
        // Quotient-remainder scaling computes `(x % den) * num` (for CNTVCT) and
        // `(t % num) * den` (for TVAL). Both remainders fit in u64 without overflow
        // whenever `(den - 1) * num <= u64::MAX` and `(num - 1) * den <= u64::MAX`.
        let max_rem_prod = (den.max(num) - 1) as u128 * (den.min(num) as u128);
        if max_rem_prod > u64::MAX as u128 {
            return Err(format!(
                "host CNTFRQ_EL0 {host_hz} Hz ratio {num}/{den} exceeds 64-bit remainder product limit"
            ));
        }
        Ok(Self {
            host_hz,
            guest_hz: APPLE_TIMEBASE_HZ,
            num,
            den,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimebaseScaleSummary {
    pub host_hz: u64,
    pub num: u64,
    pub den: u64,
    pub cntvct_sites: usize,
    pub tval_sites: usize,
    pub cave_bytes: usize,
    pub unpatched_cntpct_sites: usize,
    pub unpatched_cntvctss_sites: usize,
    pub unpatched_cval_sites: usize,
}

fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

fn encode_arm64_branch(from_va: u64, to_va: u64, is_call: bool) -> Result<u32, String> {
    let diff = (to_va as i128) - (from_va as i128);
    if (diff & 3) != 0 {
        return Err(format!("unaligned branch target {to_va:#x} from {from_va:#x}"));
    }
    let imm26 = diff >> 2;
    if !(-(1i128 << 25)..(1i128 << 25)).contains(&imm26) {
        return Err(format!(
            "branch from {from_va:#x} to {to_va:#x} exceeds +-128 MiB range"
        ));
    }
    let op = if is_call { 0x9400_0000u32 } else { 0x1400_0000u32 };
    Ok(op | ((imm26 as u32) & 0x03ff_ffff))
}

fn emit_mov_imm64(out: &mut Vec<u32>, rd: u32, imm: u64) {
    let mut emitted = false;
    for hw in 0..4u32 {
        let chunk = ((imm >> (hw * 16)) & 0xffff) as u32;
        if chunk != 0 || (!emitted && hw == 3) {
            if !emitted {
                out.push(0xd280_0000 | (hw << 21) | (chunk << 5) | rd); // movz Xd, #chunk, lsl #(hw*16)
                emitted = true;
            } else {
                out.push(0xf280_0000 | (hw << 21) | (chunk << 5) | rd); // movk Xd, #chunk, lsl #(hw*16)
            }
        }
    }
}

#[inline]
const fn enc_stp_pre16(rt1: u32, rt2: u32) -> u32 {
    0xa9bf_03e0 | (rt2 << 10) | rt1
}

#[inline]
const fn enc_ldp_post16(rt1: u32, rt2: u32) -> u32 {
    0xa8c1_03e0 | (rt2 << 10) | rt1
}

#[inline]
const fn enc_str_pre16(rt: u32) -> u32 {
    0xf81f_0fe0 | rt
}

#[inline]
const fn enc_ldr_post16(rt: u32) -> u32 {
    0xf841_07e0 | rt
}

#[inline]
const fn enc_udiv(rd: u32, rn: u32, rm: u32) -> u32 {
    0x9ac0_0800 | (rm << 16) | (rn << 5) | rd
}

#[inline]
const fn enc_umulh(rd: u32, rn: u32, rm: u32) -> u32 {
    0x9bc0_7c00 | (rm << 16) | (rn << 5) | rd
}

#[inline]
const fn enc_sub(rd: u32, rn: u32, rm: u32) -> u32 {
    0xcb00_0000 | (rm << 16) | (rn << 5) | rd
}

#[inline]
const fn enc_add_lsr1(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8b40_0400 | (rm << 16) | (rn << 5) | rd
}

#[inline]
const fn enc_lsr_imm(rd: u32, rn: u32, shift: u32) -> u32 {
    debug_assert!(shift >= 1 && shift <= 63);
    0xd340_fc00 | ((shift & 0x3f) << 16) | (rn << 5) | rd
}

#[inline]
const fn enc_msub(rd: u32, rn: u32, rm: u32, ra: u32) -> u32 {
    0x9b00_8000 | (rm << 16) | (ra << 10) | (rn << 5) | rd
}

#[inline]
const fn enc_mul(rd: u32, rn: u32, rm: u32) -> u32 {
    0x9b00_7c00 | (rm << 16) | (rn << 5) | rd
}

#[inline]
const fn enc_add(rd: u32, rn: u32, rm: u32) -> u32 {
    0x8b00_0000 | (rm << 16) | (rn << 5) | rd
}

#[inline]
const fn enc_mov_w(rd: u32, rm: u32) -> u32 {
    0x2a00_03e0 | (rm << 16) | rd
}

/// Exact Granlund-Montgomery reciprocal parameters for unsigned 64-bit division by `d`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum U64DivPlan {
    Identity,
    Shift(u32),
    MulShift { mult: u64, shift: u32 },
    MulAddShift { mult: u64, shift: u32 },
}

/// Computes a bit-exact `UMULH`/shift plan for `floor(x / d)` valid across all `0 <= x <= u64::MAX`.
fn plan_u64_div_full(d: u64) -> Option<U64DivPlan> {
    if d == 0 {
        return None;
    }
    if d == 1 {
        return Some(U64DivPlan::Identity);
    }
    if d.is_power_of_two() {
        return Some(U64DivPlan::Shift(d.trailing_zeros()));
    }
    let d128 = d as u128;
    let two_64: u128 = 1u128 << 64;
    let nc: u128 = two_64 - 1 - (two_64 % d128);
    for p in 64u32..=127u32 {
        let two_p = 1u128 << p;
        let rem = (two_p - 1) % d128;
        let delta = d128 - 1 - rem;
        if two_p > nc.saturating_mul(delta) {
            let m = (two_p + delta) / d128;
            if m < two_64 {
                return Some(U64DivPlan::MulShift {
                    mult: m as u64,
                    shift: p - 64,
                });
            }
            if m < (two_64 << 1) {
                return Some(U64DivPlan::MulAddShift {
                    mult: (m - two_64) as u64,
                    shift: p - 65,
                });
            }
        }
    }
    None
}

/// Computes a single-`UMULH` (no add-correction) plan for `floor(y / d)` valid for all
/// `0 <= y <= max_y`. Returns `None` if an overflow-free single-`UMULH` multiplier does not exist.
fn plan_u64_div_bounded(d: u64, max_y: u64) -> Option<U64DivPlan> {
    if d == 0 {
        return None;
    }
    if d == 1 {
        return Some(U64DivPlan::Identity);
    }
    if d.is_power_of_two() {
        return Some(U64DivPlan::Shift(d.trailing_zeros()));
    }
    let d128 = d as u128;
    let two_64: u128 = 1u128 << 64;
    let max_y128 = max_y as u128;
    for p in 64u32..=127u32 {
        let two_p = 1u128 << p;
        let rem = two_p % d128;
        let err = if rem == 0 { 0 } else { d128 - rem };
        let m = (two_p + err) / d128;
        if m >= two_64 {
            break;
        }
        if err.saturating_mul(max_y128) < two_p {
            return Some(U64DivPlan::MulShift {
                mult: m as u64,
                shift: p - 64,
            });
        }
    }
    None
}

/// Emits `dst = floor(src / d)` preserving `src` (when `dst != src`) and `NZCV`, using `scratch`.
fn emit_u64_div_preserve_src(
    cave: &mut Vec<u32>,
    dst: u32,
    src: u32,
    scratch: u32,
    d: u64,
) {
    debug_assert!(dst != src && dst != scratch && src != scratch);
    match plan_u64_div_full(d) {
        Some(U64DivPlan::Identity) => {
            cave.push(0xaa00_03e0 | (src << 16) | dst); // mov Xdst, Xsrc
        }
        Some(U64DivPlan::Shift(s)) => {
            cave.push(enc_lsr_imm(dst, src, s));
        }
        Some(U64DivPlan::MulShift { mult, shift }) => {
            emit_mov_imm64(cave, scratch, mult);
            cave.push(enc_umulh(dst, src, scratch));
            if shift > 0 {
                cave.push(enc_lsr_imm(dst, dst, shift));
            }
        }
        Some(U64DivPlan::MulAddShift { mult, shift }) => {
            emit_mov_imm64(cave, scratch, mult);
            cave.push(enc_umulh(dst, src, scratch));
            cave.push(enc_sub(scratch, src, dst));
            cave.push(enc_add_lsr1(dst, dst, scratch));
            if shift > 0 {
                cave.push(enc_lsr_imm(dst, dst, shift));
            }
        }
        None => {
            emit_mov_imm64(cave, scratch, d);
            cave.push(enc_udiv(dst, src, scratch));
        }
    }
}

/// Emits in-place `reg = floor(reg / d)` for `0 <= reg <= max_val`, preserving `NZCV`,
/// using only one `scratch` register.
fn emit_u64_div_inplace_bounded(
    cave: &mut Vec<u32>,
    reg: u32,
    scratch: u32,
    d: u64,
    max_val: u64,
) {
    debug_assert!(reg != scratch);
    match plan_u64_div_bounded(d, max_val) {
        Some(U64DivPlan::Identity) => {}
        Some(U64DivPlan::Shift(s)) => {
            cave.push(enc_lsr_imm(reg, reg, s));
        }
        Some(U64DivPlan::MulShift { mult, shift }) => {
            emit_mov_imm64(cave, scratch, mult);
            cave.push(enc_umulh(reg, reg, scratch));
            if shift > 0 {
                cave.push(enc_lsr_imm(reg, reg, shift));
            }
        }
        _ => {
            emit_mov_imm64(cave, scratch, d);
            cave.push(enc_udiv(reg, reg, scratch));
        }
    }
}

/// Scales an arbitrary non-24 MHz host generic timer (`CNTVCT_EL0` / `CNTV_TVAL_EL0`)
/// to the 24 MHz Apple Silicon timebase (`numer=125, denom=3`) using exact
/// overflow-free quotient-remainder rational arithmetic while preserving `NZCV`
/// and all non-target general-purpose registers.
///
/// Fails closed with a descriptive `Err` (never silently skips) if `__TEXT_EXEC`,
/// the stubbed `FairPlayIOKit::start` guard, `_COMM_PAGE_USER_TIMEBASE`, the
/// code cave, or timer sites cannot be resolved.
pub fn apply_timebase_to_24mhz_patch(
    kc: &mut [u8],
    kc_virt_base: u64,
    profile: &Vma2ResolvedProfile,
    host_cntfrq_hz: u64,
) -> Result<TimebaseScaleSummary, String> {
    let ratio = TimebaseRatio::from_host_hz(host_cntfrq_hz)?;
    let fairplay_start_va = profile.caves.fairplay_start_va;
    let commpage_user_timebase_va = profile.commpage_user_timebase_va;
    let timebase_cave_va = profile.caves.timebase_cave_va;
    let timebase_cave_max = profile.caves.timebase_cave_max;

    let (exec_start, exec_end) = find_text_exec_file_range(kc).ok_or_else(|| {
        "vma2 24 MHz timebase patch requires __TEXT_EXEC segment in kernelcache".to_string()
    })?;

    let fp_fo = usize::try_from(
        fairplay_start_va
            .checked_sub(kc_virt_base)
            .ok_or_else(|| "FairPlayIOKit::start VA below kernelcache virt_base".to_string())?,
    )
    .map_err(|_| "FairPlayIOKit::start file offset overflow".to_string())?;
    if fp_fo.checked_add(12).is_none_or(|end| end > kc.len()) {
        return Err(format!(
            "FairPlayIOKit::start ({fairplay_start_va:#x}) outside kernelcache bounds"
        ));
    }
    let fp_w0 = u32::from_le_bytes(kc[fp_fo..fp_fo + 4].try_into().unwrap());
    let fp_w1 = u32::from_le_bytes(kc[fp_fo + 4..fp_fo + 8].try_into().unwrap());
    let fp_w2 = u32::from_le_bytes(kc[fp_fo + 8..fp_fo + 12].try_into().unwrap());
    if fp_w0 != INSN_BTI_C || fp_w1 != INSN_MOV_W0_0 || fp_w2 != INSN_RET {
        return Err(format!(
            "vma2 24 MHz timebase patch requires stubbed FairPlayIOKit::start at {fairplay_start_va:#x} (found {fp_w0:#010x}, {fp_w1:#010x}, {fp_w2:#010x})"
        ));
    }

    let cp_fo = usize::try_from(
        commpage_user_timebase_va
            .checked_sub(kc_virt_base)
            .ok_or_else(|| "_COMM_PAGE_USER_TIMEBASE VA below kernelcache virt_base".to_string())?,
    )
    .map_err(|_| "_COMM_PAGE_USER_TIMEBASE file offset overflow".to_string())?;
    if cp_fo.checked_add(8).is_none_or(|end| end > kc.len()) {
        return Err(format!(
            "_COMM_PAGE_USER_TIMEBASE ({commpage_user_timebase_va:#x}) outside kernelcache bounds"
        ));
    }
    let cp_w0 = u32::from_le_bytes(kc[cp_fo..cp_fo + 4].try_into().unwrap());
    let cp_w1 = u32::from_le_bytes(kc[cp_fo + 4..cp_fo + 8].try_into().unwrap());
    if cp_w0 != INSN_MOV_W8_1 || cp_w1 != INSN_STRB_W8_X9_90 {
        return Err(format!(
            "vma2 24 MHz timebase patch mismatch at _COMM_PAGE_USER_TIMEBASE {commpage_user_timebase_va:#x} (found {cp_w0:#010x}, {cp_w1:#010x})"
        ));
    }

    let cave_fo = usize::try_from(
        timebase_cave_va
            .checked_sub(kc_virt_base)
            .ok_or_else(|| "timebase cave VA below kernelcache virt_base".to_string())?,
    )
    .map_err(|_| "timebase cave file offset overflow".to_string())?;
    let cave_end = cave_fo
        .checked_add(timebase_cave_max)
        .ok_or_else(|| "timebase cave end overflow".to_string())?;
    if cave_fo < exec_start || cave_end > exec_end {
        return Err(format!(
            "timebase cave {timebase_cave_va:#x}..{:#x} outside __TEXT_EXEC",
            timebase_cave_va + timebase_cave_max as u64
        ));
    }

    // Collect all MRS Xt, CNTVCT_EL0 (excluding xzr) and MSR CNTV_TVAL_EL0, Xr (excluding xzr)
    // across __TEXT_EXEC, while auditing for any other timer sysreg accesses.
    let mut cntvct_sites: Vec<(usize, u32)> = Vec::new();
    let mut tval_sites: Vec<(usize, u32)> = Vec::new();
    let mut unpatched_cntpct_sites = 0usize;
    let mut unpatched_cntvctss_sites = 0usize;
    let mut unpatched_cval_sites = 0usize;

    let scan_end = exec_end & !3;
    let mut fo = (exec_start + 3) & !3;
    while fo + 4 <= scan_end {
        if fo >= cave_fo && fo < cave_end {
            fo = cave_end;
            continue;
        }
        let w = u32::from_le_bytes(kc[fo..fo + 4].try_into().unwrap());
        let masked = w & INSN_SYSREG_MASK;
        let rt = w & 0x1f;
        if masked == INSN_MRS_CNTVCT_VAL {
            if rt != 31 {
                if rt >= 29 {
                    return Err(format!(
                        "unsupported destination x{rt} at MRS CNTVCT_EL0 {:#x}",
                        kc_virt_base + fo as u64
                    ));
                }
                cntvct_sites.push((fo, rt));
            }
        } else if masked == INSN_MSR_CNTV_TVAL_VAL {
            if rt != 31 {
                if rt >= 29 {
                    return Err(format!(
                        "unsupported source x{rt} at MSR CNTV_TVAL_EL0 {:#x}",
                        kc_virt_base + fo as u64
                    ));
                }
                tval_sites.push((fo, rt));
            }
        } else if masked == INSN_MRS_CNTPCT_VAL {
            if rt != 31 {
                unpatched_cntpct_sites += 1;
            }
        } else if masked == INSN_MRS_CNTVCTSS_VAL {
            if rt != 31 {
                unpatched_cntvctss_sites += 1;
            }
        } else if masked == INSN_MRS_CNTV_CVAL_VAL || masked == INSN_MSR_CNTV_CVAL_VAL {
            unpatched_cval_sites += 1;
        }
        fo += 4;
    }

    if cntvct_sites.is_empty() {
        return Err("vma2 24 MHz timebase patch found 0 MRS CNTVCT_EL0 sites in __TEXT_EXEC".to_string());
    }
    if tval_sites.is_empty() {
        return Err("vma2 24 MHz timebase patch found 0 MSR CNTV_TVAL_EL0 sites in __TEXT_EXEC".to_string());
    }

    // Emit per-destination CNTVCT helpers + shared TVAL helper + per-site trampolines.
    let mut cave: Vec<u32> = Vec::with_capacity(4096);
    let mut helper_va = [0u64; 29];
    let max_rem_prod = (ratio.den - 1).saturating_mul(ratio.num);
    for (rt, slot_va) in helper_va.iter_mut().enumerate() {
        let rt_u = rt as u32;
        let (xa, xb): (u32, u32) = match rt_u {
            16 => (15, 17),
            17 => (15, 16),
            _ => (16, 17),
        };
        *slot_va = timebase_cave_va + (cave.len() as u64) * 4;
        // Exact overflow-free floor(CNTVCT_EL0 * num / den) via UMULH reciprocal scaling:
        //   q = floor(x / den); r = x - q * den; out = q * num + floor((r * num) / den)
        // Preserves NZCV and every register other than Xt (and x30 restored by trampoline).
        cave.push(enc_stp_pre16(xa, xb));
        cave.push(INSN_MRS_CNTVCT_VAL | rt_u);
        emit_u64_div_preserve_src(&mut cave, xb, rt_u, xa, ratio.den);
        emit_mov_imm64(&mut cave, xa, ratio.den);
        cave.push(enc_msub(rt_u, xb, xa, rt_u));
        emit_mov_imm64(&mut cave, xa, ratio.num);
        cave.push(enc_mul(xb, xb, xa));
        cave.push(enc_mul(rt_u, rt_u, xa));
        emit_u64_div_inplace_bounded(&mut cave, rt_u, xa, ratio.den, max_rem_prod);
        cave.push(enc_add(rt_u, xb, rt_u));
        cave.push(enc_ldp_post16(xa, xb));
        cave.push(INSN_RET);
    }

    // Shared CNTV_TVAL_EL0 helper:
    // Input: w17 = guest 24 MHz signed i32 TVAL.
    // Behavior: if (i32)w17 <= 0 -> write 0 (immediate timer fire);
    //           else -> write min(floor(t * den / num), 0x7fff_ffff).
    // Preserves NZCV and all GPRs other than x17 (saved/restored by trampoline).
    let tval_helper_va = timebase_cave_va + (cave.len() as u64) * 4;
    cave.push(enc_stp_pre16(14, 15));
    cave.push(enc_str_pre16(16));
    cave.push(INSN_MRS_NZCV_X14);
    cave.push(0x7100_023f); // cmp w17, #0
    cave.push(0x1a91_d3f1); // csel w17, wzr, w17, le (clamps <= 0 to 0, zero-extends x17)
    if let Some(max_tval_prod) = 0x7fff_ffffu64.checked_mul(ratio.den) {
        // Fast single-multiply UMULH path when i32::MAX * den fits in u64 (all standard host freqs).
        emit_mov_imm64(&mut cave, 16, ratio.den);
        cave.push(enc_mul(17, 17, 16));
        emit_u64_div_inplace_bounded(&mut cave, 17, 16, ratio.num, max_tval_prod);
    } else {
        let max_tval_rem = (ratio.num - 1).saturating_mul(ratio.den);
        emit_u64_div_preserve_src(&mut cave, 15, 17, 16, ratio.num);
        emit_mov_imm64(&mut cave, 16, ratio.num);
        cave.push(enc_msub(17, 15, 16, 17));
        emit_mov_imm64(&mut cave, 16, ratio.den);
        cave.push(enc_mul(15, 15, 16));
        cave.push(enc_mul(17, 17, 16));
        emit_u64_div_inplace_bounded(&mut cave, 17, 16, ratio.num, max_tval_rem);
        cave.push(enc_add(17, 15, 17));
    }
    cave.push(0x3200_7bf0); // mov w16, #0x7fffffff
    cave.push(0xeb10_023f); // cmp x17, x16
    cave.push(0x9a90_3231); // csel x17, x17, x16, lo
    cave.push(INSN_MSR_CNTV_TVAL_VAL | 17);
    cave.push(INSN_MSR_NZCV_X14);
    cave.push(enc_ldr_post16(16));
    cave.push(enc_ldp_post16(14, 15));
    cave.push(INSN_RET);

    let mut patch_writes: Vec<(usize, u32)> =
        Vec::with_capacity(cntvct_sites.len() + tval_sites.len() + 1);

    for &(site_fo, rt) in &cntvct_sites {
        let site_va = kc_virt_base + site_fo as u64;
        let tramp_va = timebase_cave_va + (cave.len() as u64) * 4;
        cave.push(enc_str_pre16(30));
        cave.push(encode_arm64_branch(tramp_va + 4, helper_va[rt as usize], true)?);
        cave.push(enc_ldr_post16(30));
        cave.push(encode_arm64_branch(tramp_va + 12, site_va + 4, false)?);
        patch_writes.push((site_fo, encode_arm64_branch(site_va, tramp_va, false)?));
    }

    for &(site_fo, rt) in &tval_sites {
        let site_va = kc_virt_base + site_fo as u64;
        let tramp_va = timebase_cave_va + (cave.len() as u64) * 4;
        cave.push(enc_stp_pre16(17, 30));
        cave.push(enc_mov_w(17, rt));
        cave.push(encode_arm64_branch(tramp_va + 8, tval_helper_va, true)?);
        cave.push(enc_ldp_post16(17, 30));
        cave.push(encode_arm64_branch(tramp_va + 16, site_va + 4, false)?);
        patch_writes.push((site_fo, encode_arm64_branch(site_va, tramp_va, false)?));
    }

    let cave_bytes = cave.len() * 4;
    if cave_bytes > timebase_cave_max {
        return Err(format!(
            "timebase scaling cave ({cave_bytes} bytes) exceeds {timebase_cave_max} byte budget"
        ));
    }

    // Route userspace mach_absolute_time() through mach_absolute_time_kernel trap.
    patch_writes.push((cp_fo, INSN_MOV_W8_0));

    for (idx, &word) in cave.iter().enumerate() {
        let off = cave_fo + idx * 4;
        kc[off..off + 4].copy_from_slice(&word.to_le_bytes());
    }
    for (site_fo, word) in patch_writes {
        kc[site_fo..site_fo + 4].copy_from_slice(&word.to_le_bytes());
    }

    Ok(TimebaseScaleSummary {
        host_hz: ratio.host_hz,
        num: ratio.num,
        den: ratio.den,
        cntvct_sites: cntvct_sites.len(),
        tval_sites: tval_sites.len(),
        cave_bytes,
        unpatched_cntpct_sites,
        unpatched_cntvctss_sites,
        unpatched_cval_sites,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MH_MAGIC_64: u32 = 0xfeed_facf;
    const LC_SEGMENT_64: u32 = 0x19;
    const TEST_FAIRPLAY_START_VA: u64 = 0xffff_fe00_08c9_05e8;
    const TEST_TIMEBASE_CAVE_VA: u64 = 0xffff_fe00_08ca_0000;
    const TEST_TIMEBASE_CAVE_MAX: usize = 0x1_0000;
    const TEST_COMMPAGE_VA: u64 = 0xffff_fe00_0a0f_0034;

    fn test_profile(vbase: u64) -> Vma2ResolvedProfile {
        let mut p = Vma2ResolvedProfile::empty_for_test(vbase);
        p.caves.fairplay_start_va = TEST_FAIRPLAY_START_VA;
        p.caves.timebase_cave_va = TEST_TIMEBASE_CAVE_VA;
        p.caves.timebase_cave_max = TEST_TIMEBASE_CAVE_MAX;
        p.commpage_user_timebase_va = TEST_COMMPAGE_VA;
        p
    }

    fn build_synthetic_kc(vbase: u64) -> Vec<u8> {
        let total = (TEST_COMMPAGE_VA - vbase) as usize + 0x100;
        let mut kc = vec![0u8; total];
        kc[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        kc[16..20].copy_from_slice(&1u32.to_le_bytes());
        kc[32..36].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        kc[36..40].copy_from_slice(&72u32.to_le_bytes());
        kc[40..51].copy_from_slice(b"__TEXT_EXEC");
        kc[56..64].copy_from_slice(&(vbase + 0x2000).to_le_bytes());
        kc[64..72].copy_from_slice(&((total - 0x2000) as u64).to_le_bytes());
        kc[72..80].copy_from_slice(&0x2000u64.to_le_bytes());
        kc[80..88].copy_from_slice(&((total - 0x2000) as u64).to_le_bytes());
        kc
    }

    fn write_u32(buf: &mut [u8], vbase: u64, va: u64, w: u32) {
        let fo = (va - vbase) as usize;
        buf[fo..fo + 4].copy_from_slice(&w.to_le_bytes());
    }

    fn read_u32(buf: &[u8], vbase: u64, va: u64) -> u32 {
        let fo = (va - vbase) as usize;
        u32::from_le_bytes(buf[fo..fo + 4].try_into().unwrap())
    }

    /// Minimal bit-exact A64 interpreter for verifying emitted trampoline/helper words.
    struct A64Sim {
        x: [u64; 31],
        sp: u64,
        nzcv: u64,
        pc: u64,
        cntvct_el0: u64,
        cntv_tval_el0: Option<u64>,
        stack: Vec<u8>,
        stack_base: u64,
    }

    impl A64Sim {
        fn new(pc: u64, cntvct: u64, nzcv_bits: u64) -> Self {
            let mut x = [0u64; 31];
            for (i, reg) in x.iter_mut().enumerate() {
                *reg = 0xa5a5_0000_0000_0000u64 | (i as u64);
            }
            let stack_base = 0xffff_ff00_0000_0000u64;
            let stack_len = 4096usize;
            Self {
                x,
                sp: stack_base + (stack_len as u64) - 64,
                nzcv: (nzcv_bits & 0xf) << 28,
                pc,
                cntvct_el0: cntvct,
                cntv_tval_el0: None,
                stack: vec![0u8; stack_len],
                stack_base,
            }
        }

        fn read_x(&self, r: u32) -> u64 {
            if r == 31 { 0 } else { self.x[r as usize] }
        }

        fn write_x(&mut self, r: u32, v: u64) {
            if r < 31 {
                self.x[r as usize] = v;
            }
        }

        fn store_u64(&mut self, addr: u64, v: u64) {
            assert_eq!(addr & 7, 0, "unaligned stack store {addr:#x}");
            let off = (addr - self.stack_base) as usize;
            self.stack[off..off + 8].copy_from_slice(&v.to_le_bytes());
        }

        fn load_u64(&self, addr: u64) -> u64 {
            assert_eq!(addr & 7, 0, "unaligned stack load {addr:#x}");
            let off = (addr - self.stack_base) as usize;
            u64::from_le_bytes(self.stack[off..off + 8].try_into().unwrap())
        }

        fn run_until(&mut self, kc: &[u8], vbase: u64, stop_va: u64) {
            let mut steps = 0usize;
            while self.pc != stop_va {
                steps += 1;
                assert!(steps < 512, "simulator exceeded step budget at {:#x}", self.pc);
                assert_eq!(self.sp & 0xf, 0, "SP 16-byte alignment violated: {:#x}", self.sp);
                let w = read_u32(kc, vbase, self.pc);
                let next_pc = self.pc + 4;

                if (w & 0xfc00_0000) == 0x1400_0000 || (w & 0xfc00_0000) == 0x9400_0000 {
                    // B / BL
                    let is_call = (w & 0x8000_0000) != 0;
                    let imm26 = ((w & 0x03ff_ffff) as i32) << 6 >> 6;
                    if is_call {
                        self.x[30] = next_pc;
                    }
                    self.pc = ((self.pc as i128) + ((imm26 as i128) << 2)) as u64;
                    continue;
                } else if w == INSN_RET {
                    self.pc = self.x[30];
                    continue;
                } else if (w & 0xffff_ffe0) == 0xf81f_0fe0 {
                    // str Xt, [sp, #-16]!
                    let rt = w & 0x1f;
                    self.sp -= 16;
                    self.store_u64(self.sp, self.read_x(rt));
                } else if (w & 0xffff_ffe0) == 0xf841_07e0 {
                    // ldr Xt, [sp], #16
                    let rt = w & 0x1f;
                    let v = self.load_u64(self.sp);
                    self.write_x(rt, v);
                    self.sp += 16;
                } else if (w & 0xffff_83e0) == 0xa9bf_03e0 {
                    // stp Xt1, Xt2, [sp, #-16]!
                    let rt1 = w & 0x1f;
                    let rt2 = (w >> 10) & 0x1f;
                    self.sp -= 16;
                    self.store_u64(self.sp, self.read_x(rt1));
                    self.store_u64(self.sp + 8, self.read_x(rt2));
                } else if (w & 0xffff_83e0) == 0xa8c1_03e0 {
                    // ldp Xt1, Xt2, [sp], #16
                    let rt1 = w & 0x1f;
                    let rt2 = (w >> 10) & 0x1f;
                    let v1 = self.load_u64(self.sp);
                    let v2 = self.load_u64(self.sp + 8);
                    self.write_x(rt1, v1);
                    self.write_x(rt2, v2);
                    self.sp += 16;
                } else if (w & INSN_SYSREG_MASK) == INSN_MRS_CNTVCT_VAL {
                    let rt = w & 0x1f;
                    self.write_x(rt, self.cntvct_el0);
                } else if (w & INSN_SYSREG_MASK) == INSN_MSR_CNTV_TVAL_VAL {
                    let rt = w & 0x1f;
                    self.cntv_tval_el0 = Some(self.read_x(rt));
                } else if w == INSN_MRS_NZCV_X14 {
                    self.write_x(14, self.nzcv);
                } else if w == INSN_MSR_NZCV_X14 {
                    self.nzcv = self.read_x(14) & 0xf000_0000;
                } else if (w & 0xff80_0000) == 0xd280_0000 {
                    // movz Xd, #imm16, lsl #(hw*16)
                    let hw = (w >> 21) & 3;
                    let imm = ((w >> 5) & 0xffff) as u64;
                    let rd = w & 0x1f;
                    self.write_x(rd, imm << (hw * 16));
                } else if (w & 0xff80_0000) == 0xf280_0000 {
                    // movk Xd, #imm16, lsl #(hw*16)
                    let hw = (w >> 21) & 3;
                    let imm = ((w >> 5) & 0xffff) as u64;
                    let rd = w & 0x1f;
                    let mask = !(0xffffu64 << (hw * 16));
                    let v = (self.read_x(rd) & mask) | (imm << (hw * 16));
                    self.write_x(rd, v);
                } else if (w & 0xffe0_fc00) == 0x9ac0_0800 {
                    // udiv Xd, Xn, Xm
                    let rm = (w >> 16) & 0x1f;
                    let rn = (w >> 5) & 0x1f;
                    let rd = w & 0x1f;
                    let d = self.read_x(rm);
                    let q = if d == 0 { 0 } else { self.read_x(rn) / d };
                    self.write_x(rd, q);
                } else if (w & 0xffe0_fc00) == 0x9bc0_7c00 {
                    // umulh Xd, Xn, Xm
                    let rm = (w >> 16) & 0x1f;
                    let rn = (w >> 5) & 0x1f;
                    let rd = w & 0x1f;
                    let hi = (((self.read_x(rn) as u128) * (self.read_x(rm) as u128)) >> 64) as u64;
                    self.write_x(rd, hi);
                } else if (w & 0xffe0_fc00) == 0xcb00_0000 {
                    // sub Xd, Xn, Xm
                    let rm = (w >> 16) & 0x1f;
                    let rn = (w >> 5) & 0x1f;
                    let rd = w & 0x1f;
                    self.write_x(rd, self.read_x(rn).wrapping_sub(self.read_x(rm)));
                } else if (w & 0xffe0_fc00) == 0x8b40_0400 {
                    // add Xd, Xn, Xm, lsr #1
                    let rm = (w >> 16) & 0x1f;
                    let rn = (w >> 5) & 0x1f;
                    let rd = w & 0x1f;
                    let v = self.read_x(rn).wrapping_add(self.read_x(rm) >> 1);
                    self.write_x(rd, v);
                } else if (w & 0xffc0_fc00) == 0xd340_fc00 {
                    // lsr Xd, Xn, #shift (ubfm Xd, Xn, #shift, #63)
                    let shift = (w >> 16) & 0x3f;
                    let rn = (w >> 5) & 0x1f;
                    let rd = w & 0x1f;
                    self.write_x(rd, self.read_x(rn) >> shift);
                } else if (w & 0xffe0_ffe0) == 0xaa00_03e0 {
                    // mov Xd, Xm
                    let rm = (w >> 16) & 0x1f;
                    let rd = w & 0x1f;
                    self.write_x(rd, self.read_x(rm));
                } else if (w & 0xffe0_8000) == 0x9b00_8000 {
                    // msub Xd, Xn, Xm, Xa
                    let rm = (w >> 16) & 0x1f;
                    let ra = (w >> 10) & 0x1f;
                    let rn = (w >> 5) & 0x1f;
                    let rd = w & 0x1f;
                    let v = self
                        .read_x(ra)
                        .wrapping_sub(self.read_x(rn).wrapping_mul(self.read_x(rm)));
                    self.write_x(rd, v);
                } else if (w & 0xffe0_fc00) == 0x9b00_7c00 {
                    // mul Xd, Xn, Xm
                    let rm = (w >> 16) & 0x1f;
                    let rn = (w >> 5) & 0x1f;
                    let rd = w & 0x1f;
                    let v = self.read_x(rn).wrapping_mul(self.read_x(rm));
                    self.write_x(rd, v);
                } else if (w & 0xffe0_fc00) == 0x8b00_0000 {
                    // add Xd, Xn, Xm
                    let rm = (w >> 16) & 0x1f;
                    let rn = (w >> 5) & 0x1f;
                    let rd = w & 0x1f;
                    let v = self.read_x(rn).wrapping_add(self.read_x(rm));
                    self.write_x(rd, v);
                } else if (w & 0xffe0_ffe0) == 0x2a00_03e0 {
                    // mov Wd, Wm
                    let rm = (w >> 16) & 0x1f;
                    let rd = w & 0x1f;
                    self.write_x(rd, (self.read_x(rm) as u32) as u64);
                } else if w == 0x3200_7bf0 {
                    // mov w16, #0x7fffffff
                    self.write_x(16, 0x7fff_ffffu64);
                } else if w == 0x7100_023f {
                    // cmp w17, #0
                    let lhs = self.read_x(17) as u32;
                    let res = lhs;
                    let n = ((res >> 31) & 1) as u64;
                    let z = u64::from(res == 0);
                    let c = 1u64; // lhs - 0 never borrows
                    let v = 0u64;
                    self.nzcv = (n << 31) | (z << 30) | (c << 29) | (v << 28);
                } else if w == 0x1a91_d3f1 {
                    // csel w17, wzr, w17, le (Z == 1 || N != V)
                    let n = (self.nzcv >> 31) & 1;
                    let z = (self.nzcv >> 30) & 1;
                    let v = (self.nzcv >> 28) & 1;
                    let cond_le = z == 1 || n != v;
                    let val = if cond_le { 0 } else { (self.read_x(17) as u32) as u64 };
                    self.write_x(17, val);
                } else if w == 0xeb10_023f {
                    // cmp x17, x16
                    let lhs = self.read_x(17);
                    let rhs = self.read_x(16);
                    let (res, borrow) = lhs.overflowing_sub(rhs);
                    let (_, signed_ovf) = (lhs as i64).overflowing_sub(rhs as i64);
                    let n = (res >> 63) & 1;
                    let z = u64::from(res == 0);
                    let c = u64::from(!borrow);
                    let v = u64::from(signed_ovf);
                    self.nzcv = (n << 31) | (z << 30) | (c << 29) | (v << 28);
                } else if w == 0x9a90_3231 {
                    // csel x17, x17, x16, lo (C == 0)
                    let c = (self.nzcv >> 29) & 1;
                    let val = if c == 0 { self.read_x(17) } else { self.read_x(16) };
                    self.write_x(17, val);
                } else {
                    panic!("unexpected emitted instruction {w:#010x} at {:#x}", self.pc);
                }
                self.pc = next_pc;
            }
        }
    }

    #[test]
    fn ratio_reduction_handles_1ghz_54mhz_and_rejects_invalid() {
        let r1g = TimebaseRatio::from_host_hz(HOST_1GHZ_TIMEBASE_HZ).unwrap();
        assert_eq!((r1g.num, r1g.den), (3, 125));

        let r54 = TimebaseRatio::from_host_hz(HOST_RPI5_54MHZ_TIMEBASE_HZ).unwrap();
        assert_eq!((r54.num, r54.den), (4, 9));

        let r625 = TimebaseRatio::from_host_hz(62_500_000).unwrap();
        assert_eq!((r625.num, r625.den), (48, 125));

        let r192 = TimebaseRatio::from_host_hz(19_200_000).unwrap();
        assert_eq!((r192.num, r192.den), (5, 4));

        assert!(TimebaseRatio::from_host_hz(0).is_err());
        assert!(TimebaseRatio::from_host_hz(APPLE_TIMEBASE_HZ).is_err());
    }

    #[test]
    fn emitted_a64_trampolines_exact_math_clamping_and_nzcv_preservation() {
        let vbase: u64 = 0xffff_fe00_08c6_0000;
        let test_freqs = [
            (HOST_1GHZ_TIMEBASE_HZ, 3u64, 125u64),
            (HOST_RPI5_54MHZ_TIMEBASE_HZ, 4u64, 9u64),
            (62_500_000u64, 48u64, 125u64),
            (19_200_000u64, 5u64, 4u64),
            (25_000_000u64, 24u64, 25u64),
            (42_000_000u64, 4u64, 7u64),
        ];
        assert!(matches!(plan_u64_div_full(9), Some(U64DivPlan::MulShift { .. })));
        assert!(matches!(plan_u64_div_full(125), Some(U64DivPlan::MulAddShift { .. })));
        assert!(matches!(plan_u64_div_full(25), Some(U64DivPlan::MulAddShift { .. })));
        assert_eq!(plan_u64_div_full(4), Some(U64DivPlan::Shift(2)));
        assert!(matches!(plan_u64_div_full(7), Some(U64DivPlan::MulAddShift { .. })));

        let profile = test_profile(vbase);
        for &(host_hz, exp_num, exp_den) in &test_freqs {
            let mut kc = build_synthetic_kc(vbase);
            write_u32(&mut kc, vbase, TEST_FAIRPLAY_START_VA, INSN_BTI_C);
            write_u32(&mut kc, vbase, TEST_FAIRPLAY_START_VA + 4, INSN_MOV_W0_0);
            write_u32(&mut kc, vbase, TEST_FAIRPLAY_START_VA + 8, INSN_RET);
            write_u32(&mut kc, vbase, TEST_COMMPAGE_VA, INSN_MOV_W8_1);
            write_u32(&mut kc, vbase, TEST_COMMPAGE_VA + 4, INSN_STRB_W8_X9_90);

            let base_site = TEST_TIMEBASE_CAVE_VA + TEST_TIMEBASE_CAVE_MAX as u64 + 0x100;
            let cntvct_regs = [0u32, 10, 15, 16, 17, 28];
            let tval_regs = [0u32, 14, 15, 16, 17, 19];

            let mut cur_va = base_site;
            let mut cntvct_vas = Vec::new();
            for &r in &cntvct_regs {
                write_u32(&mut kc, vbase, cur_va, INSN_MRS_CNTVCT_VAL | r);
                cntvct_vas.push((cur_va, r));
                cur_va += 8;
            }
            let xzr_cntvct_va = cur_va;
            write_u32(&mut kc, vbase, xzr_cntvct_va, INSN_MRS_CNTVCT_VAL | 31);
            cur_va += 8;

            let mut tval_vas = Vec::new();
            for &r in &tval_regs {
                write_u32(&mut kc, vbase, cur_va, INSN_MSR_CNTV_TVAL_VAL | r);
                tval_vas.push((cur_va, r));
                cur_va += 8;
            }
            let xzr_tval_va = cur_va;
            write_u32(&mut kc, vbase, xzr_tval_va, INSN_MSR_CNTV_TVAL_VAL | 31);

            let summary = apply_timebase_to_24mhz_patch(&mut kc, vbase, &profile, host_hz)
                .expect("timebase patch must succeed");
            assert_eq!(summary.host_hz, host_hz);
            assert_eq!((summary.num, summary.den), (exp_num, exp_den));
            assert_eq!(summary.cntvct_sites, cntvct_regs.len());
            assert_eq!(summary.tval_sites, tval_regs.len());
            assert!(summary.cave_bytes > 0 && summary.cave_bytes <= TEST_TIMEBASE_CAVE_MAX);
            // Verify zero UDIV instructions were emitted in the entire code cave for standard host freqs.
            for word_off in (0..summary.cave_bytes).step_by(4) {
                let w = read_u32(&kc, vbase, TEST_TIMEBASE_CAVE_VA + word_off as u64);
                assert_ne!(
                    w & 0xffe0_fc00,
                    0x9ac0_0800,
                    "unexpected UDIV {w:#010x} in timebase cave for host_hz={host_hz}"
                );
            }
            assert_eq!(read_u32(&kc, vbase, xzr_cntvct_va), INSN_MRS_CNTVCT_VAL | 31);
            assert_eq!(read_u32(&kc, vbase, xzr_tval_va), INSN_MSR_CNTV_TVAL_VAL | 31);
            assert_eq!(read_u32(&kc, vbase, TEST_COMMPAGE_VA), INSN_MOV_W8_0);

            // Execute every patched CNTVCT site across edge counter values and NZCV flags.
            let mut cntvct_edges = vec![
                0u64,
                1,
                exp_den.saturating_sub(1),
                exp_den,
                exp_den + 1,
                (1u64 << 32) - 1,
                1u64 << 32,
                1u64 << 48,
                (1u64 << 48) + 987_654_321,
                u64::MAX / 4,
            ];
            if exp_num <= exp_den {
                cntvct_edges.push(u64::MAX);
            }
            for &(site_va, rt) in &cntvct_vas {
                for (idx, &raw_cnt) in cntvct_edges.iter().enumerate() {
                    let nzcv_in = (idx as u64) & 0xf;
                    let mut sim = A64Sim::new(site_va, raw_cnt, nzcv_in);
                    let orig_x = sim.x;
                    let orig_sp = sim.sp;
                    let orig_nzcv = sim.nzcv;

                    sim.run_until(&kc, vbase, site_va + 4);

                    let expected =
                        ((raw_cnt as u128) * (exp_num as u128) / (exp_den as u128)) as u64;
                    assert_eq!(
                        sim.x[rt as usize], expected,
                        "CNTVCT mismatch host={host_hz} rt=x{rt} raw={raw_cnt}"
                    );
                    assert_eq!(sim.sp, orig_sp, "SP must be restored");
                    assert_eq!(sim.nzcv, orig_nzcv, "NZCV must be preserved on CNTVCT");
                    for (r, &orig_val) in orig_x.iter().enumerate() {
                        if r != rt as usize {
                            assert_eq!(sim.x[r], orig_val, "register x{r} clobbered by CNTVCT x{rt}");
                        }
                    }
                }
            }

            // Execute every patched TVAL site across positive, boundary, overflow, zero,
            // and negative signed i32 values, checking ALL 16 NZCV combinations!
            let tval_edges: [i32; 12] = [
                0,
                1,
                2,
                100,
                1_000_000,
                0x01eb_851e, // 32,212,254 -> ~1.34s; just below 1 GHz i32::MAX clamp
                0x01eb_8520, // just above 1 GHz i32::MAX clamp
                0x38e3_8e38, // near 54 MHz i32::MAX clamp
                i32::MAX,
                -1,
                -1000,
                i32::MIN,
            ];
            for &(site_va, rt) in &tval_vas {
                for (idx, &t_i32) in tval_edges.iter().enumerate() {
                    // Check all 16 NZCV combinations on x19; cycle through 0..16 on others.
                    let nzcv_range = if rt == 19 { 0..16u64 } else { (idx as u64 & 0xf)..((idx as u64 & 0xf) + 1) };
                    for nzcv_in in nzcv_range {
                        let mut sim = A64Sim::new(site_va, 0, nzcv_in);
                        // Put garbage in upper 32 bits of Xr to verify 32-bit wR semantics.
                        sim.x[rt as usize] = 0xdead_beef_0000_0000u64 | ((t_i32 as u32) as u64);
                        let orig_x = sim.x;
                        let orig_sp = sim.sp;
                        let orig_nzcv = sim.nzcv;

                        sim.run_until(&kc, vbase, site_va + 4);

                        let expected_tval = if t_i32 <= 0 {
                            0u64
                        } else {
                            let scaled =
                                ((t_i32 as u128) * (exp_den as u128)) / (exp_num as u128);
                            scaled.min(0x7fff_ffffu128) as u64
                        };
                        assert_eq!(
                            sim.cntv_tval_el0,
                            Some(expected_tval),
                            "TVAL mismatch host={host_hz} rt=x{rt} t={t_i32}"
                        );
                        assert_eq!(sim.sp, orig_sp, "SP must be restored");
                        assert_eq!(
                            sim.nzcv, orig_nzcv,
                            "NZCV must be preserved on TVAL (in={nzcv_in:#x})"
                        );
                        for (r, &orig_val) in orig_x.iter().enumerate() {
                            assert_eq!(sim.x[r], orig_val, "register x{r} clobbered by TVAL x{rt}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn fails_closed_loudly_on_missing_prerequisites_and_reports_unpatched_sysregs() {
        let vbase: u64 = 0xffff_fe00_08c6_0000;
        let profile = test_profile(vbase);
        let mut kc = build_synthetic_kc(vbase);
        write_u32(&mut kc, vbase, TEST_COMMPAGE_VA, INSN_MOV_W8_1);
        write_u32(&mut kc, vbase, TEST_COMMPAGE_VA + 4, INSN_STRB_W8_X9_90);
        let s0 = TEST_TIMEBASE_CAVE_VA + TEST_TIMEBASE_CAVE_MAX as u64 + 0x100;
        write_u32(&mut kc, vbase, s0, INSN_MRS_CNTVCT_VAL | 10);
        write_u32(&mut kc, vbase, s0 + 4, INSN_MSR_CNTV_TVAL_VAL | 19);

        // 1. FairPlayIOKit::start not stubbed -> hard Err (never silent skip).
        let err = apply_timebase_to_24mhz_patch(&mut kc, vbase, &profile, HOST_1GHZ_TIMEBASE_HZ)
            .expect_err("must fail loudly when FairPlayIOKit::start is not stubbed");
        assert!(err.contains("FairPlayIOKit::start"), "unexpected err: {err}");

        // Stub FairPlayIOKit::start, corrupt commpage -> hard Err.
        write_u32(&mut kc, vbase, TEST_FAIRPLAY_START_VA, INSN_BTI_C);
        write_u32(&mut kc, vbase, TEST_FAIRPLAY_START_VA + 4, INSN_MOV_W0_0);
        write_u32(&mut kc, vbase, TEST_FAIRPLAY_START_VA + 8, INSN_RET);
        write_u32(&mut kc, vbase, TEST_COMMPAGE_VA, INSN_MOV_W8_0);
        let err = apply_timebase_to_24mhz_patch(&mut kc, vbase, &profile, HOST_RPI5_54MHZ_TIMEBASE_HZ)
            .expect_err("must fail loudly when _COMM_PAGE_USER_TIMEBASE mismatches");
        assert!(err.contains("_COMM_PAGE_USER_TIMEBASE"), "unexpected err: {err}");

        // Restore commpage, add unexpected CNTPCT / CNTVCTSS / CNTV_CVAL sysregs -> counted!
        write_u32(&mut kc, vbase, TEST_COMMPAGE_VA, INSN_MOV_W8_1);
        write_u32(&mut kc, vbase, s0 + 8, INSN_MRS_CNTPCT_VAL | 2);
        write_u32(&mut kc, vbase, s0 + 12, INSN_MRS_CNTVCTSS_VAL | 3);
        write_u32(&mut kc, vbase, s0 + 16, INSN_MSR_CNTV_CVAL_VAL | 4);
        write_u32(&mut kc, vbase, s0 + 20, INSN_MRS_CNTV_CVAL_VAL | 5);

        let summary =
            apply_timebase_to_24mhz_patch(&mut kc, vbase, &profile, HOST_RPI5_54MHZ_TIMEBASE_HZ)
                .expect("patch should succeed and report unpatched timer sysregs");
        assert_eq!(summary.unpatched_cntpct_sites, 1);
        assert_eq!(summary.unpatched_cntvctss_sites, 1);
        assert_eq!(summary.unpatched_cval_sites, 2);

        // 3. Missing TVAL site -> hard Err.
        let mut kc_no_tval = build_synthetic_kc(vbase);
        write_u32(&mut kc_no_tval, vbase, TEST_FAIRPLAY_START_VA, INSN_BTI_C);
        write_u32(&mut kc_no_tval, vbase, TEST_FAIRPLAY_START_VA + 4, INSN_MOV_W0_0);
        write_u32(&mut kc_no_tval, vbase, TEST_FAIRPLAY_START_VA + 8, INSN_RET);
        write_u32(&mut kc_no_tval, vbase, TEST_COMMPAGE_VA, INSN_MOV_W8_1);
        write_u32(&mut kc_no_tval, vbase, TEST_COMMPAGE_VA + 4, INSN_STRB_W8_X9_90);
        write_u32(&mut kc_no_tval, vbase, s0, INSN_MRS_CNTVCT_VAL | 10);
        let err = apply_timebase_to_24mhz_patch(&mut kc_no_tval, vbase, &profile, HOST_1GHZ_TIMEBASE_HZ)
            .expect_err("must fail loudly when 0 MSR CNTV_TVAL_EL0 sites are found");
        assert!(err.contains("CNTV_TVAL_EL0"), "unexpected err: {err}");
    }

    #[test]
    fn u64_reciprocal_division_plans_match_exact_quotient_across_boundaries() {
        let eval_plan = |plan: U64DivPlan, n: u64| -> u64 {
            match plan {
                U64DivPlan::Identity => n,
                U64DivPlan::Shift(s) => n >> s,
                U64DivPlan::MulShift { mult, shift } => {
                    ((((n as u128) * (mult as u128)) >> 64) as u64) >> shift
                }
                U64DivPlan::MulAddShift { mult, shift } => {
                    let t = (((n as u128) * (mult as u128)) >> 64) as u64;
                    let q = t.wrapping_add((n.wrapping_sub(t)) >> 1);
                    q >> shift
                }
            }
        };

        for d in [1u64, 2, 3, 4, 5, 7, 9, 25, 48, 125, 127, 1000, 1_000_000] {
            let full = plan_u64_div_full(d).expect("full plan must exist");
            let samples = [
                0u64,
                1,
                d.saturating_sub(1),
                d,
                d.saturating_add(1),
                d.saturating_mul(2).saturating_sub(1),
                d.saturating_mul(2),
                u32::MAX as u64,
                1u64 << 48,
                (1u64 << 63) - 1,
                1u64 << 63,
                u64::MAX - d,
                u64::MAX - 1,
                u64::MAX,
            ];
            for n in samples {
                assert_eq!(eval_plan(full, n), n / d, "full plan mismatch d={d} n={n}");
            }

            let max_y = d.saturating_mul(10_000).min(1u64 << 48);
            let bounded = plan_u64_div_bounded(d, max_y).expect("bounded plan must exist");
            for y in [0u64, 1, d.saturating_sub(1), d, d + 1, max_y.saturating_sub(1), max_y] {
                assert_eq!(
                    eval_plan(bounded, y),
                    y / d,
                    "bounded plan mismatch d={d} y={y}"
                );
            }
        }
    }
}
