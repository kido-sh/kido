// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! 1:1 same-PC ARMv8.3-A/v8.4-A/v8.5-A (`arm64e`) to ARMv8.2-A (Cortex-A76)
//! instruction rewriter, detector, and post-rewrite verifier.
//!
//! Cortex-A76 lacks hardware `FEAT_PAuth`, `FEAT_SB`, `FEAT_TLBIOS`,
//! `FEAT_TLBIRANGE`, `FEAT_DIT`, `FEAT_MTE` (`TCO`), and `FEAT_ECV`.
//! HINT-space encodings (`PACIBSP`, `AUTIBSP`, `PACIASP`, `AUTIASP`,
//! `XPACLRI`, `BTI`) already execute as 1-cycle hardware NOPs on ARMv8.2-A
//! and are preserved unmodified.
//!
//! Non-1:1 authenticated loads (`LDRAA`, `LDRAB`) cannot be lowered in place
//! without clobbering state or losing pre-index writeback semantics; they are
//! detected for telemetry and left intact for runtime EL1 trap emulation.

use std::fmt;

/// Architectural execution space controlling privileged-only rewrites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecSpace {
    /// Kernel image (`__TEXT_EXEC`): rewrites `ERETAA`/`ERETAB` and
    /// `TLBIOS`/`TLBIRANGE` in addition to shared PAC/SB/PSTATE rules.
    Kernel,
    /// User-space EL0 code: rewrites `FEAT_ECV` self-synchronized counter
    /// reads (`CNTVCTSS_EL0`/`CNTPCTSS_EL0`) and leaves EL1-only opcodes alone.
    User,
}

/// Classification of a 1:1 instruction rewrite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RewriteClass {
    /// `RETAA` / `RETAB` -> `RET`
    RetAuth,
    /// `ERETAA` / `ERETAB` -> `ERET` (kernel space only)
    EretAuth,
    /// `BRAA` / `BRAB` / `BRAAZ` / `BRABZ` -> `BR Xn`
    BrAuth,
    /// `BLRAA` / `BLRAB` / `BLRAAZ` / `BLRABZ` -> `BLR Xn`
    BlrAuth,
    /// `PAC*` / `AUT*` / `XPAC*` (1-source `0xDAC1xxxx`) -> `NOP`
    PacAutXpac,
    /// `PACGA Xd, Xn, Xm` -> `MOV Xd, XZR`
    Pacga,
    /// `SB` -> `ISB`
    SpecBarrier,
    /// `TLBIOS` / `TLBIRANGE` inner/outer-shareable -> `TLBI VMALLE1IS`
    TlbiRangeIs,
    /// `TLBIRANGE` local (`CRm=6`) -> `TLBI VMALLE1`
    TlbiRangeLocal,
    /// `MSR`/`MRS` `DIT`/`SSBS`/`TCO` -> `NOP` / `MOV Xt, XZR`
    SysPstate,
    /// `MRS CNTVCTSS_EL0` / `CNTPCTSS_EL0` -> `CNTVCT_EL0` / `CNTPCT_EL0` (user space only)
    EcvCounter,
}

/// Result of translating one 32-bit little-endian A64 instruction word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RewriteOutcome {
    pub word: u32,
    pub class: Option<RewriteClass>,
}

/// Canonical ARMv8.0-A / ARMv8.2-A target encodings.
pub const INSN_NOP: u32 = 0xD503_201F;
pub const INSN_ISB: u32 = 0xD503_3FDF;
pub const INSN_RET: u32 = 0xD65F_03C0;
pub const INSN_ERET: u32 = 0xD69F_03E0;
pub const INSN_BR_BASE: u32 = 0xD61F_0000;
pub const INSN_BLR_BASE: u32 = 0xD63F_0000;
pub const INSN_MOV_XZR_BASE: u32 = 0xAA1F_03E0;
pub const INSN_TLBI_VMALLE1IS: u32 = 0xD508_831F;
pub const INSN_TLBI_VMALLE1: u32 = 0xD508_871F;

/// Per-class instruction rewrite and detection counters.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RewriteStats {
    pub words_scanned: u64,
    pub ret_auth: u64,
    pub eret_auth: u64,
    pub br_auth: u64,
    pub blr_auth: u64,
    pub pac_aut_xpac: u64,
    pub pacga: u64,
    pub spec_barrier: u64,
    pub tlbi_range_is: u64,
    pub tlbi_range_local: u64,
    pub sys_pstate: u64,
    pub ecv_counter: u64,
    pub ldr_auth_detected: u64,
    pub hint_pauth_intact: u64,
}

impl RewriteStats {
    /// Total number of instructions rewritten 1:1.
    #[must_use]
    pub const fn total_rewritten(&self) -> u64 {
        self.ret_auth
            + self.eret_auth
            + self.br_auth
            + self.blr_auth
            + self.pac_aut_xpac
            + self.pacga
            + self.spec_barrier
            + self.tlbi_range_is
            + self.tlbi_range_local
            + self.sys_pstate
            + self.ecv_counter
    }

    /// Record a rewritten class in telemetry counters.
    pub const fn record_rewrite(&mut self, class: RewriteClass) {
        match class {
            RewriteClass::RetAuth => self.ret_auth += 1,
            RewriteClass::EretAuth => self.eret_auth += 1,
            RewriteClass::BrAuth => self.br_auth += 1,
            RewriteClass::BlrAuth => self.blr_auth += 1,
            RewriteClass::PacAutXpac => self.pac_aut_xpac += 1,
            RewriteClass::Pacga => self.pacga += 1,
            RewriteClass::SpecBarrier => self.spec_barrier += 1,
            RewriteClass::TlbiRangeIs => self.tlbi_range_is += 1,
            RewriteClass::TlbiRangeLocal => self.tlbi_range_local += 1,
            RewriteClass::SysPstate => self.sys_pstate += 1,
            RewriteClass::EcvCounter => self.ecv_counter += 1,
        }
    }
}

impl fmt::Display for RewriteStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "scanned={} rewritten={} (RET={} ERET={} BR={} BLR={} PAC/AUT/XPAC={} PACGA={} SB={} TLBI_IS={} TLBI_LOCAL={} SYS_PSTATE={} ECV={}) ldr_auth={} hint_pauth_bti={}",
            self.words_scanned,
            self.total_rewritten(),
            self.ret_auth,
            self.eret_auth,
            self.br_auth,
            self.blr_auth,
            self.pac_aut_xpac,
            self.pacga,
            self.spec_barrier,
            self.tlbi_range_is,
            self.tlbi_range_local,
            self.sys_pstate,
            self.ecv_counter,
            self.ldr_auth_detected,
            self.hint_pauth_intact,
        )
    }
}

/// Post-rewrite verification result over a code region.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub words_checked: u64,
    pub remaining_rewritable: u64,
    pub first_remaining_offset: Option<usize>,
    pub first_remaining_word: Option<u32>,
    pub ldr_auth_count: u64,
    pub ldr_auth_offsets: Vec<usize>,
}

impl VerifyReport {
    /// Returns `true` when zero forbidden rewritable instructions remain.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.remaining_rewritable == 0
    }
}

/// Returns `true` if `word` is `LDRAA` or `LDRAB` (authenticated load).
///
/// Encoding: `1111_1000_0M1S_iiii_iiii_iW10_nnnn_tttt`
/// (`mask = 0xFF20_0400`, `match = 0xF820_0400`).
#[must_use]
pub const fn is_ldr_auth(word: u32) -> bool {
    (word & 0xFF20_0400) == 0xF820_0400
}

/// Returns `true` if `word` is a HINT-space `FEAT_PAuth` or `FEAT_BTI`
/// instruction (`PACIASP`, `PACIBSP`, `AUTIASP`, `AUTIBSP`, `PACIA1716`,
/// `PACIB1716`, `AUTIA1716`, `AUTIB1716`, `PACIAZ`, `PACIBZ`, `AUTIAZ`,
/// `AUTIBZ`, `XPACLRI`, `BTI`).
///
/// All HINT encodings (`0xD503_201F..=0xD503_2FFF`) execute as 1-cycle
/// hardware NOPs on ARMv8.2-A (Cortex-A76) and must remain untouched.
#[must_use]
pub const fn is_hint_pauth_or_bti(word: u32) -> bool {
    if (word & 0xFFFF_F01F) != 0xD503_201F {
        return false;
    }
    let crm = (word >> 8) & 0xF;
    let op2 = (word >> 5) & 0x7;
    match crm {
        // XPACLRI (CRm=0, op2=7), PACIA1716/IB1716/AUTIA1716/IB1716 (CRm=1, op2=0/2/4/6)
        0 => op2 == 7,
        1 => matches!(op2, 0 | 2 | 4 | 6),
        // PACIAZ/IASP/IBZ/IBSP/AUTIAZ/IASP/IBZ/IBSP (CRm=3, op2=0..=7)
        3 => true,
        // BTI / BTI c / BTI j / BTI jc (CRm=4, op2=0/2/4/6)
        4 => matches!(op2, 0 | 2 | 4 | 6),
        _ => false,
    }
}

/// Translate a single 32-bit little-endian A64 instruction word for ARMv8.2-A.
///
/// Returns the replacement word and its [`RewriteClass`], or the original word
/// with `class: None` when no 1:1 rewrite applies.
#[must_use]
pub const fn rewrite_insn(word: u32, space: ExecSpace) -> RewriteOutcome {
    match word >> 24 {
        0xD5 => rewrite_system_insn(word, space),
        0xD6 => rewrite_branch_d6(word, space),
        0xD7 => rewrite_branch_d7(word),
        0xDA => {
            // PACIA/IB/DA/DB, AUTIA/IB/DA/DB, PACIZA/B/DZA/B, AUTIZA/B/DZA/B, XPACI, XPACD
            if (word & 0xFFFF_C000) == 0xDAC1_0000 || (word & 0xFFFF_F800) == 0xDAC1_4000 {
                RewriteOutcome {
                    word: INSN_NOP,
                    class: Some(RewriteClass::PacAutXpac),
                }
            } else {
                RewriteOutcome { word, class: None }
            }
        }
        0x9A => {
            // PACGA Xd, Xn, Xm -> MOV Xd, XZR
            if (word & 0xFFE0_FC00) == 0x9AC0_3000 {
                RewriteOutcome {
                    word: INSN_MOV_XZR_BASE | (word & 0x1F),
                    class: Some(RewriteClass::Pacga),
                }
            } else {
                RewriteOutcome { word, class: None }
            }
        }
        _ => RewriteOutcome { word, class: None },
    }
}

const fn rewrite_system_insn(word: u32, space: ExecSpace) -> RewriteOutcome {
    // SB -> ISB
    if word == 0xD503_30FF {
        return RewriteOutcome {
            word: INSN_ISB,
            class: Some(RewriteClass::SpecBarrier),
        };
    }

    // MSR DIT, #imm (0xD503_4x5F) and MSR TCO, #imm (0xD503_4x9F) -> NOP.
    // Leaves MSR SSBS, #imm (native on Cortex-A76 r4) and MSR DAIFSet/DAIFClr intact.
    if (word & 0xFFFF_F0FF) == 0xD503_405F || (word & 0xFFFF_F0FF) == 0xD503_409F {
        return RewriteOutcome {
            word: INSN_NOP,
            class: Some(RewriteClass::SysPstate),
        };
    }

    // MSR DIT/SSBS/TCO, Xt -> NOP
    //   DIT:  0xD51B_42A0 | Rt
    //   SSBS: 0xD51B_42C0 | Rt
    //   TCO:  0xD51B_42E0 | Rt
    if (word & 0xFFFF_FFE0) == 0xD51B_42A0 || (word & 0xFFFF_FFC0) == 0xD51B_42C0 {
        return RewriteOutcome {
            word: INSN_NOP,
            class: Some(RewriteClass::SysPstate),
        };
    }

    // MRS Xt, DIT/SSBS/TCO -> MOV Xt, XZR
    if (word & 0xFFFF_FFE0) == 0xD53B_42A0 || (word & 0xFFFF_FFC0) == 0xD53B_42C0 {
        return RewriteOutcome {
            word: INSN_MOV_XZR_BASE | (word & 0x1F),
            class: Some(RewriteClass::SysPstate),
        };
    }

    match space {
        ExecSpace::User => {
            // FEAT_ECV: MRS Xt, CNTVCTSS_EL0 -> CNTVCT_EL0; CNTPCTSS_EL0 -> CNTPCT_EL0
            let reg = word & !0x1F;
            if reg == 0xD53B_E0C0 || reg == 0xD53B_E0A0 {
                return RewriteOutcome {
                    word: word & !0x80,
                    class: Some(RewriteClass::EcvCounter),
                };
            }
        }
        ExecSpace::Kernel => {
            // EL1 TLBI (op1=0, CRn=8): CRm=3 (IS) and CRm=7 (local) are ARMv8.0-A native.
            // CRm=6 (local range) lowers to TLBI VMALLE1; other CRm (TLBIOS/TLBIRANGE IS/OS)
            // lower to TLBI VMALLE1IS.
            if (word >> 12) == 0xD5088 {
                let crm = (word >> 8) & 0xF;
                if crm == 6 {
                    return RewriteOutcome {
                        word: INSN_TLBI_VMALLE1,
                        class: Some(RewriteClass::TlbiRangeLocal),
                    };
                }
                if crm != 3 && crm != 7 {
                    return RewriteOutcome {
                        word: INSN_TLBI_VMALLE1IS,
                        class: Some(RewriteClass::TlbiRangeIs),
                    };
                }
            }
        }
    }

    RewriteOutcome { word, class: None }
}

const fn rewrite_branch_d6(word: u32, space: ExecSpace) -> RewriteOutcome {
    // RETAA (0xD65F_0BFF) / RETAB (0xD65F_0FFF) -> RET
    if (word & 0xFFFF_FBFF) == 0xD65F_0BFF {
        return RewriteOutcome {
            word: INSN_RET,
            class: Some(RewriteClass::RetAuth),
        };
    }

    // ERETAA (0xD69F_0BFF) / ERETAB (0xD69F_0FFF) -> ERET (kernel space only)
    if matches!(space, ExecSpace::Kernel) && (word & 0xFFFF_FBFF) == 0xD69F_0BFF {
        return RewriteOutcome {
            word: INSN_ERET,
            class: Some(RewriteClass::EretAuth),
        };
    }

    // BRAAZ / BRABZ -> BR Xn
    if (word & 0xFFFF_F81F) == 0xD61F_081F {
        return RewriteOutcome {
            word: INSN_BR_BASE | (word & 0x0000_03E0),
            class: Some(RewriteClass::BrAuth),
        };
    }

    // BLRAAZ / BLRABZ -> BLR Xn
    if (word & 0xFFFF_F81F) == 0xD63F_081F {
        return RewriteOutcome {
            word: INSN_BLR_BASE | (word & 0x0000_03E0),
            class: Some(RewriteClass::BlrAuth),
        };
    }

    RewriteOutcome { word, class: None }
}

const fn rewrite_branch_d7(word: u32) -> RewriteOutcome {
    // BRAA / BRAB -> BR Xn
    if (word & 0xFFFF_F800) == 0xD71F_0800 {
        return RewriteOutcome {
            word: INSN_BR_BASE | (word & 0x0000_03E0),
            class: Some(RewriteClass::BrAuth),
        };
    }

    // BLRAA / BLRAB -> BLR Xn
    if (word & 0xFFFF_F800) == 0xD73F_0800 {
        return RewriteOutcome {
            word: INSN_BLR_BASE | (word & 0x0000_03E0),
            class: Some(RewriteClass::BlrAuth),
        };
    }

    RewriteOutcome { word, class: None }
}

/// Rewrite a little-endian byte buffer of 32-bit A64 instructions in place.
///
/// The slice length must be a multiple of 4; trailing bytes beyond the last
/// 4-byte boundary are ignored by `chunks_exact_mut(4)` (callers should
/// validate alignment up front).
pub fn rewrite_bytes_in_place(buf: &mut [u8], space: ExecSpace) -> RewriteStats {
    let mut stats = RewriteStats::default();
    for chunk in buf.chunks_exact_mut(4) {
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        stats.words_scanned += 1;
        let out = rewrite_insn(word, space);
        if let Some(class) = out.class {
            chunk.copy_from_slice(&out.word.to_le_bytes());
            stats.record_rewrite(class);
        } else if is_ldr_auth(word) {
            stats.ldr_auth_detected += 1;
        } else if is_hint_pauth_or_bti(word) {
            stats.hint_pauth_intact += 1;
        }
    }
    stats
}

/// Scan a little-endian byte buffer without mutating it, returning the exact
/// telemetry counts that an in-place rewrite would produce.
#[must_use]
pub fn scan_bytes(buf: &[u8], space: ExecSpace) -> RewriteStats {
    let mut stats = RewriteStats::default();
    for chunk in buf.chunks_exact(4) {
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        stats.words_scanned += 1;
        let out = rewrite_insn(word, space);
        if let Some(class) = out.class {
            stats.record_rewrite(class);
        } else if is_ldr_auth(word) {
            stats.ldr_auth_detected += 1;
        } else if is_hint_pauth_or_bti(word) {
            stats.hint_pauth_intact += 1;
        }
    }
    stats
}

/// Verify that a rewritten little-endian code buffer contains zero remaining
/// rewritable ARMv8.3+ PAC/SB/TLBIRANGE/PSTATE (and user ECV) instructions.
#[must_use]
pub fn verify_bytes(buf: &[u8], space: ExecSpace) -> VerifyReport {
    let mut report = VerifyReport::default();
    for (idx, chunk) in buf.chunks_exact(4).enumerate() {
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        report.words_checked += 1;
        let out = rewrite_insn(word, space);
        if out.class.is_some() {
            report.remaining_rewritable += 1;
            if report.first_remaining_offset.is_none() {
                report.first_remaining_offset = Some(idx * 4);
                report.first_remaining_word = Some(word);
            }
        } else if is_ldr_auth(word) {
            report.ldr_auth_count += 1;
            report.ldr_auth_offsets.push(idx * 4);
        }
    }
    report
}
