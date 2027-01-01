//! ARM64 KVM guest `ID_AA64*_EL1` ISA register inspection and `vma2` sanitization.
//!
//! Stock macOS 27 `vma2` probes all optional ARM64 CPU ISA extensions directly from
//! architectural `ID_AA64{PFR0..2,ZFR0,ISAR0..3,MMFR0..2,SMFR0}_EL1` registers (never
//! from ADT `/cpus/cpuN` properties). This module audits those registers, preserves
//! every safe ARMv8.2-v9.2 extension exposed by host KVM, and masks only extensions
//! that are unemulated or incompatible with the active VM configuration (such as
//! SVE/SME/MTE, BTI/PAuth under `isa_compat`, or `WFxT`/`ECV` under 24 MHz virtual
//! timebase scaling).

/// Architectural ARM64 `ID_AA64*_EL1` register snapshot for a KVM vCPU.
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Arm64IdRegs {
    pub pfr0: u64,
    pub pfr1: u64,
    pub pfr2: Option<u64>,
    pub zfr0: Option<u64>,
    pub isar0: u64,
    pub isar1: u64,
    pub isar2: Option<u64>,
    pub mmfr0: u64,
    pub mmfr1: u64,
    pub mmfr2: u64,
}

/// Identifies a single writable ARM64 `ID_AA64*_EL1` register.
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arm64IdRegKind {
    Pfr0,
    Pfr1,
    Pfr2,
    Zfr0,
    Isar1,
    Isar2,
    Mmfr0,
}

#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
impl Arm64IdRegKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Pfr0 => "ID_AA64PFR0_EL1",
            Self::Pfr1 => "ID_AA64PFR1_EL1",
            Self::Pfr2 => "ID_AA64PFR2_EL1",
            Self::Zfr0 => "ID_AA64ZFR0_EL1",
            Self::Isar1 => "ID_AA64ISAR1_EL1",
            Self::Isar2 => "ID_AA64ISAR2_EL1",
            Self::Mmfr0 => "ID_AA64MMFR0_EL1",
        }
    }
}

/// Planned `KVM_SET_ONE_REG` sanitization write for one ID register.
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdRegWrite {
    pub kind: Arm64IdRegKind,
    pub old_val: u64,
    pub new_val: u64,
}

/// Policy parameters governing safe ARM64 ISA exposure for a `vma2` guest.
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Vma2IsaPolicy {
    /// True when host KVM enabled `KVM_ARM_VCPU_PTRAUTH_{ADDRESS,GENERIC}`.
    pub ptrauth_enabled: bool,
    /// True when offline/EL1 non-PAuth binary translation (`isa_compat`) is active.
    pub isa_compat: bool,
    /// True when the kernelcache virtual timebase patch scales host `CNTFRQ_EL0 != 24 MHz`.
    pub timebase_scaled: bool,
}

/// Result of applying [`Vma2IsaPolicy`] to a vCPU's raw KVM ID registers.
#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vma2IsaSanitizePlan {
    pub sanitized: Arm64IdRegs,
    pub writes: Vec<IdRegWrite>,
    pub masked_features: Vec<&'static str>,
}

// 4-bit architectural ID register field masks.
const PFR0_SVE_MASK: u64 = 0xf << 32;

const PFR1_BT_MASK: u64 = 0xf;
const PFR1_MTE_MASK: u64 = 0xf << 8;
const PFR1_SME_MASK: u64 = 0xf << 24;
#[cfg(test)]
const PFR1_CSV2_FRAC_MASK: u64 = 0xf << 32;
const PFR1_NMI_MASK: u64 = 0xf << 36;
const PFR1_MTE_FRAC_MASK: u64 = 0xf << 40;
const PFR1_MTEX_MASK: u64 = 0xf << 52;

const PFR2_MTEPERM_MASK: u64 = 0xf;
const PFR2_MTESTOREONLY_MASK: u64 = 0xf << 4;
const PFR2_MTEFAR_MASK: u64 = 0xf << 8;
const PFR2_ALL_MTE_MASK: u64 = PFR2_MTEPERM_MASK | PFR2_MTESTOREONLY_MASK | PFR2_MTEFAR_MASK;

const ISAR1_APA_MASK: u64 = 0xf << 4;
const ISAR1_API_MASK: u64 = 0xf << 8;
const ISAR1_GPA_MASK: u64 = 0xf << 24;
const ISAR1_GPI_MASK: u64 = 0xf << 28;
const ISAR1_ALL_PAUTH_MASK: u64 = ISAR1_APA_MASK | ISAR1_API_MASK | ISAR1_GPA_MASK | ISAR1_GPI_MASK;

const ISAR2_WFWT_MASK: u64 = 0xf;
const ISAR2_GPA3_MASK: u64 = 0xf << 8;
const ISAR2_APA3_MASK: u64 = 0xf << 12;
const ISAR2_ALL_PAUTH3_MASK: u64 = ISAR2_GPA3_MASK | ISAR2_APA3_MASK;

const MMFR0_ECV_MASK: u64 = 0xf << 60;

#[inline]
const fn field4(reg: u64, shift: u32) -> u8 {
    ((reg >> shift) & 0xf) as u8
}

#[cfg_attr(not(all(target_os = "linux", target_arch = "aarch64")), allow(dead_code))]
impl Arm64IdRegs {
    /// Returns true if any architectural Pointer Authentication address field
    /// (`ID_AA64ISAR1_EL1.{APA,API}` or `ID_AA64ISAR2_EL1.APA3`) is non-zero.
    pub const fn has_hw_pauth(&self) -> bool {
        field4(self.isar1, 4) != 0
            || field4(self.isar1, 8) != 0
            || match self.isar2 {
                Some(v) => field4(v, 12) != 0,
                None => false,
            }
    }

    /// Computes the sanitized `ID_AA64*_EL1` register values and minimal write diff
    /// for a `vma2` guest.
    ///
    /// Preserves every safe ARMv8.2-v9.2 compute, SIMD, crypto, atomic, and barrier
    /// extension advertised by host KVM (`AES`, `PMULL`, `SHA1`, `SHA256`, `SHA512`,
    /// `SHA3`, `CRC32`, `LSE`, `LSE2`, `RDM`, `DotProd`, `FP16`, `FHM`, `FlagM/2`,
    /// `DPB/2`, `JSCVT`, `FCMA`, `LRCPC/2`, `FRINTTS`, `SB`, `SPECRES`, `BF16`,
    /// `I8MM`, `RPRES`, `HBC`, `CSSC`, `LUT`, `DIT`, `SSBS`, `CSV2/3`, `AFP`).
    ///
    /// Masks only unemulated or configuration-incompatible features:
    /// - `SVE` + `ID_AA64ZFR0_EL1`: XNU lacks SVE Z/P context save/restore.
    /// - `SME`: KVM does not expose SME ZA state.
    /// - `MTE`/`MTE_frac`/`MTEX`/`MTEPERM`: `KVM_CAP_ARM_MTE` is not enabled.
    /// - `NMI`: vGIC/GICv2m does not configure FEAT_NMI super-priority delivery.
    /// - `BTI`: masked only when `isa_compat` rewrites code without BTI landing pads.
    /// - `PAuth` (`APA/API/GPA/GPI/APA3/GPA3`): masked when `!ptrauth_enabled || isa_compat`.
    /// - `WFxT` and `ECV`: masked when `timebase_scaled` is true because `WFET`/`WFIT`
    ///   and `CNTVCTSS_EL0` observe raw unscaled host counter ticks rather than the
    ///   patched 24 MHz virtual timebase.
    pub fn sanitize_for_vma2(&self, policy: Vma2IsaPolicy) -> Vma2IsaSanitizePlan {
        let mut out = *self;
        let mut writes = Vec::new();
        let mut masked = Vec::new();

        // 1. ID_AA64PFR0_EL1: mask SVE (bits [35:32]).
        let new_pfr0 = self.pfr0 & !PFR0_SVE_MASK;
        if new_pfr0 != self.pfr0 {
            masked.push("SVE");
            out.pfr0 = new_pfr0;
            writes.push(IdRegWrite {
                kind: Arm64IdRegKind::Pfr0,
                old_val: self.pfr0,
                new_val: new_pfr0,
            });
        }

        // 2. ID_AA64ZFR0_EL1: RAZ when SVE is masked.
        if let Some(zfr0) = self.zfr0 {
            if zfr0 != 0 {
                masked.push("ZFR0");
                out.zfr0 = Some(0);
                writes.push(IdRegWrite {
                    kind: Arm64IdRegKind::Zfr0,
                    old_val: zfr0,
                    new_val: 0,
                });
            }
        }

        // 3. ID_AA64PFR1_EL1: always mask MTE, SME, NMI; mask BTI only under isa_compat.
        let mut pfr1_clear =
            PFR1_MTE_MASK | PFR1_SME_MASK | PFR1_NMI_MASK | PFR1_MTE_FRAC_MASK | PFR1_MTEX_MASK;
        if policy.isa_compat {
            pfr1_clear |= PFR1_BT_MASK;
        }
        let new_pfr1 = self.pfr1 & !pfr1_clear;
        if new_pfr1 != self.pfr1 {
            if (self.pfr1 & (PFR1_MTE_MASK | PFR1_MTE_FRAC_MASK | PFR1_MTEX_MASK)) != 0 {
                masked.push("MTE");
            }
            if (self.pfr1 & PFR1_SME_MASK) != 0 {
                masked.push("SME");
            }
            if (self.pfr1 & PFR1_NMI_MASK) != 0 {
                masked.push("NMI");
            }
            if policy.isa_compat && (self.pfr1 & PFR1_BT_MASK) != 0 {
                masked.push("BTI");
            }
            out.pfr1 = new_pfr1;
            writes.push(IdRegWrite {
                kind: Arm64IdRegKind::Pfr1,
                old_val: self.pfr1,
                new_val: new_pfr1,
            });
        }

        // 4. ID_AA64PFR2_EL1: mask MTE sub-fields (MTEPERM/MTESTOREONLY/MTEFAR) for MTE=0.
        if let Some(pfr2) = self.pfr2 {
            let new_pfr2 = pfr2 & !PFR2_ALL_MTE_MASK;
            if new_pfr2 != pfr2 {
                masked.push("MTEPERM");
                out.pfr2 = Some(new_pfr2);
                writes.push(IdRegWrite {
                    kind: Arm64IdRegKind::Pfr2,
                    old_val: pfr2,
                    new_val: new_pfr2,
                });
            }
        }

        // 5. ID_AA64ISAR1_EL1: mask PAuth fields when ptrauth is disabled or isa_compat is active.
        let mask_pauth = !policy.ptrauth_enabled || policy.isa_compat;
        if mask_pauth {
            let new_isar1 = self.isar1 & !ISAR1_ALL_PAUTH_MASK;
            if new_isar1 != self.isar1 {
                masked.push("PAuth");
                out.isar1 = new_isar1;
                writes.push(IdRegWrite {
                    kind: Arm64IdRegKind::Isar1,
                    old_val: self.isar1,
                    new_val: new_isar1,
                });
            }
        }

        // 6. ID_AA64ISAR2_EL1: mask WFxT under virtual 24 MHz timebase; mask APA3/GPA3 with PAuth.
        if let Some(isar2) = self.isar2 {
            let mut isar2_clear = 0u64;
            if policy.timebase_scaled {
                isar2_clear |= ISAR2_WFWT_MASK;
            }
            if mask_pauth {
                isar2_clear |= ISAR2_ALL_PAUTH3_MASK;
            }
            let new_isar2 = isar2 & !isar2_clear;
            if new_isar2 != isar2 {
                if policy.timebase_scaled && (isar2 & ISAR2_WFWT_MASK) != 0 {
                    masked.push("WFxT");
                }
                if mask_pauth && (isar2 & ISAR2_ALL_PAUTH3_MASK) != 0 {
                    masked.push("PAuth3");
                }
                out.isar2 = Some(new_isar2);
                writes.push(IdRegWrite {
                    kind: Arm64IdRegKind::Isar2,
                    old_val: isar2,
                    new_val: new_isar2,
                });
            }
        }

        // 7. ID_AA64MMFR0_EL1: mask ECV under virtual 24 MHz timebase scaling so CNTVCTSS_EL0
        //    is not advertised to guest userspace/kernel with unscaled host ticks.
        if policy.timebase_scaled {
            let new_mmfr0 = self.mmfr0 & !MMFR0_ECV_MASK;
            if new_mmfr0 != self.mmfr0 {
                masked.push("ECV");
                out.mmfr0 = new_mmfr0;
                writes.push(IdRegWrite {
                    kind: Arm64IdRegKind::Mmfr0,
                    old_val: self.mmfr0,
                    new_val: new_mmfr0,
                });
            }
        }

        Vma2IsaSanitizePlan {
            sanitized: out,
            writes,
            masked_features: masked,
        }
    }

    /// Returns the ordered list of architectural ARM64 ISA extensions exposed by
    /// these ID registers (matching the exact fields checked by stock macOS 27 `vma2`).
    pub fn exposed_features(&self) -> Vec<&'static str> {
        let mut feats = Vec::with_capacity(32);

        // ID_AA64ISAR0_EL1
        let aes = field4(self.isar0, 4);
        if aes >= 1 {
            feats.push("AES");
        }
        if aes >= 2 {
            feats.push("PMULL");
        }
        if field4(self.isar0, 8) >= 1 {
            feats.push("SHA1");
        }
        let sha2 = field4(self.isar0, 12);
        if sha2 >= 1 {
            feats.push("SHA256");
        }
        if sha2 >= 2 {
            feats.push("SHA512");
        }
        if field4(self.isar0, 16) == 1 {
            feats.push("CRC32");
        }
        if field4(self.isar0, 20) >= 2 {
            feats.push("LSE");
        }
        if field4(self.isar0, 28) >= 1 {
            feats.push("RDM");
        }
        if field4(self.isar0, 32) >= 1 {
            feats.push("SHA3");
        }
        if field4(self.isar0, 44) >= 1 {
            feats.push("DotProd");
        }
        if field4(self.isar0, 48) >= 1 {
            feats.push("FHM");
        }
        let ts = field4(self.isar0, 52);
        if ts >= 1 {
            feats.push("FlagM");
        }
        if ts >= 2 {
            feats.push("FlagM2");
        }
        if field4(self.isar0, 56) >= 2 {
            feats.push("TLBIRANGE");
        }

        // ID_AA64ISAR1_EL1
        let dpb = field4(self.isar1, 0);
        if dpb >= 1 {
            feats.push("DPB");
        }
        if dpb >= 2 {
            feats.push("DPB2");
        }
        if self.has_hw_pauth() {
            feats.push("PAuth");
        }
        if field4(self.isar1, 12) >= 1 {
            feats.push("JSCVT");
        }
        if field4(self.isar1, 16) >= 1 {
            feats.push("FCMA");
        }
        let lrcpc = field4(self.isar1, 20);
        if lrcpc >= 1 {
            feats.push("LRCPC");
        }
        if lrcpc >= 2 {
            feats.push("LRCPC2");
        }
        if field4(self.isar1, 32) >= 1 {
            feats.push("FRINTTS");
        }
        if field4(self.isar1, 36) >= 1 {
            feats.push("SB");
        }
        if field4(self.isar1, 40) >= 1 {
            feats.push("SPECRES");
        }
        let bf16 = field4(self.isar1, 44);
        if bf16 >= 1 {
            feats.push("BF16");
        }
        if bf16 >= 2 {
            feats.push("EBF16");
        }
        if field4(self.isar1, 52) >= 1 {
            feats.push("I8MM");
        }

        // ID_AA64ISAR2_EL1
        if let Some(isar2) = self.isar2 {
            if field4(isar2, 0) >= 1 {
                feats.push("WFxT");
            }
            if field4(isar2, 4) >= 1 {
                feats.push("RPRES");
            }
            if field4(isar2, 20) >= 1 {
                feats.push("HBC");
            }
            if field4(isar2, 52) >= 1 {
                feats.push("CSSC");
            }
            if field4(isar2, 56) >= 1 {
                feats.push("LUT");
            }
        }

        // ID_AA64PFR0_EL1
        let advsimd = field4(self.pfr0, 20);
        if advsimd != 0xf && advsimd >= 1 {
            feats.push("FP16");
        }
        if field4(self.pfr0, 48) >= 1 {
            feats.push("DIT");
        }
        if field4(self.pfr0, 56) >= 1 {
            feats.push("CSV2");
        }
        if field4(self.pfr0, 60) >= 1 {
            feats.push("CSV3");
        }

        // ID_AA64PFR1_EL1
        if field4(self.pfr1, 0) >= 1 {
            feats.push("BTI");
        }
        if field4(self.pfr1, 4) >= 1 {
            feats.push("SSBS");
        }

        // ID_AA64MMFR0/1/2_EL1
        if field4(self.mmfr0, 60) >= 1 {
            feats.push("ECV");
        }
        if field4(self.mmfr1, 44) == 1 {
            feats.push("AFP");
        }
        if field4(self.mmfr2, 32) >= 1 {
            feats.push("LSE2");
        }

        feats
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_armv92_regs() -> Arm64IdRegs {
        Arm64IdRegs {
            // FP=1, AdvSIMD=1 (FP16), SVE=1, DIT=1, CSV2=2, CSV3=1
            pfr0: (1 << 16) | (1 << 20) | (1 << 32) | (1 << 48) | (2 << 56) | (1 << 60),
            // BT=1, SSBS=2, MTE=2, SME=1, CSV2_frac=2, NMI=2, MTE_frac=1, MTEX=1
            pfr1: 1 | (2 << 4) | (2 << 8) | (1 << 24) | (2 << 32) | (2 << 36) | (1 << 40) | (1 << 52),
            // MTEPERM=1, MTESTOREONLY=1, MTEFAR=1
            pfr2: Some(1 | (1 << 4) | (1 << 8)),
            // SVE_B16B16=1
            zfr0: Some(1 << 24),
            // AES=2, SHA1=1, SHA2=2, CRC32=1, Atomic=2, RDM=1, SHA3=1, DP=1, FHM=1, TS=2, TLB=2
            isar0: (2 << 4)
                | (1 << 8)
                | (2 << 12)
                | (1 << 16)
                | (2 << 20)
                | (1 << 28)
                | (1 << 32)
                | (1 << 44)
                | (1 << 48)
                | (2 << 52)
                | (2 << 56),
            // DPB=2, JSCVT=1, FCMA=1, LRCPC=2, FRINTTS=1, SB=1, SPECRES=1, BF16=1, I8MM=1
            isar1: 2
                | (1 << 12)
                | (1 << 16)
                | (2 << 20)
                | (1 << 32)
                | (1 << 36)
                | (1 << 40)
                | (1 << 44)
                | (1 << 52),
            // WFxT=2, RPRES=1, GPA3=1, APA3=5, BC=1, CSSC=1
            isar2: Some(2 | (1 << 4) | (1 << 8) | (5 << 12) | (1 << 20) | (1 << 52)),
            // PARange=2 (40b), ASIDBits=2, TGran16=1, ECV=2
            mmfr0: 2 | (2 << 4) | (1 << 20) | (2 << 60),
            // AFP=1
            mmfr1: 1 << 44,
            // CnP=1, AT=1 (LSE2), FWB=1
            mmfr2: 1 | (1 << 32) | (1 << 40),
        }
    }

    #[test]
    fn armv92_native_24mhz_preserves_safe_extensions_and_masks_unsafe_ones() {
        let raw = sample_armv92_regs();
        assert!(raw.has_hw_pauth());

        let plan = raw.sanitize_for_vma2(Vma2IsaPolicy {
            ptrauth_enabled: true,
            isa_compat: false,
            timebase_scaled: false,
        });

        // Unsafe unemulated features are masked.
        assert_eq!(plan.sanitized.pfr0 & PFR0_SVE_MASK, 0);
        assert_eq!(plan.sanitized.zfr0, Some(0));
        assert_eq!(plan.sanitized.pfr1 & PFR1_MTE_MASK, 0);
        assert_eq!(plan.sanitized.pfr1 & PFR1_SME_MASK, 0);
        assert_eq!(plan.sanitized.pfr1 & PFR1_NMI_MASK, 0);
        assert_eq!(plan.sanitized.pfr1 & PFR1_CSV2_FRAC_MASK, 2 << 32);
        assert_eq!(plan.sanitized.pfr1 & PFR1_MTE_FRAC_MASK, 0);
        assert_eq!(plan.sanitized.pfr1 & PFR1_MTEX_MASK, 0);
        assert_eq!(plan.sanitized.pfr2, Some(0));

        // Safe native ARMv8.2-v9.2 features remain intact.
        assert_eq!(plan.sanitized.isar0, raw.isar0);
        assert_eq!(plan.sanitized.isar1, raw.isar1);
        assert_eq!(plan.sanitized.isar2, raw.isar2);
        assert_eq!(plan.sanitized.mmfr0, raw.mmfr0);
        assert_eq!(plan.sanitized.mmfr1, raw.mmfr1);
        assert_eq!(plan.sanitized.mmfr2, raw.mmfr2);
        assert_ne!(plan.sanitized.pfr1 & PFR1_BT_MASK, 0);

        let feats = plan.sanitized.exposed_features();
        for expected in [
            "AES", "PMULL", "SHA1", "SHA256", "SHA512", "CRC32", "LSE", "RDM", "SHA3", "DotProd",
            "FHM", "FlagM", "FlagM2", "TLBIRANGE", "DPB", "DPB2", "PAuth", "JSCVT", "FCMA",
            "LRCPC", "LRCPC2", "FRINTTS", "SB", "SPECRES", "BF16", "I8MM", "WFxT", "RPRES", "HBC",
            "CSSC", "FP16", "DIT", "CSV2", "CSV3", "BTI", "SSBS", "ECV", "AFP", "LSE2",
        ] {
            assert!(
                feats.contains(&expected),
                "expected safe feature {expected} to be exposed; got {feats:?}"
            );
        }
        assert!(plan.masked_features.contains(&"SVE"));
        assert!(plan.masked_features.contains(&"ZFR0"));
        assert!(plan.masked_features.contains(&"MTE"));
        assert!(plan.masked_features.contains(&"SME"));
        assert!(plan.masked_features.contains(&"NMI"));
        assert!(plan.masked_features.contains(&"MTEPERM"));
    }

    #[test]
    fn armv92_scaled_timebase_masks_wfxt_and_ecv_while_preserving_compute_isa() {
        let raw = sample_armv92_regs();
        let plan = raw.sanitize_for_vma2(Vma2IsaPolicy {
            ptrauth_enabled: true,
            isa_compat: false,
            timebase_scaled: true,
        });

        assert_eq!(plan.sanitized.isar2.unwrap() & ISAR2_WFWT_MASK, 0);
        assert_eq!(plan.sanitized.mmfr0 & MMFR0_ECV_MASK, 0);
        assert!(plan.masked_features.contains(&"WFxT"));
        assert!(plan.masked_features.contains(&"ECV"));

        // Preserves PARange, TGran16, APA3, RPRES, HBC, CSSC, BF16, I8MM, SHA3, DotProd.
        assert_eq!(plan.sanitized.mmfr0 & 0x0fff_ffff, raw.mmfr0 & 0x0fff_ffff);
        assert!(plan.sanitized.has_hw_pauth());
        let feats = plan.sanitized.exposed_features();
        assert!(!feats.contains(&"WFxT"));
        assert!(!feats.contains(&"ECV"));
        assert!(feats.contains(&"I8MM"));
        assert!(feats.contains(&"BF16"));
        assert!(feats.contains(&"SHA3"));
        assert!(feats.contains(&"DotProd"));
        assert!(feats.contains(&"FP16"));
    }

    #[test]
    fn isa_compat_masks_bti_and_all_pauth_fields_on_pauth_capable_host() {
        let mut raw = sample_armv92_regs();
        // Also populate QARMA5 / Apple API fields to verify both ISAR1 and ISAR2 PAC masking.
        raw.isar1 |= (3 << 4) | (3 << 8) | (1 << 24) | (1 << 28);
        let plan = raw.sanitize_for_vma2(Vma2IsaPolicy {
            ptrauth_enabled: false,
            isa_compat: true,
            timebase_scaled: true,
        });

        assert!(!plan.sanitized.has_hw_pauth());
        assert_eq!(plan.sanitized.isar1 & ISAR1_ALL_PAUTH_MASK, 0);
        assert_eq!(plan.sanitized.isar2.unwrap() & ISAR2_ALL_PAUTH3_MASK, 0);
        assert_eq!(plan.sanitized.pfr1 & PFR1_BT_MASK, 0);

        let feats = plan.sanitized.exposed_features();
        assert!(!feats.contains(&"PAuth"));
        assert!(!feats.contains(&"BTI"));
        // Non-PAC SIMD/crypto extensions stay enabled.
        assert!(feats.contains(&"DotProd"));
        assert!(feats.contains(&"CRC32"));
        assert!(feats.contains(&"LSE"));
        assert!(feats.contains(&"LRCPC2"));
    }

    #[test]
    fn armv82_non_pauth_clean_regs_emit_zero_writes() {
        // Representative Cortex-A76 ARMv8.2 KVM ID registers (no SVE/SME/MTE/PAC/ECV/WFxT).
        let a76 = Arm64IdRegs {
            pfr0: (1 << 16) | (1 << 20), // FP16 + AdvSIMD FP16
            pfr1: 2 << 4,                // SSBS=2
            pfr2: None,
            zfr0: Some(0),
            isar0: 0x0000_1000_1021_1120, // AES=2, SHA1=1, SHA2=1, CRC32=1, LSE=2, RDM=1, DP=1
            isar1: 0x0010_0001,           // DPB=1, LRCPC=1
            isar2: Some(0),
            mmfr0: 0x0010_1122, // PARange=2, ASIDBits=2, TGran16=1
            mmfr1: 0,
            mmfr2: 0x0000_1011,
        };
        assert!(!a76.has_hw_pauth());
        let plan = a76.sanitize_for_vma2(Vma2IsaPolicy {
            ptrauth_enabled: false,
            isa_compat: true,
            timebase_scaled: true,
        });
        assert!(plan.writes.is_empty());
        assert!(plan.masked_features.is_empty());
        assert_eq!(plan.sanitized, a76);

        let feats = plan.sanitized.exposed_features();
        assert_eq!(
            feats,
            vec!["AES", "PMULL", "SHA1", "SHA256", "CRC32", "LSE", "RDM", "DotProd", "DPB", "LRCPC", "FP16", "SSBS"]
        );
    }
}
