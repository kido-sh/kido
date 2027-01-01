// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Clean-room ARMv8.3+ (`arm64e`) to ARMv8.2-A (Cortex-A76) offline translator
//! and Mach-O `__TEXT_EXEC` patcher for `vma2` kernelcaches.

pub mod a76;
pub mod macho;

#[cfg(test)]
mod tests {
    use crate::a76::{
        ExecSpace, INSN_BLR_BASE, INSN_BR_BASE, INSN_ERET, INSN_ISB, INSN_MOV_XZR_BASE, INSN_NOP,
        INSN_RET, INSN_TLBI_VMALLE1, INSN_TLBI_VMALLE1IS, RewriteClass, is_hint_pauth_or_bti,
        is_ldr_auth, rewrite_bytes_in_place, rewrite_insn, verify_bytes,
    };
    use crate::macho::{
        CPU_SUBTYPE_ARM64E, CPU_TYPE_ARM64, LC_SEGMENT_64, MH_FILESET, MH_MAGIC_64, MachoError,
        S_ATTR_PURE_INSTRUCTIONS, VM_PROT_RX, rewrite_macho_exec_sections, rewrite_macho_text_exec,
        scan_macho_text_exec,
    };

    #[test]
    fn rewrites_ret_and_eret_auth() {
        // RETAA, RETAB -> RET in both Kernel and User spaces
        for w in [0xD65F_0BFF_u32, 0xD65F_0FFF_u32] {
            for space in [ExecSpace::Kernel, ExecSpace::User] {
                let out = rewrite_insn(w, space);
                assert_eq!(out.word, INSN_RET);
                assert_eq!(out.class, Some(RewriteClass::RetAuth));
            }
        }

        // ERETAA, ERETAB -> ERET in Kernel space; untouched in User space
        for w in [0xD69F_0BFF_u32, 0xD69F_0FFF_u32] {
            let k = rewrite_insn(w, ExecSpace::Kernel);
            assert_eq!(k.word, INSN_ERET);
            assert_eq!(k.class, Some(RewriteClass::EretAuth));

            let u = rewrite_insn(w, ExecSpace::User);
            assert_eq!(u.word, w);
            assert_eq!(u.class, None);
        }
    }

    #[test]
    fn rewrites_br_and_blr_auth_preserving_rn() {
        for rn in 0_u32..31 {
            for rm in [0_u32, 1, 16, 17, 30, 31] {
                // BRAA, BRAB -> BR Xn
                for base in [0xD71F_0800_u32, 0xD71F_0C00_u32] {
                    let w = base | (rn << 5) | rm;
                    let out = rewrite_insn(w, ExecSpace::Kernel);
                    assert_eq!(out.word, INSN_BR_BASE | (rn << 5));
                    assert_eq!(out.class, Some(RewriteClass::BrAuth));
                }
                // BLRAA, BLRAB -> BLR Xn
                for base in [0xD73F_0800_u32, 0xD73F_0C00_u32] {
                    let w = base | (rn << 5) | rm;
                    let out = rewrite_insn(w, ExecSpace::Kernel);
                    assert_eq!(out.word, INSN_BLR_BASE | (rn << 5));
                    assert_eq!(out.class, Some(RewriteClass::BlrAuth));
                }
            }

            // BRAAZ, BRABZ -> BR Xn
            for base in [0xD61F_081F_u32, 0xD61F_0C1F_u32] {
                let w = base | (rn << 5);
                let out = rewrite_insn(w, ExecSpace::User);
                assert_eq!(out.word, INSN_BR_BASE | (rn << 5));
                assert_eq!(out.class, Some(RewriteClass::BrAuth));
            }
            // BLRAAZ, BLRABZ -> BLR Xn
            for base in [0xD63F_081F_u32, 0xD63F_0C1F_u32] {
                let w = base | (rn << 5);
                let out = rewrite_insn(w, ExecSpace::User);
                assert_eq!(out.word, INSN_BLR_BASE | (rn << 5));
                assert_eq!(out.class, Some(RewriteClass::BlrAuth));
            }
        }
    }

    #[test]
    fn rewrites_pac_aut_xpac_and_pacga() {
        let pac_words: [u32; 18] = [
            0xDAC1_0020, // pacia x0, x1
            0xDAC1_0462, // pacib x2, x3
            0xDAC1_08A4, // pacda x4, x5
            0xDAC1_0CE6, // pacdb x6, x7
            0xDAC1_1020, // autia x0, x1
            0xDAC1_1462, // autib x2, x3
            0xDAC1_18A4, // autda x4, x5
            0xDAC1_1CE6, // autdb x6, x7
            0xDAC1_23E0, // paciza x0
            0xDAC1_27E1, // pacizb x1
            0xDAC1_2BE2, // pacdza x2
            0xDAC1_2FE3, // pacdzb x3
            0xDAC1_33E4, // autiza x4
            0xDAC1_37E5, // autizb x5
            0xDAC1_3BE6, // autdza x6
            0xDAC1_3FE7, // autdzb x7
            0xDAC1_43E8, // xpaci x8
            0xDAC1_47E9, // xpacd x9
        ];
        for w in pac_words {
            let out = rewrite_insn(w, ExecSpace::Kernel);
            assert_eq!(out.word, INSN_NOP, "word 0x{w:08x}");
            assert_eq!(out.class, Some(RewriteClass::PacAutXpac));
        }

        // PACGA Xd, Xn, Xm -> MOV Xd, XZR
        for rd in 0_u32..32 {
            let w = 0x9AC0_3000 | (12 << 16) | (11 << 5) | rd;
            let out = rewrite_insn(w, ExecSpace::Kernel);
            assert_eq!(out.word, INSN_MOV_XZR_BASE | rd);
            assert_eq!(out.class, Some(RewriteClass::Pacga));
        }
    }

    #[test]
    fn rewrites_sb_tlbirange_pstate_and_ecv() {
        // SB -> ISB
        let sb = rewrite_insn(0xD503_30FF, ExecSpace::Kernel);
        assert_eq!(sb.word, INSN_ISB);
        assert_eq!(sb.class, Some(RewriteClass::SpecBarrier));

        // TLBIOS / TLBIRANGE in kernel space
        // Native ARMv8.0-A TLBI (CRm=3 IS, CRm=7 local) stay untouched
        assert_eq!(rewrite_insn(0xD508_831F, ExecSpace::Kernel).class, None); // vmalle1is
        assert_eq!(rewrite_insn(0xD508_871F, ExecSpace::Kernel).class, None); // vmalle1
        assert_eq!(rewrite_insn(0xD508_8320, ExecSpace::Kernel).class, None); // vae1is, x0
        assert_eq!(rewrite_insn(0xD508_8720, ExecSpace::Kernel).class, None); // vae1, x0

        // CRm=1 (OS), CRm=2 (range IS), CRm=5 (range OS) -> TLBI VMALLE1IS
        for w in [0xD508_811F_u32, 0xD508_8220_u32, 0xD508_8520_u32] {
            let out = rewrite_insn(w, ExecSpace::Kernel);
            assert_eq!(out.word, INSN_TLBI_VMALLE1IS);
            assert_eq!(out.class, Some(RewriteClass::TlbiRangeIs));
        }
        // CRm=6 (local range) -> TLBI VMALLE1
        let local = rewrite_insn(0xD508_8620, ExecSpace::Kernel);
        assert_eq!(local.word, INSN_TLBI_VMALLE1);
        assert_eq!(local.class, Some(RewriteClass::TlbiRangeLocal));

        // MSR DIT/TCO #imm -> NOP
        for imm in 0_u32..16 {
            let dit_imm = 0xD503_405F | (imm << 8);
            let tco_imm = 0xD503_409F | (imm << 8);
            assert_eq!(rewrite_insn(dit_imm, ExecSpace::Kernel).word, INSN_NOP);
            assert_eq!(rewrite_insn(tco_imm, ExecSpace::Kernel).word, INSN_NOP);
        }

        // MSR DIT/SSBS/TCO Xt -> NOP; MRS Xt DIT/SSBS/TCO -> MOV Xt, XZR
        for rt in [0_u32, 1, 15, 30, 31] {
            for msr_base in [0xD51B_42A0_u32, 0xD51B_42C0_u32, 0xD51B_42E0_u32] {
                let out = rewrite_insn(msr_base | rt, ExecSpace::Kernel);
                assert_eq!(out.word, INSN_NOP);
                assert_eq!(out.class, Some(RewriteClass::SysPstate));
            }
            for mrs_base in [0xD53B_42A0_u32, 0xD53B_42C0_u32, 0xD53B_42E0_u32] {
                let out = rewrite_insn(mrs_base | rt, ExecSpace::Kernel);
                assert_eq!(out.word, INSN_MOV_XZR_BASE | rt);
                assert_eq!(out.class, Some(RewriteClass::SysPstate));
            }
        }

        // FEAT_ECV in User space only
        let virt_cnt = rewrite_insn(0xD53B_E0C8, ExecSpace::User);
        assert_eq!(virt_cnt.word, 0xD53B_E048); // mrs x8, cntvct_el0
        assert_eq!(virt_cnt.class, Some(RewriteClass::EcvCounter));
        let phys_cnt = rewrite_insn(0xD53B_E0A9, ExecSpace::User);
        assert_eq!(phys_cnt.word, 0xD53B_E029); // mrs x9, cntpct_el0
        assert_eq!(phys_cnt.class, Some(RewriteClass::EcvCounter));
        assert_eq!(rewrite_insn(0xD53B_E0C8, ExecSpace::Kernel).class, None);
    }

    #[test]
    fn detects_ldr_auth_and_preserves_hint_pauth_and_normal_insns() {
        // LDRAA / LDRAB detected for EL1 trap emulation, NOT 1:1 rewritten
        for w in [
            0xF820_1420_u32, // ldraa x0, [x1, #8]
            0xF87F_FC20_u32, // ldraa x0, [x1, #-8]!
            0xF8A0_2462_u32, // ldrab x2, [x3, #16]
            0xF8FF_EC62_u32, // ldrab x2, [x3, #-16]!
        ] {
            assert!(is_ldr_auth(w), "expected LDRAA/LDRAB for 0x{w:08x}");
            assert_eq!(rewrite_insn(w, ExecSpace::Kernel).class, None);
            assert_eq!(rewrite_insn(w, ExecSpace::User).class, None);
        }

        // HINT-space PACIBSP / AUTIBSP / BTI are left intact as 1-cycle HW NOPs
        for w in [
            0xD503_237F_u32, // pacibsp
            0xD503_23FF_u32, // autibsp
            0xD503_233F_u32, // paciasp
            0xD503_23BF_u32, // autiasp
            0xD503_20FF_u32, // xpaclri
            0xD503_245F_u32, // bti c
            0xD503_24DF_u32, // bti jc
        ] {
            assert!(is_hint_pauth_or_bti(w), "expected hint for 0x{w:08x}");
            assert_eq!(rewrite_insn(w, ExecSpace::Kernel).word, w);
            assert_eq!(rewrite_insn(w, ExecSpace::Kernel).class, None);
        }

        // Non-matching false-positive guards: normal ARMv8.0-A / v8.2-A instructions
        let untouched: [u32; 22] = [
            0x9100_0400, // add x0, x0, #1
            0x8B01_0000, // add x0, x0, x1
            0xF940_0020, // ldr x0, [x1]
            0xF840_8420, // ldr x0, [x1], #8 (post-index)
            0xF861_6840, // ldr x0, [x2, x1] (register offset)
            0xF800_8020, // stur x0, [x1, #8]
            0x9400_0001, // bl +4
            0xD65F_03C0, // ret
            0xD69F_03E0, // eret
            0xD61F_00E0, // br x7
            0xD63F_01C0, // blr x14
            0xD503_201F, // nop
            0xD503_3FDF, // isb
            0xD503_413F, // msr ssbs, #1 (native on A76)
            0xD503_43DF, // msr daifset, #3
            0xD503_43FF, // msr daifclr, #3
            0xD53B_4207, // mrs x7, nzcv
            0xD51B_4207, // msr nzcv, x7
            0xD500_403F, // xaflag (not MSR SSBS #imm)
            0xDAC0_0000, // rbit x0, x0 (opcode2=0, must not match 0xDAC1 PAC)
            0x9AC1_0800, // udiv x0, x0, x1 (must not match PACGA)
            0x9AC1_4000, // crc32b w0, w0, w1 (must not match PACGA)
        ];
        for w in untouched {
            assert!(!is_ldr_auth(w), "false positive is_ldr_auth on 0x{w:08x}");
            assert!(!is_hint_pauth_or_bti(w), "false positive hint on 0x{w:08x}");
            for space in [ExecSpace::Kernel, ExecSpace::User] {
                let out = rewrite_insn(w, space);
                assert_eq!(out.word, w, "unexpected rewrite of 0x{w:08x} in {space:?}");
                assert_eq!(out.class, None, "unexpected class for 0x{w:08x} in {space:?}");
            }
        }
    }

    fn build_synthetic_fileset(code_words: &[u32], trailing_data: &[u8]) -> Vec<u8> {
        let header_size = 32_usize;
        let seg_cmd_size = 72_usize;
        let text_exec_off = 0x1000_usize;
        let text_exec_size = code_words.len() * 4;
        let total_size = text_exec_off + text_exec_size + trailing_data.len();

        let mut img = vec![0_u8; total_size];
        // mach_header_64
        img[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        img[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        img[8..12].copy_from_slice(&CPU_SUBTYPE_ARM64E.to_le_bytes());
        img[12..16].copy_from_slice(&MH_FILESET.to_le_bytes());
        img[16..20].copy_from_slice(&1_u32.to_le_bytes()); // ncmds
        img[20..24].copy_from_slice(&(u32::try_from(seg_cmd_size).unwrap()).to_le_bytes());
        // LC_SEGMENT_64 (__TEXT_EXEC)
        let c = header_size;
        img[c..c + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        img[c + 4..c + 8].copy_from_slice(&(u32::try_from(seg_cmd_size).unwrap()).to_le_bytes());
        img[c + 8..c + 19].copy_from_slice(b"__TEXT_EXEC");
        img[c + 24..c + 32].copy_from_slice(&0xFFFF_FE00_0700_4000_u64.to_le_bytes());
        img[c + 32..c + 40].copy_from_slice(&(text_exec_size as u64).to_le_bytes());
        img[c + 40..c + 48].copy_from_slice(&(text_exec_off as u64).to_le_bytes());
        img[c + 48..c + 56].copy_from_slice(&(text_exec_size as u64).to_le_bytes());
        img[c + 56..c + 60].copy_from_slice(&VM_PROT_RX.to_le_bytes()); // maxprot
        img[c + 60..c + 64].copy_from_slice(&VM_PROT_RX.to_le_bytes()); // initprot
        img[c + 64..c + 68].copy_from_slice(&0_u32.to_le_bytes()); // nsects

        for (i, w) in code_words.iter().enumerate() {
            let off = text_exec_off + i * 4;
            img[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }
        let tail_off = text_exec_off + text_exec_size;
        img[tail_off..tail_off + trailing_data.len()].copy_from_slice(trailing_data);
        img
    }

    #[test]
    fn rewrites_synthetic_macho_text_exec_and_preserves_outside_bytes() {
        let code = [
            0xD503_237F, // pacibsp (kept)
            0xDAC1_0020, // pacia x0, x1 -> nop
            0x9ACC_316A, // pacga x10, x11, x12 -> mov x10, xzr
            0xD71F_0822, // braa x1, x2 -> br x1
            0xD73F_0D4B, // blrab x10, x11 -> blr x10
            0xD503_30FF, // sb -> isb
            0xD508_8220, // tlbi rvae1is, x0 -> tlbi vmalle1is
            0xD508_8620, // tlbi rvae1, x0 -> tlbi vmalle1
            0xD51B_42A1, // msr dit, x1 -> nop
            0xD53B_42E6, // mrs x6, tco -> mov x6, xzr
            0xF820_1420, // ldraa x0, [x1, #8] (detected, left for EL1 trap)
            0xD65F_0FFF, // retab -> ret
            0xD69F_0BFF, // eretaa -> eret
            0x9100_0400, // add x0, x0, #1 (untouched)
        ];
        // Put raw RETAA bytes outside __TEXT_EXEC to prove bytes outside are never mutated.
        let tail = 0xD65F_0BFF_u32.to_le_bytes();
        let mut img = build_synthetic_fileset(&code, &tail);
        let before_prefix = img[..0x1000].to_vec();
        let before_tail = img[0x1000 + code.len() * 4..].to_vec();

        let scan = scan_macho_text_exec(&img, ExecSpace::Kernel).expect("scan succeeds");
        assert_eq!(scan.stats.total_rewritten(), 11);
        assert_eq!(scan.stats.ldr_auth_detected, 1);
        assert_eq!(scan.stats.hint_pauth_intact, 1);

        let report = rewrite_macho_text_exec(&mut img, ExecSpace::Kernel).expect("rewrite succeeds");
        assert_eq!(report.stats, scan.stats);
        let verify = report.verify.expect("verify report");
        assert!(verify.is_clean());
        assert_eq!(verify.remaining_rewritable, 0);
        assert_eq!(verify.ldr_auth_count, 1);
        assert_eq!(verify.ldr_auth_offsets, vec![10 * 4]);

        // Bytes outside __TEXT_EXEC must be byte-for-byte identical.
        assert_eq!(img[..0x1000], before_prefix);
        assert_eq!(img[0x1000 + code.len() * 4..], before_tail);

        // Re-running on an already rewritten image is an exact no-op.
        let second = rewrite_macho_text_exec(&mut img, ExecSpace::Kernel).expect("idempotent");
        assert_eq!(second.stats.total_rewritten(), 0);
        assert_eq!(second.stats.ldr_auth_detected, 1);
    }

    #[test]
    fn rejects_invalid_macho_headers() {
        assert_eq!(
            scan_macho_text_exec(&[0; 16], ExecSpace::Kernel),
            Err(MachoError::TruncatedHeader)
        );
        let bad_magic = vec![0_u8; 64];
        assert_eq!(
            scan_macho_text_exec(&bad_magic, ExecSpace::Kernel),
            Err(MachoError::InvalidMagic(0))
        );
    }

    #[test]
    fn rewrites_standard_macho_exec_sections() {
        let code = [
            0xDAC1_0020_u32, // pacia x0, x1 -> nop
            0xD53B_E0C8_u32, // mrs x8, cntvctss_el0 -> cntvct_el0
            0xF8A0_2462_u32, // ldrab x2, [x3, #16] (detected)
            0xD65F_0BFF_u32, // retaa -> ret
        ];
        let header_size = 32_usize;
        let seg_cmd_size = 72_usize + 80_usize; // 1 section
        let text_off = 0x1000_usize;
        let text_size = code.len() * 4;
        let mut img = vec![0_u8; text_off + text_size];

        img[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        img[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        img[8..12].copy_from_slice(&CPU_SUBTYPE_ARM64E.to_le_bytes());
        img[12..16].copy_from_slice(&2_u32.to_le_bytes()); // MH_EXECUTE
        img[16..20].copy_from_slice(&1_u32.to_le_bytes());
        img[20..24].copy_from_slice(&(u32::try_from(seg_cmd_size).unwrap()).to_le_bytes());

        let c = header_size;
        img[c..c + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        img[c + 4..c + 8].copy_from_slice(&(u32::try_from(seg_cmd_size).unwrap()).to_le_bytes());
        img[c + 8..c + 14].copy_from_slice(b"__TEXT");
        img[c + 32..c + 40].copy_from_slice(&((text_off + text_size) as u64).to_le_bytes());
        img[c + 48..c + 56].copy_from_slice(&((text_off + text_size) as u64).to_le_bytes());
        img[c + 56..c + 60].copy_from_slice(&VM_PROT_RX.to_le_bytes());
        img[c + 60..c + 64].copy_from_slice(&VM_PROT_RX.to_le_bytes());
        img[c + 64..c + 68].copy_from_slice(&1_u32.to_le_bytes()); // nsects

        let s = c + 72;
        img[s..s + 6].copy_from_slice(b"__text");
        img[s + 16..s + 22].copy_from_slice(b"__TEXT");
        img[s + 40..s + 48].copy_from_slice(&(text_size as u64).to_le_bytes());
        img[s + 48..s + 52].copy_from_slice(&(u32::try_from(text_off).unwrap()).to_le_bytes());
        img[s + 64..s + 68].copy_from_slice(&S_ATTR_PURE_INSTRUCTIONS.to_le_bytes());

        for (i, w) in code.iter().enumerate() {
            let off = text_off + i * 4;
            img[off..off + 4].copy_from_slice(&w.to_le_bytes());
        }

        let report = rewrite_macho_exec_sections(&mut img, ExecSpace::User).expect("rewrite ok");
        assert_eq!(report.stats.total_rewritten(), 3);
        assert_eq!(report.stats.ecv_counter, 1);
        assert_eq!(report.stats.ldr_auth_detected, 1);
        let verify = report.verify.expect("verify report");
        assert!(verify.is_clean());
        assert_eq!(verify.ldr_auth_offsets, vec![text_off + 8]);
    }

    #[test]
    fn verify_bytes_reports_unrewritten_forbidden_word() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0x9100_0400_u32.to_le_bytes());
        buf.extend_from_slice(&0xD65F_0BFF_u32.to_le_bytes()); // RETAA
        let pre = verify_bytes(&buf, ExecSpace::Kernel);
        assert!(!pre.is_clean());
        assert_eq!(pre.remaining_rewritable, 1);
        assert_eq!(pre.first_remaining_offset, Some(4));
        assert_eq!(pre.first_remaining_word, Some(0xD65F_0BFF));

        let stats = rewrite_bytes_in_place(&mut buf, ExecSpace::Kernel);
        assert_eq!(stats.ret_auth, 1);
        let post = verify_bytes(&buf, ExecSpace::Kernel);
        assert!(post.is_clean());
    }
}
