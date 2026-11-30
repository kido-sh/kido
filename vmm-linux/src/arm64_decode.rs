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

#[cfg(test)]
mod tests {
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
        assert_eq!(
            translate_arm64_va(0x4020_0000, 0, 0, 0, 0, |_| None),
            Some(0x4020_0000)
        );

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

        let va4k: u64 = 0x0000_0000_4030_1234;
        let tcr4k = 25u64;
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
