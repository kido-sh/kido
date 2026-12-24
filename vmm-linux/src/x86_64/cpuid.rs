//! Guest x86_64 CPUID brand string masking (`0x8000_0002..=0x8000_0004`).
//!
//! Replaces the host processor model brand string with a generic virtual CPU
//! identifier so untrusted guests cannot fingerprint the physical host CPU SKU
//! via `/proc/cpuinfo` or `CPUID`, while preserving all ISA feature flags.

pub const CPUID_LEAF_EXT_MAX: u32 = 0x8000_0000;
pub const CPUID_LEAF_BRAND_START: u32 = 0x8000_0002;
pub const CPUID_LEAF_BRAND_END: u32 = 0x8000_0004;

/// Generic guest processor brand string advertised across CPUID leaves `0x8000_0002..=0x8000_0004`.
pub const GUEST_CPU_BRAND_STRING: &str = "Kido Virtual CPU";

/// Encodes an ASCII brand string into the 3 x 4 little-endian 32-bit register words
/// for x86_64 CPUID leaves `0x8000_0002`, `0x8000_0003`, and `0x8000_0004` (48 bytes total,
/// always NUL-terminated).
#[must_use]
pub fn encode_cpuid_brand_leaves(brand: &str) -> [[u32; 4]; 3] {
    let mut buf = [0u8; 48];
    let bytes = brand.as_bytes();
    // Reserve the final byte for a guaranteed NUL terminator.
    let copy_len = bytes.len().min(buf.len() - 1);
    buf[..copy_len].copy_from_slice(&bytes[..copy_len]);

    let mut leaves = [[0u32; 4]; 3];
    for (leaf_idx, leaf) in leaves.iter_mut().enumerate() {
        for (reg_idx, reg) in leaf.iter_mut().enumerate() {
            let off = leaf_idx * 16 + reg_idx * 4;
            *reg = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        }
    }
    leaves
}

/// If `function` is in `0x8000_0002..=0x8000_0004`, overwrites `(eax, ebx, ecx, edx)` with
/// the masked generic guest CPU brand leaf and returns `true`. Otherwise returns `false`
/// without mutating any register.
pub fn mask_cpuid_brand_leaf(
    function: u32,
    eax: &mut u32,
    ebx: &mut u32,
    ecx: &mut u32,
    edx: &mut u32,
) -> bool {
    if !(CPUID_LEAF_BRAND_START..=CPUID_LEAF_BRAND_END).contains(&function) {
        return false;
    }
    let leaves = encode_cpuid_brand_leaves(GUEST_CPU_BRAND_STRING);
    let idx = (function - CPUID_LEAF_BRAND_START) as usize;
    *eax = leaves[idx][0];
    *ebx = leaves[idx][1];
    *ecx = leaves[idx][2];
    *edx = leaves[idx][3];
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_brand_leaves(leaves: &[[u32; 4]; 3]) -> String {
        let mut raw = [0u8; 48];
        for (leaf_idx, leaf) in leaves.iter().enumerate() {
            for (reg_idx, &word) in leaf.iter().enumerate() {
                let off = leaf_idx * 16 + reg_idx * 4;
                raw[off..off + 4].copy_from_slice(&word.to_le_bytes());
            }
        }
        let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        String::from_utf8(raw[..nul].to_vec()).expect("valid ASCII brand string")
    }

    #[test]
    fn cpuid_brand_leaves_mask_host_cpu_model_and_preserve_other_leaves() {
        let mut host_leaves = encode_cpuid_brand_leaves("AMD EPYC 9654 96-Core Processor");
        assert_eq!(
            decode_brand_leaves(&host_leaves),
            "AMD EPYC 9654 96-Core Processor"
        );

        for (i, regs) in host_leaves.iter_mut().enumerate() {
            let func = CPUID_LEAF_BRAND_START + i as u32;
            let [ref mut eax, ref mut ebx, ref mut ecx, ref mut edx] = *regs;
            assert!(mask_cpuid_brand_leaf(func, eax, ebx, ecx, edx));
        }
        assert_eq!(decode_brand_leaves(&host_leaves), GUEST_CPU_BRAND_STRING);

        // Trailing bytes after NUL must be strictly zero so no host model tail leaks.
        let mut tail_bytes = [0u8; 48];
        for (leaf_idx, leaf) in host_leaves.iter().enumerate() {
            for (reg_idx, &word) in leaf.iter().enumerate() {
                let off = leaf_idx * 16 + reg_idx * 4;
                tail_bytes[off..off + 4].copy_from_slice(&word.to_le_bytes());
            }
        }
        assert!(tail_bytes[GUEST_CPU_BRAND_STRING.len()..]
            .iter()
            .all(|&b| b == 0));

        // Non-brand CPUID feature leaves must remain completely untouched.
        for non_brand in [
            0x0000_0000u32,
            0x0000_0001,
            0x0000_0007,
            0x4000_0000,
            0x8000_0000,
            0x8000_0001,
            0x8000_0005,
            0x8000_0008,
        ] {
            let (mut a, mut b, mut c, mut d) = (0x1111_2222, 0x3333_4444, 0x5555_6666, 0x7777_8888);
            assert!(!mask_cpuid_brand_leaf(
                non_brand, &mut a, &mut b, &mut c, &mut d
            ));
            assert_eq!(
                (a, b, c, d),
                (0x1111_2222, 0x3333_4444, 0x5555_6666, 0x7777_8888)
            );
        }

        // Overlong brand strings must safely truncate to 47 bytes + trailing NUL.
        let overlong = "X".repeat(80);
        let encoded = encode_cpuid_brand_leaves(&overlong);
        assert_eq!(decode_brand_leaves(&encoded).len(), 47);
    }
}
