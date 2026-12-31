//! Exact GF(2) parallel Castagnoli CRC32C (`0x82F63B78`) combiner.
//!
//! Matches `crate::crypto::crc32c` bit-for-bit across arbitrary 64-bit lengths
//! (including multi-GiB streams) in O(log len) time using a compile-time
//! precomputed table of squared GF(2) transition matrices.

pub use crate::crypto::{crc32c, crc32c_update};

const GF2_DIM: usize = 32;
/// Reflected Castagnoli CRC32C generator polynomial (matching `crypto.rs`).
const CRC32C_POLY: u32 = 0x82f6_3b78;

#[inline]
const fn gf2_matrix_times(mat: &[u32; GF2_DIM], mut vec: u32) -> u32 {
    let mut sum = 0u32;
    let mut idx = 0usize;
    while vec != 0 {
        if (vec & 1) != 0 {
            sum ^= mat[idx];
        }
        vec >>= 1;
        idx += 1;
    }
    sum
}

const fn gf2_matrix_square(mat: &[u32; GF2_DIM]) -> [u32; GF2_DIM] {
    let mut out = [0u32; GF2_DIM];
    let mut n = 0usize;
    while n < GF2_DIM {
        out[n] = gf2_matrix_times(mat, mat[n]);
        n += 1;
    }
    out
}

/// Precomputed GF(2) operator matrices `M^(8 * 2^k)` for `k = 0..64`, where
/// `GF2_BYTE_POWERS[k]` advances a Castagnoli CRC32C register by `2^k` zero bytes.
const fn build_gf2_byte_powers() -> [[u32; GF2_DIM]; 64] {
    let mut bit1 = [0u32; GF2_DIM];
    bit1[0] = CRC32C_POLY;
    let mut i = 1usize;
    while i < GF2_DIM {
        bit1[i] = 1u32 << (i - 1);
        i += 1;
    }
    // 1 bit -> 2 bits -> 4 bits -> 8 bits (1 byte).
    let bit2 = gf2_matrix_square(&bit1);
    let bit4 = gf2_matrix_square(&bit2);
    let mut cur = gf2_matrix_square(&bit4);

    let mut powers = [[0u32; GF2_DIM]; 64];
    let mut k = 0usize;
    while k < 64 {
        powers[k] = cur;
        if k + 1 < 64 {
            cur = gf2_matrix_square(&cur);
        }
        k += 1;
    }
    powers
}

static GF2_BYTE_POWERS: [[u32; GF2_DIM]; 64] = build_gf2_byte_powers();

/// Applies the linear GF(2) operator `M^(8 * byte_len)` to `vec`.
#[inline]
fn gf2_advance_bytes(mut vec: u32, mut byte_len: u64) -> u32 {
    let mut bit = 0usize;
    while byte_len != 0 {
        if (byte_len & 1) != 0 {
            vec = gf2_matrix_times(&GF2_BYTE_POWERS[bit], vec);
        }
        byte_len >>= 1;
        bit += 1;
    }
    vec
}

/// Combines `crc1 = crc32c(buf1)` and `crc2 = crc32c(buf2)` where `buf2.len() == len2`
/// into the exact Castagnoli `crc32c(buf1 || buf2)` in O(log len2) time.
#[inline]
pub fn crc32c_combine(crc1: u32, crc2: u32, len2: u64) -> u32 {
    if len2 == 0 {
        return crc1;
    }
    gf2_advance_bytes(crc1, len2) ^ crc2
}

/// Computes the exact Castagnoli `crc32c` of `zero_len` zero bytes (`0x00`) in O(log zero_len).
#[inline]
pub fn crc32c_zeros(zero_len: u64) -> u32 {
    if zero_len == 0 {
        return 0;
    }
    gf2_advance_bytes(0xffff_ffff, zero_len) ^ 0xffff_ffff
}

/// Appends `zero_len` zero bytes (`0x00`) to `crc1 = crc32c(buf1)` in O(log zero_len).
#[inline]
pub fn crc32c_combine_zeros(crc1: u32, zero_len: u64) -> u32 {
    if zero_len == 0 {
        return crc1;
    }
    gf2_advance_bytes(crc1 ^ 0xffff_ffff, zero_len) ^ 0xffff_ffff
}
