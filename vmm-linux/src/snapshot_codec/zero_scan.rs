//! Multi-ISA SIMD zero-page scanner (ARM64 NEON, x86_64 AVX2/SSE2, 64B scalar).
//!
//! All SIMD paths use unaligned byte-level loads with exact tail handling so
//! arbitrary slice lengths and alignments are scanned safely with zero UB.

/// Active SIMD backend used for zero-page detection on the current CPU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimdScannerKind {
    Neon64,
    Avx2,
    Sse2,
    Scalar64,
}

impl SimdScannerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Neon64 => "aarch64-neon-64b",
            Self::Avx2 => "x86_64-avx2-128b",
            Self::Sse2 => "x86_64-sse2-64b",
            Self::Scalar64 => "scalar-64b",
        }
    }

    pub const fn vector_bytes(self) -> usize {
        match self {
            Self::Neon64 => 16,
            Self::Avx2 => 32,
            Self::Sse2 => 16,
            Self::Scalar64 => 8,
        }
    }
}

/// Returns the fastest zero-page scanner supported by the current runtime CPU.
#[inline]
pub fn active_scanner() -> SimdScannerKind {
    #[cfg(target_arch = "aarch64")]
    {
        SimdScannerKind::Neon64
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return SimdScannerKind::Avx2;
        }
        if std::arch::is_x86_feature_detected!("sse2") {
            return SimdScannerKind::Sse2;
        }
        SimdScannerKind::Scalar64
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        SimdScannerKind::Scalar64
    }
}

/// Portable 64-byte-unrolled `u64` OR-reduction zero check.
#[inline]
pub fn is_all_zero_scalar(slice: &[u8]) -> bool {
    let mut chunks64 = slice.chunks_exact(64);
    for blk in chunks64.by_ref() {
        let w0 = u64::from_ne_bytes(blk[0..8].try_into().unwrap());
        let w1 = u64::from_ne_bytes(blk[8..16].try_into().unwrap());
        let w2 = u64::from_ne_bytes(blk[16..24].try_into().unwrap());
        let w3 = u64::from_ne_bytes(blk[24..32].try_into().unwrap());
        let w4 = u64::from_ne_bytes(blk[32..40].try_into().unwrap());
        let w5 = u64::from_ne_bytes(blk[40..48].try_into().unwrap());
        let w6 = u64::from_ne_bytes(blk[48..56].try_into().unwrap());
        let w7 = u64::from_ne_bytes(blk[56..64].try_into().unwrap());
        if (w0 | w1 | w2 | w3 | w4 | w5 | w6 | w7) != 0 {
            return false;
        }
    }
    let mut chunks8 = chunks64.remainder().chunks_exact(8);
    for word in chunks8.by_ref() {
        if u64::from_ne_bytes(word.try_into().unwrap()) != 0 {
            return false;
        }
    }
    chunks8.remainder().iter().all(|&b| b == 0)
}

/// ARM64 NEON 4x16B (64-byte) unrolled zero check with exact unaligned tail handling.
///
/// Uses `vld1q_u8` (alignment 1) so any slice alignment is sound without UB.
/// Delegates slices shorter than 512 bytes to `is_all_zero_scalar`, which
/// empirically outperforms NEON horizontal reduction (`vmaxvq_u32`) on small buffers.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn is_all_zero_neon(slice: &[u8]) -> bool {
    use std::arch::aarch64::{vld1q_u8, vmaxvq_u32, vorrq_u8, vreinterpretq_u32_u8};

    if slice.len() < 512 {
        return is_all_zero_scalar(slice);
    }

    let mut chunks64 = slice.chunks_exact(64);
    for blk in chunks64.by_ref() {
        let p = blk.as_ptr();
        // SAFETY: `blk.len() == 64` and `vld1q_u8` accepts byte-aligned `*const u8`.
        let non_zero = unsafe {
            let v0 = vld1q_u8(p);
            let v1 = vld1q_u8(p.add(16));
            let v2 = vld1q_u8(p.add(32));
            let v3 = vld1q_u8(p.add(48));
            let acc = vorrq_u8(vorrq_u8(v0, v1), vorrq_u8(v2, v3));
            vmaxvq_u32(vreinterpretq_u32_u8(acc)) != 0
        };
        if non_zero {
            return false;
        }
    }

    let mut chunks16 = chunks64.remainder().chunks_exact(16);
    for blk in chunks16.by_ref() {
        // SAFETY: `blk.len() == 16` and `vld1q_u8` accepts byte-aligned `*const u8`.
        let non_zero = unsafe {
            let v = vld1q_u8(blk.as_ptr());
            vmaxvq_u32(vreinterpretq_u32_u8(v)) != 0
        };
        if non_zero {
            return false;
        }
    }

    is_all_zero_scalar(chunks16.remainder())
}

/// ARM64 NEON 16x16B (256-byte) unrolled zero check for benchmarking against 64B cadence.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn is_all_zero_neon_256(slice: &[u8]) -> bool {
    use std::arch::aarch64::{vld1q_u8, vmaxvq_u32, vorrq_u8, vreinterpretq_u32_u8};

    if slice.len() < 256 {
        return is_all_zero_neon(slice);
    }

    let mut chunks256 = slice.chunks_exact(256);
    for blk in chunks256.by_ref() {
        let p = blk.as_ptr();
        // SAFETY: `blk.len() == 256` and `vld1q_u8` accepts byte-aligned `*const u8`.
        let non_zero = unsafe {
            let a0 = vorrq_u8(vld1q_u8(p), vld1q_u8(p.add(16)));
            let a1 = vorrq_u8(vld1q_u8(p.add(32)), vld1q_u8(p.add(48)));
            let b0 = vorrq_u8(vld1q_u8(p.add(64)), vld1q_u8(p.add(80)));
            let b1 = vorrq_u8(vld1q_u8(p.add(96)), vld1q_u8(p.add(112)));
            let c0 = vorrq_u8(vld1q_u8(p.add(128)), vld1q_u8(p.add(144)));
            let c1 = vorrq_u8(vld1q_u8(p.add(160)), vld1q_u8(p.add(176)));
            let d0 = vorrq_u8(vld1q_u8(p.add(192)), vld1q_u8(p.add(208)));
            let d1 = vorrq_u8(vld1q_u8(p.add(224)), vld1q_u8(p.add(240)));
            let ab = vorrq_u8(vorrq_u8(a0, a1), vorrq_u8(b0, b1));
            let cd = vorrq_u8(vorrq_u8(c0, c1), vorrq_u8(d0, d1));
            vmaxvq_u32(vreinterpretq_u32_u8(vorrq_u8(ab, cd))) != 0
        };
        if non_zero {
            return false;
        }
    }

    is_all_zero_neon(chunks256.remainder())
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn is_all_zero_avx2_inner(slice: &[u8]) -> bool {
    use std::arch::x86_64::{__m256i, _mm256_loadu_si256, _mm256_or_si256, _mm256_testz_si256};

    let mut chunks128 = slice.chunks_exact(128);
    for blk in chunks128.by_ref() {
        let p = blk.as_ptr();
        let v0 = _mm256_loadu_si256(p.cast::<__m256i>());
        let v1 = _mm256_loadu_si256(p.add(32).cast::<__m256i>());
        let v2 = _mm256_loadu_si256(p.add(64).cast::<__m256i>());
        let v3 = _mm256_loadu_si256(p.add(96).cast::<__m256i>());
        let acc = _mm256_or_si256(_mm256_or_si256(v0, v1), _mm256_or_si256(v2, v3));
        if _mm256_testz_si256(acc, acc) == 0 {
            return false;
        }
    }
    let mut chunks32 = chunks128.remainder().chunks_exact(32);
    for blk in chunks32.by_ref() {
        let v = _mm256_loadu_si256(blk.as_ptr().cast::<__m256i>());
        if _mm256_testz_si256(v, v) == 0 {
            return false;
        }
    }
    is_all_zero_scalar(chunks32.remainder())
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn is_all_zero_sse2_inner(slice: &[u8]) -> bool {
    use std::arch::x86_64::{
        __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_or_si128,
        _mm_setzero_si128,
    };

    let zero = _mm_setzero_si128();
    let mut chunks64 = slice.chunks_exact(64);
    for blk in chunks64.by_ref() {
        let p = blk.as_ptr();
        let v0 = _mm_loadu_si128(p.cast::<__m128i>());
        let v1 = _mm_loadu_si128(p.add(16).cast::<__m128i>());
        let v2 = _mm_loadu_si128(p.add(32).cast::<__m128i>());
        let v3 = _mm_loadu_si128(p.add(48).cast::<__m128i>());
        let acc = _mm_or_si128(_mm_or_si128(v0, v1), _mm_or_si128(v2, v3));
        if _mm_movemask_epi8(_mm_cmpeq_epi8(acc, zero)) != 0xffff {
            return false;
        }
    }
    let mut chunks16 = chunks64.remainder().chunks_exact(16);
    for blk in chunks16.by_ref() {
        let v = _mm_loadu_si128(blk.as_ptr().cast::<__m128i>());
        if _mm_movemask_epi8(_mm_cmpeq_epi8(v, zero)) != 0xffff {
            return false;
        }
    }
    is_all_zero_scalar(chunks16.remainder())
}

/// Returns `true` if every byte in `slice` is `0x00`, using the fastest SIMD
/// scanner available on the current CPU (ARM64 NEON, x86_64 AVX2/SSE2, or 64B scalar).
#[inline]
pub fn is_all_zero(slice: &[u8]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        is_all_zero_neon(slice)
    }
    #[cfg(target_arch = "x86_64")]
    {
        if slice.len() >= 128 && std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 availability was checked at runtime above.
            return unsafe { is_all_zero_avx2_inner(slice) };
        }
        if slice.len() >= 64 && std::arch::is_x86_feature_detected!("sse2") {
            // SAFETY: SSE2 availability was checked at runtime above.
            return unsafe { is_all_zero_sse2_inner(slice) };
        }
        is_all_zero_scalar(slice)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        is_all_zero_scalar(slice)
    }
}

/// Scans `data` in `page_size`-byte pages, setting bit `p` in `bitmap_out` for
/// every non-zero page and clearing all other bits (including tail padding bits).
///
/// Returns the number of non-zero pages found.
pub fn scan_nonzero_pages_bitmap(
    data: &[u8],
    page_size: usize,
    bitmap_out: &mut [u8],
) -> Result<usize, &'static str> {
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err("page_size must be a non-zero power of two");
    }
    if !data.len().is_multiple_of(page_size) {
        return Err("input length is not aligned to page_size");
    }
    let num_pages = data.len() / page_size;
    let bitmap_len = num_pages.div_ceil(8);
    if bitmap_out.len() < bitmap_len {
        return Err("bitmap output buffer too small");
    }
    bitmap_out[..bitmap_len].fill(0);

    let mut present = 0usize;
    for (p, page) in data.chunks_exact(page_size).enumerate() {
        if !is_all_zero(page) {
            bitmap_out[p / 8] |= 1u8 << (p % 8);
            present += 1;
        }
    }
    Ok(present)
}
