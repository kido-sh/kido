use std::sync::atomic::Ordering;
#[cfg(not(target_os = "linux"))]
use std::fs::File;
#[cfg(not(target_os = "linux"))]
use std::io::Read;

// ============================================================================
// Secure Zeroization, CSPRNG Seed, Castagnoli CRC32C, SHA-256, AES-256-XTS
// Pure Rust + libc, zero external crates, runtime HW crypto acceleration.
// ============================================================================

pub fn zeroize_bytes(buf: &mut [u8]) {
    // SAFETY: `u8` and `u64` have no invalid bit patterns; `align_to_mut` yields
    // non-overlapping, properly aligned slices covering `buf`. Volatile stores
    // prevent dead-store elimination while scrubbing 8 bytes per iteration.
    let (head, mid, tail) = unsafe { buf.align_to_mut::<u64>() };
    for b in head {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    for w in mid {
        unsafe {
            std::ptr::write_volatile(w, 0);
        }
    }
    for b in tail {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// RAII heap byte buffer that zeroizes its contents before clearing or dropping.
pub struct ZeroizingBytes(pub Vec<u8>);

impl ZeroizingBytes {
    pub fn new() -> Self {
        Self(Vec::new())
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    pub fn with_len(len: usize) -> Self {
        Self(vec![0u8; len])
    }

    pub fn clear_zeroized(&mut self) {
        zeroize_bytes(&mut self.0);
        self.0.clear();
    }

    pub fn resize_zeroized(&mut self, new_len: usize) {
        if new_len < self.0.len() {
            zeroize_bytes(&mut self.0[new_len..]);
        }
        self.0.resize(new_len, 0);
    }
}

impl Default for ZeroizingBytes {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// RAII fixed-size byte buffer that zeroizes its contents on Drop.
pub struct ZeroizingBuf<const N: usize>(pub [u8; N]);

impl<const N: usize> ZeroizingBuf<N> {
    pub fn zeroed() -> Self {
        Self([0u8; N])
    }
}

impl<const N: usize> Drop for ZeroizingBuf<N> {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// RAII 32-byte secret key wrapper that zeroizes on Drop.
pub struct ZeroizingKey(pub [u8; 32]);

impl Drop for ZeroizingKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

pub fn read_urandom_seed() -> Result<[u8; 32], String> {
    let mut seed = [0u8; 32];
    #[cfg(target_os = "linux")]
    {
        let mut done = 0usize;
        while done < seed.len() {
            let n = unsafe {
                libc::getrandom(
                    seed.as_mut_ptr().add(done).cast::<libc::c_void>(),
                    seed.len() - done,
                    0,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(format!("getrandom failed: {err}"));
            }
            if n == 0 {
                return Err("getrandom returned 0 bytes".to_string());
            }
            done += n as usize;
        }
        Ok(seed)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut f = File::open("/dev/urandom").map_err(|e| format!("open /dev/urandom: {e}"))?;
        f.read_exact(&mut seed)
            .map_err(|e| format!("read /dev/urandom: {e}"))?;
        Ok(seed)
    }
}

const CRC32C_POLY: u32 = 0x82f6_3b78;

const fn build_crc32c_table() -> [u32; 256] {
    let mut tbl = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut b = 0;
        while b < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC32C_POLY & mask);
            b += 1;
        }
        tbl[i] = crc;
        i += 1;
    }
    tbl
}

const CRC32C_TABLE: [u32; 256] = build_crc32c_table();

fn crc32c_update_table(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        let idx = ((crc ^ (byte as u32)) & 0xff) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    crc
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
unsafe fn crc32c_update_arm64(mut crc: u32, mut data: &[u8]) -> u32 {
    use std::arch::aarch64::{__crc32cb, __crc32cd};
    while data.len() >= 8 {
        let word = u64::from_le_bytes(data[..8].try_into().unwrap());
        crc = __crc32cd(crc, word);
        data = &data[8..];
    }
    for &b in data {
        crc = __crc32cb(crc, b);
    }
    crc
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_update_x86(mut crc: u32, mut data: &[u8]) -> u32 {
    use std::arch::x86_64::{_mm_crc32_u64, _mm_crc32_u8};
    let mut c64 = crc as u64;
    while data.len() >= 8 {
        let word = u64::from_le_bytes(data[..8].try_into().unwrap());
        c64 = _mm_crc32_u64(c64, word);
        data = &data[8..];
    }
    crc = c64 as u32;
    for &b in data {
        crc = _mm_crc32_u8(crc, b);
    }
    crc
}

/// Incremental Castagnoli CRC32C update (pass `0` initially, then feed previous return value).
pub fn crc32c_update(prev_crc: u32, data: &[u8]) -> u32 {
    let raw = !prev_crc;
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("crc") {
            return !unsafe { crc32c_update_arm64(raw, data) };
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("sse4.2") {
            return !unsafe { crc32c_update_x86(raw, data) };
        }
    }
    !crc32c_update_table(raw, data)
}

/// Castagnoli CRC32C (polynomial 0x82F63B78 in reflected form).
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_update(0, data)
}

// ============================================================================
// Pure-Rust SHA-256 (FIPS 180-4) with ARMv8 SHA2 / x86_64 SHA-NI / AVX2 / SSSE3
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) << 3);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                Self::compress_blocks(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        let full_len = data.len() & !63;
        if full_len > 0 {
            Self::compress_blocks(&mut self.state, &data[..full_len]);
            data = &data[full_len..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            Self::compress_blocks(&mut self.state, &self.buf);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        Self::compress_blocks(&mut self.state, &self.buf);

        let mut out = [0u8; 32];
        for (i, &w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }

    /// Returns a human-readable identifier for the active runtime SHA-256 backend.
    #[allow(dead_code)]
    pub fn active_backend_name() -> &'static str {
        #[cfg(target_arch = "aarch64")]
        {
            if std::arch::is_aarch64_feature_detected!("sha2") {
                return "aarch64-sha2";
            }
        }
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("sha")
                && std::arch::is_x86_feature_detected!("sse4.1")
                && std::arch::is_x86_feature_detected!("ssse3")
            {
                return "x86_64-sha-ni";
            }
            if std::arch::is_x86_feature_detected!("avx2") {
                return "x86_64-avx2";
            }
            if std::arch::is_x86_feature_detected!("ssse3") {
                return "x86_64-ssse3";
            }
        }
        "scalar"
    }

    fn compress_blocks(state: &mut [u32; 8], blocks: &[u8]) {
        debug_assert_eq!(blocks.len() % 64, 0);
        if blocks.is_empty() {
            return;
        }
        #[cfg(target_arch = "aarch64")]
        {
            if std::arch::is_aarch64_feature_detected!("sha2") {
                unsafe { Self::compress_blocks_arm64_sha2(state, blocks) };
                return;
            }
        }
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("sha")
                && std::arch::is_x86_feature_detected!("sse4.1")
                && std::arch::is_x86_feature_detected!("ssse3")
            {
                unsafe { Self::compress_blocks_x86_sha_ni(state, blocks) };
                return;
            }
            if std::arch::is_x86_feature_detected!("avx2") {
                unsafe { Self::compress_blocks_x86_avx2(state, blocks) };
                return;
            }
            if std::arch::is_x86_feature_detected!("ssse3") {
                unsafe { Self::compress_blocks_x86_ssse3(state, blocks) };
                return;
            }
        }
        for chunk in blocks.chunks_exact(64) {
            let block: &[u8; 64] = chunk.try_into().unwrap();
            Self::compress_scalar(state, block);
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "sha2")]
    unsafe fn compress_blocks_arm64_sha2(state: &mut [u32; 8], blocks: &[u8]) {
        use std::arch::aarch64::{
            vaddq_u32, vld1q_u32, vld1q_u8, vreinterpretq_u32_u8, vrev32q_u8, vsha256h2q_u32,
            vsha256hq_u32, vsha256su0q_u32, vsha256su1q_u32, vst1q_u32,
        };

        let mut abcd = vld1q_u32(state.as_ptr());
        let mut efgh = vld1q_u32(state.as_ptr().add(4));

        for chunk in blocks.chunks_exact(64) {
            let abcd0 = abcd;
            let efgh0 = efgh;

            let mut m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(chunk.as_ptr())));
            let mut m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(chunk.as_ptr().add(16))));
            let mut m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(chunk.as_ptr().add(32))));
            let mut m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(chunk.as_ptr().add(48))));

            macro_rules! sha2_round4 {
                ($k_off:expr, $msg:expr) => {{
                    let k = vld1q_u32(SHA256_K.as_ptr().add($k_off));
                    let t = vaddq_u32($msg, k);
                    let prev = abcd;
                    abcd = vsha256hq_u32(abcd, efgh, t);
                    efgh = vsha256h2q_u32(efgh, prev, t);
                }};
            }

            macro_rules! sha2_sched {
                ($a:expr, $b:expr, $c:expr, $d:expr) => {{
                    $a = vsha256su0q_u32($a, $b);
                    $a = vsha256su1q_u32($a, $c, $d);
                }};
            }

            sha2_round4!(0, m0);
            sha2_sched!(m0, m1, m2, m3);
            sha2_round4!(4, m1);
            sha2_sched!(m1, m2, m3, m0);
            sha2_round4!(8, m2);
            sha2_sched!(m2, m3, m0, m1);
            sha2_round4!(12, m3);
            sha2_sched!(m3, m0, m1, m2);

            sha2_round4!(16, m0);
            sha2_sched!(m0, m1, m2, m3);
            sha2_round4!(20, m1);
            sha2_sched!(m1, m2, m3, m0);
            sha2_round4!(24, m2);
            sha2_sched!(m2, m3, m0, m1);
            sha2_round4!(28, m3);
            sha2_sched!(m3, m0, m1, m2);

            sha2_round4!(32, m0);
            sha2_sched!(m0, m1, m2, m3);
            sha2_round4!(36, m1);
            sha2_sched!(m1, m2, m3, m0);
            sha2_round4!(40, m2);
            sha2_sched!(m2, m3, m0, m1);
            sha2_round4!(44, m3);
            sha2_sched!(m3, m0, m1, m2);

            sha2_round4!(48, m0);
            sha2_round4!(52, m1);
            sha2_round4!(56, m2);
            sha2_round4!(60, m3);

            abcd = vaddq_u32(abcd, abcd0);
            efgh = vaddq_u32(efgh, efgh0);
        }

        vst1q_u32(state.as_mut_ptr(), abcd);
        vst1q_u32(state.as_mut_ptr().add(4), efgh);
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "sha,sse4.1,ssse3")]
    unsafe fn compress_blocks_x86_sha_ni(state: &mut [u32; 8], blocks: &[u8]) {
        use std::arch::x86_64::{
            __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_loadu_si128, _mm_set_epi64x,
            _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32, _mm_shuffle_epi32,
            _mm_shuffle_epi8, _mm_storeu_si128, _mm_unpackhi_epi64, _mm_unpacklo_epi64,
        };

        let bswap = _mm_set_epi64x(
            0x0c0d_0e0f_0809_0a0bu64 as i64,
            0x0405_0607_0001_0203u64 as i64,
        );

        let abcd = _mm_loadu_si128(state.as_ptr().cast::<__m128i>());
        let efgh = _mm_loadu_si128(state.as_ptr().add(4).cast::<__m128i>());
        let abef = _mm_unpacklo_epi64(abcd, efgh);
        let cdgh = _mm_unpackhi_epi64(abcd, efgh);
        // SHA256RNDS2 layout (MSB..LSB): state0 = [A, B, E, F], state1 = [C, D, G, H].
        let mut state0 = _mm_shuffle_epi32(abef, 0x1b);
        let mut state1 = _mm_shuffle_epi32(cdgh, 0x1b);

        for chunk in blocks.chunks_exact(64) {
            let abef_save = state0;
            let cdgh_save = state1;

            let mut m0 =
                _mm_shuffle_epi8(_mm_loadu_si128(chunk.as_ptr().cast::<__m128i>()), bswap);
            let mut m1 = _mm_shuffle_epi8(
                _mm_loadu_si128(chunk.as_ptr().add(16).cast::<__m128i>()),
                bswap,
            );
            let mut m2 = _mm_shuffle_epi8(
                _mm_loadu_si128(chunk.as_ptr().add(32).cast::<__m128i>()),
                bswap,
            );
            let mut m3 = _mm_shuffle_epi8(
                _mm_loadu_si128(chunk.as_ptr().add(48).cast::<__m128i>()),
                bswap,
            );

            macro_rules! shani_rnd4 {
                ($k_off:expr, $w:expr) => {{
                    let k = _mm_loadu_si128(SHA256_K.as_ptr().add($k_off).cast::<__m128i>());
                    let mut msg = _mm_add_epi32($w, k);
                    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
                    msg = _mm_shuffle_epi32(msg, 0x0e);
                    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
                }};
            }

            macro_rules! shani_sched {
                ($w0:expr, $w1:expr, $w2:expr, $w3:expr) => {{
                    $w0 = _mm_sha256msg1_epu32($w0, $w1);
                    let t = _mm_alignr_epi8($w3, $w2, 4);
                    $w0 = _mm_add_epi32($w0, t);
                    $w0 = _mm_sha256msg2_epu32($w0, $w3);
                }};
            }

            shani_rnd4!(0, m0);
            shani_sched!(m0, m1, m2, m3);
            shani_rnd4!(4, m1);
            shani_sched!(m1, m2, m3, m0);
            shani_rnd4!(8, m2);
            shani_sched!(m2, m3, m0, m1);
            shani_rnd4!(12, m3);
            shani_sched!(m3, m0, m1, m2);

            shani_rnd4!(16, m0);
            shani_sched!(m0, m1, m2, m3);
            shani_rnd4!(20, m1);
            shani_sched!(m1, m2, m3, m0);
            shani_rnd4!(24, m2);
            shani_sched!(m2, m3, m0, m1);
            shani_rnd4!(28, m3);
            shani_sched!(m3, m0, m1, m2);

            shani_rnd4!(32, m0);
            shani_sched!(m0, m1, m2, m3);
            shani_rnd4!(36, m1);
            shani_sched!(m1, m2, m3, m0);
            shani_rnd4!(40, m2);
            shani_sched!(m2, m3, m0, m1);
            shani_rnd4!(44, m3);
            shani_sched!(m3, m0, m1, m2);

            shani_rnd4!(48, m0);
            shani_rnd4!(52, m1);
            shani_rnd4!(56, m2);
            shani_rnd4!(60, m3);

            state0 = _mm_add_epi32(state0, abef_save);
            state1 = _mm_add_epi32(state1, cdgh_save);
        }

        let s0_rev = _mm_shuffle_epi32(state0, 0x1b);
        let s1_rev = _mm_shuffle_epi32(state1, 0x1b);
        let out_abcd = _mm_unpacklo_epi64(s0_rev, s1_rev);
        let out_efgh = _mm_unpackhi_epi64(s0_rev, s1_rev);
        _mm_storeu_si128(state.as_mut_ptr().cast::<__m128i>(), out_abcd);
        _mm_storeu_si128(state.as_mut_ptr().add(4).cast::<__m128i>(), out_efgh);
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(always)]
    fn compress_rounds_preadded(state: &mut [u32; 8], wk: &[u32; 64]) {
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        macro_rules! rnd {
            ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $i:expr) => {{
                let s1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
                let ch = ($e & $f) ^ ((!$e) & $g);
                let t1 = $h.wrapping_add(s1).wrapping_add(ch).wrapping_add(wk[$i]);
                let s0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
                let maj = ($a & $b) ^ ($a & $c) ^ ($b & $c);
                let t2 = s0.wrapping_add(maj);
                $d = $d.wrapping_add(t1);
                $h = t1.wrapping_add(t2);
            }};
        }
        let mut r = 0usize;
        while r < 64 {
            rnd!(a, b, c, d, e, f, g, h, r);
            rnd!(h, a, b, c, d, e, f, g, r + 1);
            rnd!(g, h, a, b, c, d, e, f, r + 2);
            rnd!(f, g, h, a, b, c, d, e, r + 3);
            rnd!(e, f, g, h, a, b, c, d, r + 4);
            rnd!(d, e, f, g, h, a, b, c, r + 5);
            rnd!(c, d, e, f, g, h, a, b, r + 6);
            rnd!(b, c, d, e, f, g, h, a, r + 7);
            r += 8;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "ssse3")]
    unsafe fn compress_blocks_x86_ssse3(state: &mut [u32; 8], blocks: &[u8]) {
        use std::arch::x86_64::{
            __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_loadu_si128, _mm_set_epi64x,
            _mm_shuffle_epi8, _mm_slli_epi32, _mm_slli_si128, _mm_srli_epi32, _mm_srli_si128,
            _mm_storeu_si128, _mm_xor_si128,
        };

        let bswap = _mm_set_epi64x(
            0x0c0d_0e0f_0809_0a0bu64 as i64,
            0x0405_0607_0001_0203u64 as i64,
        );
        let mut wk = [0u32; 64];

        for chunk in blocks.chunks_exact(64) {
            let mut w0 =
                _mm_shuffle_epi8(_mm_loadu_si128(chunk.as_ptr().cast::<__m128i>()), bswap);
            let mut w1 = _mm_shuffle_epi8(
                _mm_loadu_si128(chunk.as_ptr().add(16).cast::<__m128i>()),
                bswap,
            );
            let mut w2 = _mm_shuffle_epi8(
                _mm_loadu_si128(chunk.as_ptr().add(32).cast::<__m128i>()),
                bswap,
            );
            let mut w3 = _mm_shuffle_epi8(
                _mm_loadu_si128(chunk.as_ptr().add(48).cast::<__m128i>()),
                bswap,
            );

            macro_rules! store_wk {
                ($idx:expr, $w:expr) => {{
                    let k = _mm_loadu_si128(SHA256_K.as_ptr().add($idx).cast::<__m128i>());
                    _mm_storeu_si128(wk.as_mut_ptr().add($idx).cast::<__m128i>(), _mm_add_epi32($w, k));
                }};
            }

            macro_rules! sched4 {
                ($a:expr, $b:expr, $c:expr, $d:expr, $idx:expr) => {{
                    let x15 = _mm_alignr_epi8($b, $a, 4);
                    let r7 = _mm_xor_si128(_mm_srli_epi32(x15, 7), _mm_slli_epi32(x15, 25));
                    let r18 = _mm_xor_si128(_mm_srli_epi32(x15, 18), _mm_slli_epi32(x15, 14));
                    let s0 = _mm_xor_si128(_mm_xor_si128(r7, r18), _mm_srli_epi32(x15, 3));
                    let x7 = _mm_alignr_epi8($d, $c, 4);
                    let base = _mm_add_epi32(_mm_add_epi32($a, s0), x7);

                    let d_hi = _mm_srli_si128($d, 8);
                    let l17 = _mm_xor_si128(_mm_srli_epi32(d_hi, 17), _mm_slli_epi32(d_hi, 15));
                    let l19 = _mm_xor_si128(_mm_srli_epi32(d_hi, 19), _mm_slli_epi32(d_hi, 13));
                    let s1_lo = _mm_xor_si128(_mm_xor_si128(l17, l19), _mm_srli_epi32(d_hi, 10));
                    let lo_done = _mm_add_epi32(base, s1_lo);

                    let hi_in = _mm_slli_si128(lo_done, 8);
                    let h17 = _mm_xor_si128(_mm_srli_epi32(hi_in, 17), _mm_slli_epi32(hi_in, 15));
                    let h19 = _mm_xor_si128(_mm_srli_epi32(hi_in, 19), _mm_slli_epi32(hi_in, 13));
                    let s1_hi = _mm_xor_si128(_mm_xor_si128(h17, h19), _mm_srli_epi32(hi_in, 10));
                    $a = _mm_add_epi32(lo_done, s1_hi);
                    store_wk!($idx, $a);
                }};
            }

            store_wk!(0, w0);
            store_wk!(4, w1);
            store_wk!(8, w2);
            store_wk!(12, w3);

            sched4!(w0, w1, w2, w3, 16);
            sched4!(w1, w2, w3, w0, 20);
            sched4!(w2, w3, w0, w1, 24);
            sched4!(w3, w0, w1, w2, 28);

            sched4!(w0, w1, w2, w3, 32);
            sched4!(w1, w2, w3, w0, 36);
            sched4!(w2, w3, w0, w1, 40);
            sched4!(w3, w0, w1, w2, 44);

            sched4!(w0, w1, w2, w3, 48);
            sched4!(w1, w2, w3, w0, 52);
            sched4!(w2, w3, w0, w1, 56);
            sched4!(w3, w0, w1, w2, 60);

            Self::compress_rounds_preadded(state, &wk);
        }

        for word in &mut wk {
            std::ptr::write_volatile(word, 0);
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    unsafe fn compress_blocks_x86_avx2(state: &mut [u32; 8], blocks: &[u8]) {
        use std::arch::x86_64::{
            __m128i, _mm256_add_epi32, _mm256_alignr_epi8, _mm256_broadcastsi128_si256,
            _mm256_castsi128_si256, _mm256_castsi256_si128, _mm256_extracti128_si256,
            _mm256_inserti128_si256, _mm256_set_epi64x, _mm256_shuffle_epi8, _mm256_slli_epi32,
            _mm256_slli_si256, _mm256_srli_epi32, _mm256_srli_si256, _mm256_xor_si256,
            _mm_loadu_si128, _mm_storeu_si128,
        };

        let bswap256 = _mm256_set_epi64x(
            0x0c0d_0e0f_0809_0a0bu64 as i64,
            0x0405_0607_0001_0203u64 as i64,
            0x0c0d_0e0f_0809_0a0bu64 as i64,
            0x0405_0607_0001_0203u64 as i64,
        );
        let mut wk0 = [0u32; 64];
        let mut wk1 = [0u32; 64];

        let mut pairs = blocks.chunks_exact(128);
        for pair in pairs.by_ref() {
            let b0 = pair.as_ptr();
            let b1 = pair.as_ptr().add(64);
            macro_rules! load_pair {
                ($off:expr) => {{
                    let lo = _mm_loadu_si128(b0.add($off).cast::<__m128i>());
                    let hi = _mm_loadu_si128(b1.add($off).cast::<__m128i>());
                    _mm256_shuffle_epi8(
                        _mm256_inserti128_si256(_mm256_castsi128_si256(lo), hi, 1),
                        bswap256,
                    )
                }};
            }

            let mut w0 = load_pair!(0);
            let mut w1 = load_pair!(16);
            let mut w2 = load_pair!(32);
            let mut w3 = load_pair!(48);

            macro_rules! store_wk_pair {
                ($idx:expr, $w:expr) => {{
                    let k = _mm256_broadcastsi128_si256(_mm_loadu_si128(
                        SHA256_K.as_ptr().add($idx).cast::<__m128i>(),
                    ));
                    let sum = _mm256_add_epi32($w, k);
                    _mm_storeu_si128(
                        wk0.as_mut_ptr().add($idx).cast::<__m128i>(),
                        _mm256_castsi256_si128(sum),
                    );
                    _mm_storeu_si128(
                        wk1.as_mut_ptr().add($idx).cast::<__m128i>(),
                        _mm256_extracti128_si256(sum, 1),
                    );
                }};
            }

            macro_rules! sched4_pair {
                ($a:expr, $b:expr, $c:expr, $d:expr, $idx:expr) => {{
                    let x15 = _mm256_alignr_epi8($b, $a, 4);
                    let r7 = _mm256_xor_si256(_mm256_srli_epi32(x15, 7), _mm256_slli_epi32(x15, 25));
                    let r18 =
                        _mm256_xor_si256(_mm256_srli_epi32(x15, 18), _mm256_slli_epi32(x15, 14));
                    let s0 = _mm256_xor_si256(_mm256_xor_si256(r7, r18), _mm256_srli_epi32(x15, 3));
                    let x7 = _mm256_alignr_epi8($d, $c, 4);
                    let base = _mm256_add_epi32(_mm256_add_epi32($a, s0), x7);

                    let d_hi = _mm256_srli_si256($d, 8);
                    let l17 =
                        _mm256_xor_si256(_mm256_srli_epi32(d_hi, 17), _mm256_slli_epi32(d_hi, 15));
                    let l19 =
                        _mm256_xor_si256(_mm256_srli_epi32(d_hi, 19), _mm256_slli_epi32(d_hi, 13));
                    let s1_lo =
                        _mm256_xor_si256(_mm256_xor_si256(l17, l19), _mm256_srli_epi32(d_hi, 10));
                    let lo_done = _mm256_add_epi32(base, s1_lo);

                    let hi_in = _mm256_slli_si256(lo_done, 8);
                    let h17 =
                        _mm256_xor_si256(_mm256_srli_epi32(hi_in, 17), _mm256_slli_epi32(hi_in, 15));
                    let h19 =
                        _mm256_xor_si256(_mm256_srli_epi32(hi_in, 19), _mm256_slli_epi32(hi_in, 13));
                    let s1_hi =
                        _mm256_xor_si256(_mm256_xor_si256(h17, h19), _mm256_srli_epi32(hi_in, 10));
                    $a = _mm256_add_epi32(lo_done, s1_hi);
                    store_wk_pair!($idx, $a);
                }};
            }

            store_wk_pair!(0, w0);
            store_wk_pair!(4, w1);
            store_wk_pair!(8, w2);
            store_wk_pair!(12, w3);

            sched4_pair!(w0, w1, w2, w3, 16);
            sched4_pair!(w1, w2, w3, w0, 20);
            sched4_pair!(w2, w3, w0, w1, 24);
            sched4_pair!(w3, w0, w1, w2, 28);

            sched4_pair!(w0, w1, w2, w3, 32);
            sched4_pair!(w1, w2, w3, w0, 36);
            sched4_pair!(w2, w3, w0, w1, 40);
            sched4_pair!(w3, w0, w1, w2, 44);

            sched4_pair!(w0, w1, w2, w3, 48);
            sched4_pair!(w1, w2, w3, w0, 52);
            sched4_pair!(w2, w3, w0, w1, 56);
            sched4_pair!(w3, w0, w1, w2, 60);

            Self::compress_rounds_preadded(state, &wk0);
            Self::compress_rounds_preadded(state, &wk1);
        }

        let rem = pairs.remainder();
        if !rem.is_empty() {
            Self::compress_blocks_x86_ssse3(state, rem);
        }

        for word in &mut wk0 {
            std::ptr::write_volatile(word, 0);
        }
        for word in &mut wk1 {
            std::ptr::write_volatile(word, 0);
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }

    pub fn compress_scalar(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
        for word in &mut w {
            unsafe {
                std::ptr::write_volatile(word, 0);
            }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.buf);
        for w in &mut self.state {
            unsafe {
                std::ptr::write_volatile(w, 0);
            }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

pub fn sha256_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn parse_sha256_hex(hex: &str) -> Option<[u8; 32]> {
    let b = hex.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let hex_val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_val(b[i * 2])?;
        let lo = hex_val(b[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

// ============================================================================
// Pure-Rust FIPS 180-4 SHA-384 (for Apple BuildManifest.plist digest checks)
// ============================================================================

const SHA384_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

const SHA384_INIT: [u64; 8] = [
    0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
    0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
];

/// Streaming FIPS 180-4 SHA-384 hasher.
pub struct Sha384 {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_len: u128,
}

impl Sha384 {
    pub fn new() -> Self {
        Self {
            state: SHA384_INIT,
            buf: [0u8; 128],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u64; 8], block: &[u8; 128]) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA384_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u128);
        if self.buf_len > 0 {
            let take = (128 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 128 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 128 {
            let block: &[u8; 128] = data[..128].try_into().unwrap();
            Self::compress(&mut self.state, block);
            data = &data[128..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 48] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 112 {
            self.buf[self.buf_len..128].fill(0);
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..112].fill(0);
        self.buf[112..128].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);

        let mut out = [0u8; 48];
        for i in 0..6 {
            out[i * 8..i * 8 + 8].copy_from_slice(&self.state[i].to_be_bytes());
        }
        out
    }

    pub fn digest(data: &[u8]) -> [u8; 48] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

impl Default for Sha384 {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for Sha384 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.buf);
        for w in &mut self.state {
            unsafe {
                std::ptr::write_volatile(w, 0);
            }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

pub fn sha384_hex(digest: &[u8; 48]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(96);
    for &b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// ============================================================================
// Pure-Rust AES-256 + IEEE P1619 AES-256-XTS with ARMv8 AES / x86 AES-NI
// ============================================================================

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab,
    0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4,
    0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71,
    0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
    0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6,
    0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb,
    0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45,
    0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44,
    0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a,
    0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49,
    0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
    0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25,
    0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e,
    0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1,
    0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb,
    0x16,
];

const AES_INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7,
    0xfb, 0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde,
    0xe9, 0xcb, 0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42,
    0xfa, 0xc3, 0x4e, 0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49,
    0x6d, 0x8b, 0xd1, 0x25, 0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c,
    0xcc, 0x5d, 0x65, 0xb6, 0x92, 0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15,
    0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84, 0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7,
    0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06, 0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02,
    0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b, 0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc,
    0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73, 0x96, 0xac, 0x74, 0x22, 0xe7, 0xad,
    0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e, 0x47, 0xf1, 0x1a, 0x71, 0x1d,
    0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b, 0xfc, 0x56, 0x3e, 0x4b,
    0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4, 0x1f, 0xdd, 0xa8,
    0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f, 0x60, 0x51,
    0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef, 0xa0,
    0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c,
    0x7d,
];

#[inline]
fn xtime(a: u8) -> u8 {
    (a << 1) ^ (((a >> 7) & 1).wrapping_neg() & 0x1b)
}

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        p ^= ((b & 1).wrapping_neg()) & a;
        a = xtime(a);
        b >>= 1;
    }
    p
}

pub struct Aes256 {
    rk: [[u8; 16]; 15],
    inv_rk: [[u8; 16]; 15],
    hw_aes: bool,
}

impl Aes256 {
    pub fn new(key: &[u8; 32]) -> Self {
        let mut w = [0u32; 60];
        for i in 0..8 {
            w[i] = u32::from_be_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let mut rcon = 0x01u8;
        for i in 8..60 {
            let mut temp = w[i - 1];
            if i % 8 == 0 {
                let b = temp.rotate_left(8).to_be_bytes();
                temp = u32::from_be_bytes([
                    AES_SBOX[b[0] as usize] ^ rcon,
                    AES_SBOX[b[1] as usize],
                    AES_SBOX[b[2] as usize],
                    AES_SBOX[b[3] as usize],
                ]);
                rcon = xtime(rcon);
            } else if i % 8 == 4 {
                let b = temp.to_be_bytes();
                temp = u32::from_be_bytes([
                    AES_SBOX[b[0] as usize],
                    AES_SBOX[b[1] as usize],
                    AES_SBOX[b[2] as usize],
                    AES_SBOX[b[3] as usize],
                ]);
            }
            w[i] = w[i - 8] ^ temp;
        }
        let mut rk = [[0u8; 16]; 15];
        for r in 0..15 {
            for c in 0..4 {
                rk[r][c * 4..c * 4 + 4].copy_from_slice(&w[r * 4 + c].to_be_bytes());
            }
        }
        for word in &mut w {
            unsafe {
                std::ptr::write_volatile(word, 0);
            }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);

        let mut inv_rk = rk;
        let hw_aes = Self::detect_hw();
        if hw_aes {
            #[cfg(target_arch = "aarch64")]
            unsafe {
                Self::prepare_inv_rk_arm64(&rk, &mut inv_rk);
            }
            #[cfg(target_arch = "x86_64")]
            unsafe {
                Self::prepare_inv_rk_x86(&rk, &mut inv_rk);
            }
        }
        Self { rk, inv_rk, hw_aes }
    }

    fn detect_hw() -> bool {
        #[cfg(target_arch = "aarch64")]
        {
            std::arch::is_aarch64_feature_detected!("aes")
        }
        #[cfg(target_arch = "x86_64")]
        {
            std::arch::is_x86_feature_detected!("aes")
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            false
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "aes")]
    unsafe fn prepare_inv_rk_arm64(rk: &[[u8; 16]; 15], inv_rk: &mut [[u8; 16]; 15]) {
        use std::arch::aarch64::{vaesimcq_u8, vld1q_u8, vst1q_u8};
        for r in 1..14 {
            let v = vld1q_u8(rk[r].as_ptr());
            vst1q_u8(inv_rk[r].as_mut_ptr(), vaesimcq_u8(v));
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "aes")]
    unsafe fn prepare_inv_rk_x86(rk: &[[u8; 16]; 15], inv_rk: &mut [[u8; 16]; 15]) {
        use std::arch::x86_64::{__m128i, _mm_aesimc_si128, _mm_loadu_si128, _mm_storeu_si128};
        for r in 1..14 {
            let v = _mm_loadu_si128(rk[r].as_ptr().cast::<__m128i>());
            _mm_storeu_si128(inv_rk[r].as_mut_ptr().cast::<__m128i>(), _mm_aesimc_si128(v));
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "aes")]
    unsafe fn encrypt_block_arm64(&self, block: &mut [u8; 16]) {
        use std::arch::aarch64::{vaeseq_u8, vaesmcq_u8, veorq_u8, vld1q_u8, vst1q_u8};
        let mut s = vld1q_u8(block.as_ptr());
        for rk in &self.rk[..13] {
            s = vaesmcq_u8(vaeseq_u8(s, vld1q_u8(rk.as_ptr())));
        }
        s = vaeseq_u8(s, vld1q_u8(self.rk[13].as_ptr()));
        s = veorq_u8(s, vld1q_u8(self.rk[14].as_ptr()));
        vst1q_u8(block.as_mut_ptr(), s);
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "aes")]
    unsafe fn decrypt_block_arm64(&self, block: &mut [u8; 16]) {
        use std::arch::aarch64::{vaesdq_u8, vaesimcq_u8, veorq_u8, vld1q_u8, vst1q_u8};
        let mut s = vld1q_u8(block.as_ptr());
        s = vaesimcq_u8(vaesdq_u8(s, vld1q_u8(self.rk[14].as_ptr())));
        for rk in self.inv_rk[2..=13].iter().rev() {
            s = vaesimcq_u8(vaesdq_u8(s, vld1q_u8(rk.as_ptr())));
        }
        s = vaesdq_u8(s, vld1q_u8(self.inv_rk[1].as_ptr()));
        s = veorq_u8(s, vld1q_u8(self.rk[0].as_ptr()));
        vst1q_u8(block.as_mut_ptr(), s);
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "aes")]
    unsafe fn encrypt_block_x86(&self, block: &mut [u8; 16]) {
        use std::arch::x86_64::{
            __m128i, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_loadu_si128, _mm_storeu_si128,
            _mm_xor_si128,
        };
        let mut s = _mm_loadu_si128(block.as_ptr().cast::<__m128i>());
        s = _mm_xor_si128(s, _mm_loadu_si128(self.rk[0].as_ptr().cast::<__m128i>()));
        for rk in &self.rk[1..14] {
            s = _mm_aesenc_si128(s, _mm_loadu_si128(rk.as_ptr().cast::<__m128i>()));
        }
        s = _mm_aesenclast_si128(s, _mm_loadu_si128(self.rk[14].as_ptr().cast::<__m128i>()));
        _mm_storeu_si128(block.as_mut_ptr().cast::<__m128i>(), s);
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "aes")]
    unsafe fn decrypt_block_x86(&self, block: &mut [u8; 16]) {
        use std::arch::x86_64::{
            __m128i, _mm_aesdec_si128, _mm_aesdeclast_si128, _mm_loadu_si128, _mm_storeu_si128,
            _mm_xor_si128,
        };
        let mut s = _mm_loadu_si128(block.as_ptr().cast::<__m128i>());
        s = _mm_xor_si128(s, _mm_loadu_si128(self.rk[14].as_ptr().cast::<__m128i>()));
        for rk in self.inv_rk[1..14].iter().rev() {
            s = _mm_aesdec_si128(s, _mm_loadu_si128(rk.as_ptr().cast::<__m128i>()));
        }
        s = _mm_aesdeclast_si128(s, _mm_loadu_si128(self.rk[0].as_ptr().cast::<__m128i>()));
        _mm_storeu_si128(block.as_mut_ptr().cast::<__m128i>(), s);
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        if self.hw_aes {
            #[cfg(target_arch = "aarch64")]
            {
                unsafe { self.encrypt_block_arm64(block) };
                return;
            }
            #[cfg(target_arch = "x86_64")]
            {
                unsafe { self.encrypt_block_x86(block) };
                return;
            }
        }
        self.encrypt_block_scalar(block);
    }

    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        if self.hw_aes {
            #[cfg(target_arch = "aarch64")]
            {
                unsafe { self.decrypt_block_arm64(block) };
                return;
            }
            #[cfg(target_arch = "x86_64")]
            {
                unsafe { self.decrypt_block_x86(block) };
                return;
            }
        }
        self.decrypt_block_scalar(block);
    }

    fn encrypt_block_scalar(&self, block: &mut [u8; 16]) {
        for (b, &k) in block.iter_mut().zip(&self.rk[0]) {
            *b ^= k;
        }
        for (round, rk) in self.rk.iter().enumerate().skip(1) {
            for b in block.iter_mut() {
                *b = AES_SBOX[*b as usize];
            }
            let t = *block;
            block[1] = t[5];
            block[5] = t[9];
            block[9] = t[13];
            block[13] = t[1];

            block[2] = t[10];
            block[6] = t[14];
            block[10] = t[2];
            block[14] = t[6];

            block[3] = t[15];
            block[7] = t[3];
            block[11] = t[7];
            block[15] = t[11];

            if round < 14 {
                for c in 0..4 {
                    let i = c * 4;
                    let a0 = block[i];
                    let a1 = block[i + 1];
                    let a2 = block[i + 2];
                    let a3 = block[i + 3];
                    let x = a0 ^ a1 ^ a2 ^ a3;
                    block[i] = a0 ^ x ^ xtime(a0 ^ a1);
                    block[i + 1] = a1 ^ x ^ xtime(a1 ^ a2);
                    block[i + 2] = a2 ^ x ^ xtime(a2 ^ a3);
                    block[i + 3] = a3 ^ x ^ xtime(a3 ^ a0);
                }
            }
            for (b, &k) in block.iter_mut().zip(rk) {
                *b ^= k;
            }
        }
    }

    fn decrypt_block_scalar(&self, block: &mut [u8; 16]) {
        for (b, &k) in block.iter_mut().zip(&self.rk[14]) {
            *b ^= k;
        }
        for round in (0..14).rev() {
            let t = *block;
            block[1] = t[13];
            block[5] = t[1];
            block[9] = t[5];
            block[13] = t[9];

            block[2] = t[10];
            block[6] = t[14];
            block[10] = t[2];
            block[14] = t[6];

            block[3] = t[7];
            block[7] = t[11];
            block[11] = t[15];
            block[15] = t[3];

            for b in block.iter_mut() {
                *b = AES_INV_SBOX[*b as usize];
            }
            for (b, &k) in block.iter_mut().zip(&self.rk[round]) {
                *b ^= k;
            }
            if round > 0 {
                for c in 0..4 {
                    let i = c * 4;
                    let a0 = block[i];
                    let a1 = block[i + 1];
                    let a2 = block[i + 2];
                    let a3 = block[i + 3];
                    block[i] =
                        gf_mul(a0, 0x0e) ^ gf_mul(a1, 0x0b) ^ gf_mul(a2, 0x0d) ^ gf_mul(a3, 0x09);
                    block[i + 1] =
                        gf_mul(a0, 0x09) ^ gf_mul(a1, 0x0e) ^ gf_mul(a2, 0x0b) ^ gf_mul(a3, 0x0d);
                    block[i + 2] =
                        gf_mul(a0, 0x0d) ^ gf_mul(a1, 0x09) ^ gf_mul(a2, 0x0e) ^ gf_mul(a3, 0x0b);
                    block[i + 3] =
                        gf_mul(a0, 0x0b) ^ gf_mul(a1, 0x0d) ^ gf_mul(a2, 0x09) ^ gf_mul(a3, 0x0e);
                }
            }
        }
    }
}

impl Drop for Aes256 {
    fn drop(&mut self) {
        for r in &mut self.rk {
            zeroize_bytes(r);
        }
        for r in &mut self.inv_rk {
            zeroize_bytes(r);
        }
    }
}

/// IEEE P1619 AES-256-XTS for 4 KiB block encryption under `--isolation=strict`.
/// Derived from a 32-byte master key zeroized on Drop.
pub struct Aes256Xts {
    key_data: Aes256,
    key_tweak: Aes256,
}

impl Aes256Xts {
    pub fn from_ephemeral_master_key(mut master_key: [u8; 32]) -> Self {
        let mut h1 = Sha256::new();
        h1.update(b"kido-xts-data-key-v1\0");
        h1.update(&master_key);
        let mut k1 = h1.finalize();

        let mut h2 = Sha256::new();
        h2.update(b"kido-xts-tweak-key-v1\0");
        h2.update(&master_key);
        let mut k2 = h2.finalize();

        let res = Self::from_split_keys(&k1, &k2);
        zeroize_bytes(&mut master_key);
        zeroize_bytes(&mut k1);
        zeroize_bytes(&mut k2);
        res
    }

    pub fn from_split_keys(k1: &[u8; 32], k2: &[u8; 32]) -> Self {
        Self {
            key_data: Aes256::new(k1),
            key_tweak: Aes256::new(k2),
        }
    }

    pub fn generate_ephemeral() -> Result<Self, String> {
        let master = read_urandom_seed()?;
        Ok(Self::from_ephemeral_master_key(master))
    }

    #[inline]
    fn init_tweak(&self, unit_num: u64) -> [u8; 16] {
        let mut tweak = [0u8; 16];
        tweak[0..8].copy_from_slice(&unit_num.to_le_bytes());
        self.key_tweak.encrypt_block(&mut tweak);
        tweak
    }

    #[inline]
    fn gf128_mul_alpha(tweak: &mut [u8; 16]) {
        let v = u128::from_le_bytes(*tweak);
        let carry = v >> 127;
        let next = (v << 1) ^ (carry.wrapping_neg() & 0x87u128);
        *tweak = next.to_le_bytes();
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "aes")]
    unsafe fn encrypt_unit_arm64(&self, unit_num: u64, buf: &mut [u8]) {
        use std::arch::aarch64::{vaeseq_u8, vaesmcq_u8, veorq_u8, vld1q_u8, vst1q_u8};
        let mut tweak = self.init_tweak(unit_num);
        let rk = [
            vld1q_u8(self.key_data.rk[0].as_ptr()),
            vld1q_u8(self.key_data.rk[1].as_ptr()),
            vld1q_u8(self.key_data.rk[2].as_ptr()),
            vld1q_u8(self.key_data.rk[3].as_ptr()),
            vld1q_u8(self.key_data.rk[4].as_ptr()),
            vld1q_u8(self.key_data.rk[5].as_ptr()),
            vld1q_u8(self.key_data.rk[6].as_ptr()),
            vld1q_u8(self.key_data.rk[7].as_ptr()),
            vld1q_u8(self.key_data.rk[8].as_ptr()),
            vld1q_u8(self.key_data.rk[9].as_ptr()),
            vld1q_u8(self.key_data.rk[10].as_ptr()),
            vld1q_u8(self.key_data.rk[11].as_ptr()),
            vld1q_u8(self.key_data.rk[12].as_ptr()),
            vld1q_u8(self.key_data.rk[13].as_ptr()),
            vld1q_u8(self.key_data.rk[14].as_ptr()),
        ];
        for blk in buf.chunks_exact_mut(16) {
            let tw = vld1q_u8(tweak.as_ptr());
            let mut s = veorq_u8(vld1q_u8(blk.as_ptr()), tw);
            s = vaesmcq_u8(vaeseq_u8(s, rk[0]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[1]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[2]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[3]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[4]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[5]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[6]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[7]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[8]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[9]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[10]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[11]));
            s = vaesmcq_u8(vaeseq_u8(s, rk[12]));
            s = vaeseq_u8(s, rk[13]);
            s = veorq_u8(veorq_u8(s, rk[14]), tw);
            vst1q_u8(blk.as_mut_ptr(), s);
            Self::gf128_mul_alpha(&mut tweak);
        }
        zeroize_bytes(&mut tweak);
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "aes")]
    unsafe fn decrypt_unit_arm64(&self, unit_num: u64, buf: &mut [u8]) {
        use std::arch::aarch64::{vaesdq_u8, vaesimcq_u8, veorq_u8, vld1q_u8, vst1q_u8};
        let mut tweak = self.init_tweak(unit_num);
        let rk0 = vld1q_u8(self.key_data.rk[0].as_ptr());
        let rk14 = vld1q_u8(self.key_data.rk[14].as_ptr());
        let irk = [
            vld1q_u8(self.key_data.inv_rk[1].as_ptr()),
            vld1q_u8(self.key_data.inv_rk[2].as_ptr()),
            vld1q_u8(self.key_data.inv_rk[3].as_ptr()),
            vld1q_u8(self.key_data.inv_rk[4].as_ptr()),
            vld1q_u8(self.key_data.inv_rk[5].as_ptr()),
            vld1q_u8(self.key_data.inv_rk[6].as_ptr()),
            vld1q_u8(self.key_data.inv_rk[7].as_ptr()),
            vld1q_u8(self.key_data.inv_rk[8].as_ptr()),
            vld1q_u8(self.key_data.inv_rk[9].as_ptr()),
            vld1q_u8(self.key_data.inv_rk[10].as_ptr()),
            vld1q_u8(self.key_data.inv_rk[11].as_ptr()),
            vld1q_u8(self.key_data.inv_rk[12].as_ptr()),
            vld1q_u8(self.key_data.inv_rk[13].as_ptr()),
        ];
        for blk in buf.chunks_exact_mut(16) {
            let tw = vld1q_u8(tweak.as_ptr());
            let mut s = veorq_u8(vld1q_u8(blk.as_ptr()), tw);
            s = vaesimcq_u8(vaesdq_u8(s, rk14));
            s = vaesimcq_u8(vaesdq_u8(s, irk[12]));
            s = vaesimcq_u8(vaesdq_u8(s, irk[11]));
            s = vaesimcq_u8(vaesdq_u8(s, irk[10]));
            s = vaesimcq_u8(vaesdq_u8(s, irk[9]));
            s = vaesimcq_u8(vaesdq_u8(s, irk[8]));
            s = vaesimcq_u8(vaesdq_u8(s, irk[7]));
            s = vaesimcq_u8(vaesdq_u8(s, irk[6]));
            s = vaesimcq_u8(vaesdq_u8(s, irk[5]));
            s = vaesimcq_u8(vaesdq_u8(s, irk[4]));
            s = vaesimcq_u8(vaesdq_u8(s, irk[3]));
            s = vaesimcq_u8(vaesdq_u8(s, irk[2]));
            s = vaesimcq_u8(vaesdq_u8(s, irk[1]));
            s = vaesdq_u8(s, irk[0]);
            s = veorq_u8(veorq_u8(s, rk0), tw);
            vst1q_u8(blk.as_mut_ptr(), s);
            Self::gf128_mul_alpha(&mut tweak);
        }
        zeroize_bytes(&mut tweak);
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "aes")]
    unsafe fn encrypt_unit_x86(&self, unit_num: u64, buf: &mut [u8]) {
        use std::arch::x86_64::{
            __m128i, _mm_aesenc_si128, _mm_aesenclast_si128, _mm_loadu_si128, _mm_storeu_si128,
            _mm_xor_si128,
        };
        let mut tweak = self.init_tweak(unit_num);
        let rk: [__m128i; 15] = core::array::from_fn(|r| {
            _mm_loadu_si128(self.key_data.rk[r].as_ptr().cast::<__m128i>())
        });
        for blk in buf.chunks_exact_mut(16) {
            let tw = _mm_loadu_si128(tweak.as_ptr().cast::<__m128i>());
            let mut s = _mm_xor_si128(_mm_loadu_si128(blk.as_ptr().cast::<__m128i>()), tw);
            s = _mm_xor_si128(s, rk[0]);
            for rk_i in &rk[1..14] {
                s = _mm_aesenc_si128(s, *rk_i);
            }
            s = _mm_aesenclast_si128(s, rk[14]);
            s = _mm_xor_si128(s, tw);
            _mm_storeu_si128(blk.as_mut_ptr().cast::<__m128i>(), s);
            Self::gf128_mul_alpha(&mut tweak);
        }
        zeroize_bytes(&mut tweak);
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "aes")]
    unsafe fn decrypt_unit_x86(&self, unit_num: u64, buf: &mut [u8]) {
        use std::arch::x86_64::{
            __m128i, _mm_aesdec_si128, _mm_aesdeclast_si128, _mm_loadu_si128, _mm_storeu_si128,
            _mm_xor_si128,
        };
        let mut tweak = self.init_tweak(unit_num);
        let rk0 = _mm_loadu_si128(self.key_data.rk[0].as_ptr().cast::<__m128i>());
        let rk14 = _mm_loadu_si128(self.key_data.rk[14].as_ptr().cast::<__m128i>());
        let irk: [__m128i; 13] = core::array::from_fn(|i| {
            _mm_loadu_si128(self.key_data.inv_rk[i + 1].as_ptr().cast::<__m128i>())
        });
        for blk in buf.chunks_exact_mut(16) {
            let tw = _mm_loadu_si128(tweak.as_ptr().cast::<__m128i>());
            let mut s = _mm_xor_si128(_mm_loadu_si128(blk.as_ptr().cast::<__m128i>()), tw);
            s = _mm_xor_si128(s, rk14);
            for r in (0..13).rev() {
                s = _mm_aesdec_si128(s, irk[r]);
            }
            s = _mm_aesdeclast_si128(s, rk0);
            s = _mm_xor_si128(s, tw);
            _mm_storeu_si128(blk.as_mut_ptr().cast::<__m128i>(), s);
            Self::gf128_mul_alpha(&mut tweak);
        }
        zeroize_bytes(&mut tweak);
    }

    pub fn encrypt_unit(&self, unit_num: u64, buf: &mut [u8]) {
        assert_eq!(buf.len() % 16, 0, "XTS unit must be a multiple of 16 bytes");
        #[cfg(target_arch = "aarch64")]
        if self.key_data.hw_aes {
            unsafe { self.encrypt_unit_arm64(unit_num, buf) };
            return;
        }
        #[cfg(target_arch = "x86_64")]
        if self.key_data.hw_aes {
            unsafe { self.encrypt_unit_x86(unit_num, buf) };
            return;
        }
        let mut tweak = self.init_tweak(unit_num);
        for blk in buf.as_chunks_mut::<16>().0 {
            for i in 0..16 {
                blk[i] ^= tweak[i];
            }
            self.key_data.encrypt_block(blk);
            for i in 0..16 {
                blk[i] ^= tweak[i];
            }
            Self::gf128_mul_alpha(&mut tweak);
        }
        zeroize_bytes(&mut tweak);
    }

    pub fn decrypt_unit(&self, unit_num: u64, buf: &mut [u8]) {
        assert_eq!(buf.len() % 16, 0, "XTS unit must be a multiple of 16 bytes");
        #[cfg(target_arch = "aarch64")]
        if self.key_data.hw_aes {
            unsafe { self.decrypt_unit_arm64(unit_num, buf) };
            return;
        }
        #[cfg(target_arch = "x86_64")]
        if self.key_data.hw_aes {
            unsafe { self.decrypt_unit_x86(unit_num, buf) };
            return;
        }
        let mut tweak = self.init_tweak(unit_num);
        for blk in buf.as_chunks_mut::<16>().0 {
            for i in 0..16 {
                blk[i] ^= tweak[i];
            }
            self.key_data.decrypt_block(blk);
            for i in 0..16 {
                blk[i] ^= tweak[i];
            }
            Self::gf128_mul_alpha(&mut tweak);
        }
        zeroize_bytes(&mut tweak);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_matches_rfc3720_and_incremental() {
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        let data: Vec<u8> = (0..4096usize).map(|i| (i.wrapping_mul(37) ^ 0xa5) as u8).collect();
        let full = crc32c(&data);
        let table = !crc32c_update_table(!0u32, &data);
        assert_eq!(full, table);
        let inc = crc32c_update(crc32c(&data[..137]), &data[137..]);
        assert_eq!(inc, full);
    }

    #[test]
    fn aes256_hw_matches_scalar_and_fips197() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected_ct: [u8; 16] = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        let aes = Aes256::new(&key);
        let mut blk_hw = pt;
        let mut blk_sc = pt;
        aes.encrypt_block(&mut blk_hw);
        aes.encrypt_block_scalar(&mut blk_sc);
        assert_eq!(blk_hw, expected_ct);
        assert_eq!(blk_sc, expected_ct);
        aes.decrypt_block(&mut blk_hw);
        aes.decrypt_block_scalar(&mut blk_sc);
        assert_eq!(blk_hw, pt);
        assert_eq!(blk_sc, pt);
    }

    #[test]
    fn aes256_xts_hw_matches_scalar_on_4k_page() {
        let k1 = [0x27u8; 32];
        let k2 = [0x1cu8; 32];
        let xts_hw = Aes256Xts::from_split_keys(&k1, &k2);
        let mut xts_sc = Aes256Xts::from_split_keys(&k1, &k2);
        xts_sc.key_data.hw_aes = false;
        xts_sc.key_tweak.hw_aes = false;

        let orig: Vec<u8> = (0..4096usize).map(|i| (i.wrapping_mul(73) ^ 0x5a) as u8).collect();
        let mut ct_hw = orig.clone();
        let mut ct_sc = orig.clone();
        xts_hw.encrypt_unit(0x0001_0000_0000_002a, &mut ct_hw);
        xts_sc.encrypt_unit(0x0001_0000_0000_002a, &mut ct_sc);
        assert_eq!(ct_hw, ct_sc);
        assert_ne!(ct_hw, orig);
        xts_hw.decrypt_unit(0x0001_0000_0000_002a, &mut ct_hw);
        assert_eq!(ct_hw, orig);
    }

    fn sha256_scalar_reference(data: &[u8]) -> [u8; 32] {
        let mut state: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        let mut padded = data.to_vec();
        let bit_len = (data.len() as u64).wrapping_mul(8);
        padded.push(0x80);
        while (padded.len() % 64) != 56 {
            padded.push(0);
        }
        padded.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in padded.chunks_exact(64) {
            Sha256::compress_scalar(&mut state, chunk.try_into().unwrap());
        }
        let mut out = [0u8; 32];
        for (i, &w) in state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    #[test]
    fn sha256_matches_nist_fips180_4_and_all_hw_backends() {
        let vectors: &[(&[u8], &str)] = &[
            (
                b"",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                b"abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
            ),
        ];
        for &(msg, expected_hex) in vectors {
            let d = Sha256::digest(msg);
            assert_eq!(sha256_hex(&d), expected_hex);
            assert_eq!(d, sha256_scalar_reference(msg));
        }

        // NIST 1,000,000x 'a' vector streamed in odd chunk sizes.
        let million_a = vec![b'a'; 1_000_000];
        let mut h = Sha256::new();
        let mut pos = 0usize;
        for step in [1usize, 7, 63, 64, 65, 127, 128, 129, 257, 1024, 4093] {
            let take = step.min(million_a.len() - pos);
            h.update(&million_a[pos..pos + take]);
            pos += take;
        }
        h.update(&million_a[pos..]);
        assert_eq!(
            sha256_hex(&h.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );

        // Differential multi-block parity across all supported runtime backends.
        let blocks: Vec<u8> = (0..64 * 17usize)
            .map(|i| (i.wrapping_mul(131) ^ (i >> 3) ^ 0x5c) as u8)
            .collect();
        let init_state: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        for nblocks in [1usize, 2, 3, 4, 5, 17] {
            let slice = &blocks[..nblocks * 64];
            let mut scalar_st = init_state;
            for chunk in slice.chunks_exact(64) {
                Sha256::compress_scalar(&mut scalar_st, chunk.try_into().unwrap());
            }

            let mut dispatch_st = init_state;
            Sha256::compress_blocks(&mut dispatch_st, slice);
            assert_eq!(dispatch_st, scalar_st, "dispatched mismatch at {nblocks} blocks");

            #[cfg(target_arch = "x86_64")]
            {
                if std::arch::is_x86_feature_detected!("ssse3") {
                    let mut st = init_state;
                    unsafe { Sha256::compress_blocks_x86_ssse3(&mut st, slice) };
                    assert_eq!(st, scalar_st, "ssse3 mismatch at {nblocks} blocks");
                }
                if std::arch::is_x86_feature_detected!("avx2") {
                    let mut st = init_state;
                    unsafe { Sha256::compress_blocks_x86_avx2(&mut st, slice) };
                    assert_eq!(st, scalar_st, "avx2 mismatch at {nblocks} blocks");
                }
                if std::arch::is_x86_feature_detected!("sha")
                    && std::arch::is_x86_feature_detected!("sse4.1")
                    && std::arch::is_x86_feature_detected!("ssse3")
                {
                    let mut st = init_state;
                    unsafe { Sha256::compress_blocks_x86_sha_ni(&mut st, slice) };
                    assert_eq!(st, scalar_st, "sha-ni mismatch at {nblocks} blocks");
                }
            }

            #[cfg(target_arch = "aarch64")]
            {
                if std::arch::is_aarch64_feature_detected!("sha2") {
                    let mut st = init_state;
                    unsafe { Sha256::compress_blocks_arm64_sha2(&mut st, slice) };
                    assert_eq!(st, scalar_st, "arm64-sha2 mismatch at {nblocks} blocks");
                }
            }
        }
    }

    #[test]
    #[ignore]
    fn sha256_throughput_256mib_benchmark() {
        use std::time::Instant;
        const BUF_BYTES: usize = 256 * 1024 * 1024;
        let mut buf = vec![0u8; BUF_BYTES];
        for (i, b) in buf.iter_mut().step_by(4096).enumerate() {
            *b = (i as u8).wrapping_mul(37);
        }
        let init_state: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];

        // Scalar baseline
        let mut st_scalar = init_state;
        let t0 = Instant::now();
        for chunk in buf.chunks_exact(64) {
            Sha256::compress_scalar(&mut st_scalar, chunk.try_into().unwrap());
        }
        let dt_scalar = t0.elapsed();
        let mib = (BUF_BYTES as f64) / (1024.0 * 1024.0);
        println!(
            "sha256_bench backend=scalar ms={:.2} mib_per_sec={:.2}",
            dt_scalar.as_secs_f64() * 1000.0,
            mib / dt_scalar.as_secs_f64()
        );

        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("ssse3") {
                let mut st = init_state;
                let t = Instant::now();
                unsafe { Sha256::compress_blocks_x86_ssse3(&mut st, &buf) };
                let dt = t.elapsed();
                assert_eq!(st, st_scalar);
                println!(
                    "sha256_bench backend=x86_64-ssse3 ms={:.2} mib_per_sec={:.2} speedup={:.2}x",
                    dt.as_secs_f64() * 1000.0,
                    mib / dt.as_secs_f64(),
                    dt_scalar.as_secs_f64() / dt.as_secs_f64()
                );
            }
            if std::arch::is_x86_feature_detected!("avx2") {
                let mut st = init_state;
                let t = Instant::now();
                unsafe { Sha256::compress_blocks_x86_avx2(&mut st, &buf) };
                let dt = t.elapsed();
                assert_eq!(st, st_scalar);
                println!(
                    "sha256_bench backend=x86_64-avx2 ms={:.2} mib_per_sec={:.2} speedup={:.2}x",
                    dt.as_secs_f64() * 1000.0,
                    mib / dt.as_secs_f64(),
                    dt_scalar.as_secs_f64() / dt.as_secs_f64()
                );
            }
            if std::arch::is_x86_feature_detected!("sha")
                && std::arch::is_x86_feature_detected!("sse4.1")
                && std::arch::is_x86_feature_detected!("ssse3")
            {
                let mut st = init_state;
                let t = Instant::now();
                unsafe { Sha256::compress_blocks_x86_sha_ni(&mut st, &buf) };
                let dt = t.elapsed();
                assert_eq!(st, st_scalar);
                println!(
                    "sha256_bench backend=x86_64-sha-ni ms={:.2} mib_per_sec={:.2} speedup={:.2}x",
                    dt.as_secs_f64() * 1000.0,
                    mib / dt.as_secs_f64(),
                    dt_scalar.as_secs_f64() / dt.as_secs_f64()
                );
            }
        }

        // Active runtime-dispatched full Sha256::digest
        let t_act = Instant::now();
        let d = Sha256::digest(&buf);
        let dt_act = t_act.elapsed();
        println!(
            "sha256_bench active={} ms={:.2} mib_per_sec={:.2} digest={} speedup={:.2}x",
            Sha256::active_backend_name(),
            dt_act.as_secs_f64() * 1000.0,
            mib / dt_act.as_secs_f64(),
            &sha256_hex(&d)[..16],
            dt_scalar.as_secs_f64() / dt_act.as_secs_f64()
        );
    }

    #[test]
    fn sha384_matches_nist_fips180_4_vectors() {
        let vectors: &[(&[u8], &str)] = &[
            (
                b"",
                "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
            ),
            (
                b"abc",
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            ),
            (
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
                "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",
            ),
        ];
        for &(msg, expected) in vectors {
            assert_eq!(sha384_hex(&Sha384::digest(msg)), expected);
            let mut h = Sha384::new();
            for chunk in msg.chunks(13) {
                h.update(chunk);
            }
            assert_eq!(sha384_hex(&h.finalize()), expected);
        }
    }

    #[test]
    fn zeroize_bytes_clears_aligned_and_unaligned_slices() {
        let mut backing = vec![0xA5u8; 4096 + 32];
        for start in 0..16usize {
            for len in [0usize, 1, 2, 3, 7, 8, 9, 15, 16, 17, 31, 63, 64, 65, 4096] {
                backing.fill(0xA5);
                zeroize_bytes(&mut backing[start..start + len]);
                assert!(backing[..start].iter().all(|&b| b == 0xA5));
                assert!(backing[start..start + len].iter().all(|&b| b == 0));
                assert!(backing[start + len..].iter().all(|&b| b == 0xA5));
            }
        }
    }
}
