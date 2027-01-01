//! Clean-room Apple Encrypted Archive (`AEA1`) parser, RFC 9180 HPKE FCS key
//! unwrapper, and streaming authenticated decryptor/decompressor.
//!
//! Reuses `crate::crypto::{Sha256, Aes256}` (hardware-accelerated on ARM64) and
//! `crate::lzfse::decompress`. Zero external cryptographic dependencies.

use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::crypto::{Aes256, Sha256};
use crate::ipsw::plist::decode_base64;
use crate::ipsw::range_io::{fetch_url_bytes, validate_http_url, RangeReader};
use crate::lzfse;

const AEA1_MAGIC: &[u8; 4] = b"AEA1";
const AEA1_FIXED_HDR_LEN: usize = 12;
const AEA1_SALT_LEN: usize = 32;
const AEA1_HMAC_LEN: usize = 32;
const AEA1_ROOT_HDR_LEN: usize = 48;
const AEA1_SEG_ENTRY_LEN: usize = 40; // raw_size(u32) + comp_size(u32) + sha256([u8; 32])
const MAX_AUTH_DATA_LEN: usize = 16 * 1024 * 1024;
const MAX_SEGMENTS_PER_CLUSTER: u32 = 4096;
const MAX_SEGMENT_SIZE: u32 = 16 * 1024 * 1024;
const MAX_FCS_KEY_BYTES: usize = 16 * 1024;
const SPARSE_BLOCK_SIZE: usize = 4096;

/// AEA1 profile identifiers (low 24 bits of header profile word).
pub const PROFILE_SIGNED: u32 = 0;
pub const PROFILE_SYMMETRIC: u32 = 1;
pub const PROFILE_SYMMETRIC_SIGNED: u32 = 2;
pub const PROFILE_PASSWORD: u32 = 3;
pub const PROFILE_ECDHE: u32 = 4;
pub const PROFILE_ECDHE_SIGNED: u32 = 5;

/// Parsed AEA1 header and `auth_data` key-value metadata.
#[derive(Debug, Clone)]
pub struct AeaHeader {
    pub profile_word: u32,
    pub profile: u32,
    pub scrypt_strength: u8,
    pub auth_data_raw: Vec<u8>,
    pub auth_kv: BTreeMap<String, Vec<u8>>,
    pub salt_offset: usize,
}

/// Decrypted and authenticated AEA1 root header (48 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeaRootHeader {
    pub raw_size: u64,
    pub encrypted_size: u64,
    pub segment_size: u32,
    pub segments_per_cluster: u32,
    pub compression_algorithm: u8,
    pub checksum_algorithm: u8,
}

impl AeaRootHeader {
    pub fn compression_name(&self) -> &'static str {
        match self.compression_algorithm {
            b'-' => "none",
            b'4' => "lz4",
            b'e' => "lzfse",
            b'b' => "lzbitmap",
            b'x' => "lzma",
            b'z' => "zlib",
            _ => "unknown",
        }
    }

    pub fn checksum_name(&self) -> &'static str {
        match self.checksum_algorithm {
            0 => "none",
            1 => "murmur64",
            2 => "sha256",
            _ => "unknown",
        }
    }
}

/// Summary of a completed AEA1 streaming extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeaExtractSummary {
    pub raw_bytes: u64,
    pub written_non_zero_bytes: u64,
    pub sparse_zero_bytes: u64,
    pub clusters_processed: u32,
    pub segments_processed: u64,
}

// ============================================================================
// RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256, AES-256-CTR, AES-256-GCM
// ============================================================================

/// Computes RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_sha256_parts(key, &[data])
}

fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut kblock = [0u8; 64];
    if key.len() > 64 {
        let h = Sha256::digest(key);
        kblock[..32].copy_from_slice(&h);
    } else {
        kblock[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= kblock[i];
        opad[i] ^= kblock[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

fn ct_eq_32(a: &[u8; 32], b: &[u8]) -> bool {
    if b.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn ct_eq_16(a: &[u8; 16], b: &[u8]) -> bool {
    if b.len() != 16 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// RFC 5869 HKDF-Extract with SHA-256.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let zero_salt = [0u8; 32];
    let s = if salt.is_empty() { &zero_salt[..] } else { salt };
    hmac_sha256(s, ikm)
}

/// RFC 5869 HKDF-Expand with SHA-256.
pub fn hkdf_expand(prk: &[u8; 32], info: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < out_len {
        let ctr_buf = [counter];
        let t = hmac_sha256_parts(prk, &[&prev, info, &ctr_buf]);
        let need = (out_len - out.len()).min(32);
        out.extend_from_slice(&t[..need]);
        prev.clear();
        prev.extend_from_slice(&t);
        counter = counter.wrapping_add(1);
    }
    out
}

/// NIST SP 800-38A AES-256-CTR encryption/decryption (big-endian 128-bit counter).
pub fn aes256_ctr_apply(key: &[u8; 32], iv: &[u8; 16], data: &mut [u8]) {
    let cipher = Aes256::new(key);
    let mut ctr = u128::from_be_bytes(*iv);
    let mut i = 0usize;
    while i < data.len() {
        let mut ks = ctr.to_be_bytes();
        cipher.encrypt_block(&mut ks);
        let chunk = (data.len() - i).min(16);
        for j in 0..chunk {
            data[i + j] ^= ks[j];
        }
        ctr = ctr.wrapping_add(1);
        i += chunk;
    }
}

fn gf128_mul(x: u128, y: u128) -> u128 {
    let mut z: u128 = 0;
    let mut v: u128 = y;
    for i in 0..128 {
        if ((x >> (127 - i)) & 1) != 0 {
            z ^= v;
        }
        if (v & 1) != 0 {
            v = (v >> 1) ^ 0xe100_0000_0000_0000_0000_0000_0000_0000u128;
        } else {
            v >>= 1;
        }
    }
    z
}

fn ghash_update(h: u128, mut y: u128, data: &[u8]) -> u128 {
    for chunk in data.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        y = gf128_mul(y ^ u128::from_be_bytes(blk), h);
    }
    y
}

/// NIST SP 800-38D AES-256-GCM authenticated decryption (96-bit nonce).
pub fn aes256_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, String> {
    let cipher = Aes256::new(key);
    let mut h_blk = [0u8; 16];
    cipher.encrypt_block(&mut h_blk);
    let h = u128::from_be_bytes(h_blk);

    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let mut y = ghash_update(h, 0, aad);
    y = ghash_update(h, y, ciphertext);
    let mut len_blk = [0u8; 16];
    len_blk[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_blk[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    y = gf128_mul(y ^ u128::from_be_bytes(len_blk), h);

    let mut t0 = j0;
    cipher.encrypt_block(&mut t0);
    let s_bytes = y.to_be_bytes();
    let mut calc_tag = [0u8; 16];
    for i in 0..16 {
        calc_tag[i] = s_bytes[i] ^ t0[i];
    }
    if !ct_eq_16(&calc_tag, tag) {
        return Err("aes-256-gcm: authentication tag mismatch".to_string());
    }

    let mut ctr_iv = j0;
    ctr_iv[15] = 2;
    let mut out = ciphertext.to_vec();
    aes256_ctr_apply(key, &ctr_iv, &mut out);
    Ok(out)
}

// ============================================================================
// Pure-Rust NIST P-256 Field Arithmetic & Scalar Multiplication (FIPS 186-4)
// ============================================================================

/// NIST P-256 prime P in 8 little-endian 32-bit words.
const P256_P: [u32; 8] = [
    0xffff_ffff,
    0xffff_ffff,
    0xffff_ffff,
    0x0000_0000,
    0x0000_0000,
    0x0000_0000,
    0x0000_0001,
    0xffff_ffff,
];

const P256_GX: [u32; 8] = [
    0xd898_c296,
    0xf4a1_3945,
    0x2deb_33a0,
    0x7703_7d81,
    0x63a4_40f2,
    0xf8bc_e6e5,
    0xe12c_4247,
    0x6b17_d1f2,
];

const P256_GY: [u32; 8] = [
    0x37bf_51f5,
    0xcbb6_4068,
    0x6b31_5ece,
    0x2bce_3357,
    0x7c0f_9e16,
    0x8ee7_eb4a,
    0xfe1a_7f9b,
    0x4fe3_42e2,
];

const P256_B: [u32; 8] = [
    0x27d2_604b,
    0x3bce_3c3e,
    0xcc53_b0f6,
    0x651d_06b0,
    0x7698_86bc,
    0xb3eb_bd55,
    0xaa3a_93e7,
    0x5ac6_35d8,
];

#[derive(Clone, Copy, PartialEq, Eq)]
struct Fp([u32; 8]);

impl Fp {
    const ZERO: Self = Self([0; 8]);
    const ONE: Self = Self([1, 0, 0, 0, 0, 0, 0, 0]);

    fn from_be_bytes(b: &[u8; 32]) -> Result<Self, String> {
        let mut w = [0u32; 8];
        for (i, slot) in w.iter_mut().enumerate() {
            let off = (7 - i) * 4;
            *slot = u32::from_be_bytes(b[off..off + 4].try_into().unwrap());
        }
        let v = Self(w);
        if v.cmp_p() >= 0 {
            return Err("p256: coordinate >= field prime".to_string());
        }
        Ok(v)
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, word) in self.0.iter().enumerate() {
            let off = (7 - i) * 4;
            out[off..off + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn cmp_p(self) -> i32 {
        for i in (0..8).rev() {
            if self.0[i] > P256_P[i] {
                return 1;
            }
            if self.0[i] < P256_P[i] {
                return -1;
            }
        }
        0
    }

    fn sub_p(self) -> Self {
        let mut out = [0u32; 8];
        let mut borrow = 0i64;
        for i in 0..8 {
            let d = (self.0[i] as i64) - (P256_P[i] as i64) - borrow;
            if d < 0 {
                out[i] = (d + (1i64 << 32)) as u32;
                borrow = 1;
            } else {
                out[i] = d as u32;
                borrow = 0;
            }
        }
        Self(out)
    }

    fn add_p(self) -> Self {
        let mut out = [0u32; 8];
        let mut carry = 0u64;
        for i in 0..8 {
            let s = (self.0[i] as u64) + (P256_P[i] as u64) + carry;
            out[i] = s as u32;
            carry = s >> 32;
        }
        Self(out)
    }

    fn add(self, rhs: Self) -> Self {
        let mut out = [0u32; 8];
        let mut carry = 0u64;
        for (i, slot) in out.iter_mut().enumerate() {
            let s = (self.0[i] as u64) + (rhs.0[i] as u64) + carry;
            *slot = s as u32;
            carry = s >> 32;
        }
        let r = Self(out);
        if carry != 0 || r.cmp_p() >= 0 {
            r.sub_p()
        } else {
            r
        }
    }

    fn sub(self, rhs: Self) -> Self {
        let mut out = [0u32; 8];
        let mut borrow = 0i64;
        for (i, slot) in out.iter_mut().enumerate() {
            let d = (self.0[i] as i64) - (rhs.0[i] as i64) - borrow;
            if d < 0 {
                *slot = (d + (1i64 << 32)) as u32;
                borrow = 1;
            } else {
                *slot = d as u32;
                borrow = 0;
            }
        }
        let r = Self(out);
        if borrow != 0 {
            r.add_p()
        } else {
            r
        }
    }

    fn mul(self, rhs: Self) -> Self {
        let mut prod = [0u64; 16];
        for i in 0..8 {
            let mut carry = 0u64;
            for j in 0..8 {
                let v = (self.0[i] as u64) * (rhs.0[j] as u64) + prod[i + j] + carry;
                prod[i + j] = v & 0xffff_ffff;
                carry = v >> 32;
            }
            prod[i + 8] += carry;
        }
        let mut c = [0i64; 16];
        for i in 0..16 {
            c[i] = prod[i] as i64;
        }

        // FIPS 186-4 D.1.2.3 fast Solinas reduction for NIST P-256:
        // res = s1 + 2*s2 + 2*s3 + s4 + s5 - s6 - s7 - s8 - s9 (mod P)
        let mut acc = [0i64; 9];
        acc[0] = c[0] + c[8] + c[9] - c[11] - c[12] - c[13] - c[14];
        acc[1] = c[1] + c[9] + c[10] - c[12] - c[13] - c[14] - c[15];
        acc[2] = c[2] + c[10] + c[11] - c[13] - c[14] - c[15];
        acc[3] = c[3] + 2 * c[11] + 2 * c[12] + c[13] - c[15] - c[8] - c[9];
        acc[4] = c[4] + 2 * c[12] + 2 * c[13] + c[14] - c[9] - c[10];
        acc[5] = c[5] + 2 * c[13] + 2 * c[14] + c[15] - c[10] - c[11];
        acc[6] = c[6] + 2 * c[14] + 2 * c[15] + c[14] + c[13] - c[8] - c[9];
        acc[7] = c[7] + 2 * c[15] + c[15] + c[8] - c[10] - c[11] - c[12] - c[13];

        // Propagate carries through signed 32-bit limbs.
        let mut carry = 0i64;
        for a in &mut acc[..8] {
            let v = *a + carry;
            *a = v.rem_euclid(1i64 << 32);
            carry = v.div_euclid(1i64 << 32);
        }
        acc[8] = carry;

        // Fold signed top carry (small: in [-6..+7]) using 2^256 = 2^224 - 2^192 - 2^96 + 1 (mod P).
        while acc[8] != 0 {
            let k = acc[8];
            acc[8] = 0;
            acc[0] += k;
            acc[3] -= k;
            acc[6] -= k;
            acc[7] += k;
            let mut c2 = 0i64;
            for a in &mut acc[..8] {
                let v = *a + c2;
                *a = v.rem_euclid(1i64 << 32);
                c2 = v.div_euclid(1i64 << 32);
            }
            acc[8] = c2;
        }

        let mut w = [0u32; 8];
        for i in 0..8 {
            w[i] = acc[i] as u32;
        }
        let mut r = Self(w);
        while r.cmp_p() >= 0 {
            r = r.sub_p();
        }
        r
    }

    fn sqr(self) -> Self {
        self.mul(self)
    }

    fn pow_p_minus_2(self) -> Self {
        // P - 2 = 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffd
        let exp: [u32; 8] = [
            0xffff_fffd,
            0xffff_ffff,
            0xffff_ffff,
            0x0000_0000,
            0x0000_0000,
            0x0000_0000,
            0x0000_0001,
            0xffff_ffff,
        ];
        let mut res = Self::ONE;
        let mut base = self;
        for &word in &exp {
            for bit in 0..32 {
                if ((word >> bit) & 1) != 0 {
                    res = res.mul(base);
                }
                base = base.sqr();
            }
        }
        res
    }
}

#[derive(Clone, Copy)]
struct JacPoint {
    x: Fp,
    y: Fp,
    z: Fp,
    inf: bool,
}

impl JacPoint {
    const INFINITY: Self = Self {
        x: Fp::ZERO,
        y: Fp::ONE,
        z: Fp::ZERO,
        inf: true,
    };

    fn from_affine(x: Fp, y: Fp) -> Self {
        Self {
            x,
            y,
            z: Fp::ONE,
            inf: false,
        }
    }

    fn double(self) -> Self {
        if self.inf || self.y == Fp::ZERO {
            return Self::INFINITY;
        }
        // Specialized a = -3 Jacobian doubling (1998 Cohen-Miyaji-Ono).
        let delta = self.z.sqr();
        let gamma = self.y.sqr();
        let beta = self.x.mul(gamma);
        let alpha_a = self.x.sub(delta);
        let alpha_b = self.x.add(delta);
        let t = alpha_a.mul(alpha_b);
        let alpha = t.add(t).add(t); // 3 * (X - Z^2) * (X + Z^2)

        let beta2 = beta.add(beta);
        let beta4 = beta2.add(beta2);
        let beta8 = beta4.add(beta4);
        let x3 = alpha.sqr().sub(beta8);

        let y_plus_z = self.y.add(self.z);
        let z3 = y_plus_z.sqr().sub(gamma).sub(delta);

        let g_sq = gamma.sqr();
        let g2 = g_sq.add(g_sq);
        let g4 = g2.add(g2);
        let g8 = g4.add(g4);
        let y3 = alpha.mul(beta4.sub(x3)).sub(g8);

        Self {
            x: x3,
            y: y3,
            z: z3,
            inf: false,
        }
    }

    fn add(self, rhs: Self) -> Self {
        if self.inf {
            return rhs;
        }
        if rhs.inf {
            return self;
        }
        let z1z1 = self.z.sqr();
        let z2z2 = rhs.z.sqr();
        let u1 = self.x.mul(z2z2);
        let u2 = rhs.x.mul(z1z1);
        let s1 = self.y.mul(rhs.z).mul(z2z2);
        let s2 = rhs.y.mul(self.z).mul(z1z1);
        if u1 == u2 {
            if s1 == s2 {
                return self.double();
            }
            return Self::INFINITY;
        }
        let h = u2.sub(u1);
        let i = h.add(h).sqr();
        let j = h.mul(i);
        let r = s2.sub(s1);
        let r = r.add(r);
        let v = u1.mul(i);

        let x3 = r.sqr().sub(j).sub(v.add(v));
        let s1j = s1.mul(j);
        let y3 = r.mul(v.sub(x3)).sub(s1j.add(s1j));
        let z3 = self.z.add(rhs.z).sqr().sub(z1z1).sub(z2z2).mul(h);

        Self {
            x: x3,
            y: y3,
            z: z3,
            inf: false,
        }
    }

    fn to_affine(self) -> Result<(Fp, Fp), String> {
        if self.inf || self.z == Fp::ZERO {
            return Err("p256: point at infinity".to_string());
        }
        let zinv = self.z.pow_p_minus_2();
        let zinv2 = zinv.sqr();
        let zinv3 = zinv2.mul(zinv);
        Ok((self.x.mul(zinv2), self.y.mul(zinv3)))
    }
}

fn p256_verify_on_curve(x: Fp, y: Fp) -> Result<(), String> {
    // y^2 == x^3 - 3x + b (mod P)
    let lhs = y.sqr();
    let x2 = x.sqr();
    let x3 = x2.mul(x);
    let three_x = x.add(x).add(x);
    let rhs = x3.sub(three_x).add(Fp(P256_B));
    if lhs != rhs {
        return Err("p256: point is not on NIST P-256 curve".to_string());
    }
    Ok(())
}

fn p256_scalar_mul(scalar_be: &[u8; 32], base: JacPoint) -> JacPoint {
    let mut acc = JacPoint::INFINITY;
    let mut cur = base;
    for byte in scalar_be.iter().rev() {
        for bit in 0..8 {
            if ((byte >> bit) & 1) != 0 {
                acc = acc.add(cur);
            }
            cur = cur.double();
        }
    }
    acc
}

/// Computes the 65-byte uncompressed P-256 public key `0x04 || X || Y` for `priv_scalar`.
pub fn p256_public_key(priv_scalar: &[u8; 32]) -> Result<[u8; 65], String> {
    let g = JacPoint::from_affine(Fp(P256_GX), Fp(P256_GY));
    let (x, y) = p256_scalar_mul(priv_scalar, g).to_affine()?;
    let mut out = [0u8; 65];
    out[0] = 0x04;
    out[1..33].copy_from_slice(&x.to_be_bytes());
    out[33..65].copy_from_slice(&y.to_be_bytes());
    Ok(out)
}

/// Computes the 32-byte P-256 ECDH shared X-coordinate with an uncompressed peer key.
pub fn p256_ecdh(priv_scalar: &[u8; 32], peer_uncompressed: &[u8]) -> Result<[u8; 32], String> {
    if peer_uncompressed.len() != 65 || peer_uncompressed[0] != 0x04 {
        return Err(format!(
            "p256: expected 65-byte uncompressed point (0x04..), got {} bytes",
            peer_uncompressed.len()
        ));
    }
    let px = Fp::from_be_bytes(peer_uncompressed[1..33].try_into().unwrap())?;
    let py = Fp::from_be_bytes(peer_uncompressed[33..65].try_into().unwrap())?;
    p256_verify_on_curve(px, py)?;
    let (sx, _) = p256_scalar_mul(priv_scalar, JacPoint::from_affine(px, py)).to_affine()?;
    Ok(sx.to_be_bytes())
}

/// Extracts a 32-byte NIST P-256 private scalar from PKCS#8 or SEC1 PEM text.
pub fn parse_p256_private_key_pem(pem_bytes: &[u8]) -> Result<[u8; 32], String> {
    let text = std::str::from_utf8(pem_bytes)
        .map_err(|e| format!("p256 PEM: invalid UTF-8: {e}"))?;
    let mut b64 = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("-----") {
            continue;
        }
        b64.push_str(trimmed);
    }
    let der = decode_base64(&b64)?;
    // Locate ECPrivateKey OCTET STRING (0x04 0x20 <32-byte scalar>) after version INTEGER (0x02 0x01 0x01).
    for i in 0..der.len().saturating_sub(36) {
        if der[i] == 0x02
            && der[i + 1] == 0x01
            && der[i + 2] == 0x01
            && der[i + 3] == 0x04
            && der[i + 4] == 0x20
        {
            let mut key = [0u8; 32];
            key.copy_from_slice(&der[i + 5..i + 37]);
            return Ok(key);
        }
    }
    Err("p256 PEM: could not locate 32-byte ECPrivateKey scalar".to_string())
}

// ============================================================================
// RFC 9180 HPKE Base Mode (DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM)
// ============================================================================

fn hpke_labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(7 + suite_id.len() + label.len() + ikm.len());
    buf.extend_from_slice(b"HPKE-v1");
    buf.extend_from_slice(suite_id);
    buf.extend_from_slice(label);
    buf.extend_from_slice(ikm);
    hkdf_extract(salt, &buf)
}

fn hpke_labeled_expand(
    suite_id: &[u8],
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
    out_len: usize,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(2 + 7 + suite_id.len() + label.len() + info.len());
    buf.extend_from_slice(&(out_len as u16).to_be_bytes());
    buf.extend_from_slice(b"HPKE-v1");
    buf.extend_from_slice(suite_id);
    buf.extend_from_slice(label);
    buf.extend_from_slice(info);
    hkdf_expand(prk, &buf, out_len)
}

/// Unwraps an Apple WKMS FCS symmetric key using RFC 9180 HPKE Base mode
/// (`DHKEM(P-256, HKDF-SHA256)`, `HKDF-SHA256`, `AES-256-GCM`).
pub fn hpke_open_p256_aes256gcm(
    priv_scalar: &[u8; 32],
    enc_pubkey: &[u8],
    ciphertext_and_tag: &[u8],
    info: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    if ciphertext_and_tag.len() < 16 {
        return Err("hpke: ciphertext shorter than 16-byte GCM tag".to_string());
    }
    let pk_r = p256_public_key(priv_scalar)?;
    let dh = p256_ecdh(priv_scalar, enc_pubkey)?;

    let kem_suite = b"KEM\x00\x10";
    let mut kem_ctx = Vec::with_capacity(enc_pubkey.len() + pk_r.len());
    kem_ctx.extend_from_slice(enc_pubkey);
    kem_ctx.extend_from_slice(&pk_r);
    let eae_prk = hpke_labeled_extract(kem_suite, b"", b"eae_prk", &dh);
    let shared_secret = hpke_labeled_expand(kem_suite, &eae_prk, b"shared_secret", &kem_ctx, 32);

    let suite_id = b"HPKE\x00\x10\x00\x01\x00\x02"; // P-256 + HKDF-SHA256 + AES-256-GCM
    let psk_id_hash = hpke_labeled_extract(suite_id, b"", b"psk_id_hash", b"");
    let info_hash = hpke_labeled_extract(suite_id, b"", b"info_hash", info);
    let mut ks_ctx = Vec::with_capacity(1 + 32 + 32);
    ks_ctx.push(0x00); // mode_base
    ks_ctx.extend_from_slice(&psk_id_hash);
    ks_ctx.extend_from_slice(&info_hash);

    let secret = hpke_labeled_extract(suite_id, &shared_secret, b"secret", b"");
    let key_vec = hpke_labeled_expand(suite_id, &secret, b"key", &ks_ctx, 32);
    let nonce_vec = hpke_labeled_expand(suite_id, &secret, b"base_nonce", &ks_ctx, 12);

    let key: [u8; 32] = key_vec.try_into().unwrap();
    let nonce: [u8; 12] = nonce_vec.try_into().unwrap();
    let split = ciphertext_and_tag.len() - 16;
    let ct = &ciphertext_and_tag[..split];
    let tag: [u8; 16] = ciphertext_and_tag[split..].try_into().unwrap();
    aes256_gcm_decrypt(&key, &nonce, aad, ct, &tag)
}

// ============================================================================
// AEA1 Header, Auth-Data, Root Header, and Streaming Authenticated Decryptor
// ============================================================================

fn parse_auth_kv(auth_data: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mut map = BTreeMap::new();
    let mut p = 0usize;
    while p + 4 <= auth_data.len() {
        let blen = u32::from_le_bytes(auth_data[p..p + 4].try_into().unwrap()) as usize;
        if blen < 4 || p + blen > auth_data.len() {
            break;
        }
        let blob = &auth_data[p + 4..p + blen];
        if let Some(nul) = blob.iter().position(|&b| b == 0) {
            let k = String::from_utf8_lossy(&blob[..nul]).into_owned();
            map.insert(k, blob[nul + 1..].to_vec());
        }
        p += blen;
    }
    map
}

fn extract_json_string_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let after = &json[pos + needle.len()..];
    let colon = after.find(':')?;
    let val = after[colon + 1..].trim_start();
    let rest = val.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(&rest[..end])
}

/// Validates that an automatic `com.apple.wkms.fcs-key-url` target uses `https://`
/// on an Apple-owned host (`*.apple.com` or `*.cdn-apple.com`).
pub fn validate_apple_fcs_key_url(url: &str) -> Result<(), String> {
    let is_https = validate_http_url(url)?;
    if !is_https {
        return Err(format!("aea1: fcs-key-url must use https://, got {url:?}"));
    }
    if url.contains('\\') {
        return Err(format!("aea1: fcs-key-url contains invalid backslash: {url:?}"));
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("aea1: fcs-key-url must use https://, got {url:?}"))?;
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("aea1: invalid fcs-key-url authority: {url:?}"));
    }
    let host = match authority.split_once(':') {
        Some((h, "443")) => h,
        Some(_) => {
            return Err(format!(
                "aea1: fcs-key-url must not specify a non-443 port or IPv6 literal: {url:?}"
            ));
        }
        None => authority,
    };
    let host_lower = host.to_ascii_lowercase();
    let valid_labels = !host_lower.is_empty()
        && host_lower.split('.').all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    let allowed_domain = (host_lower.ends_with(".apple.com")
        && host_lower.len() > ".apple.com".len())
        || (host_lower.ends_with(".cdn-apple.com") && host_lower.len() > ".cdn-apple.com".len());
    if !valid_labels || !allowed_domain {
        return Err(format!(
            "aea1: untrusted fcs-key-url host {host:?} (expected *.apple.com or *.cdn-apple.com)"
        ));
    }
    Ok(())
}

impl AeaHeader {
    /// Parses the leading `AEA1` header and `auth_data` TLV dictionary from `buf`.
    pub fn parse(buf: &[u8]) -> Result<Self, String> {
        if buf.len() < AEA1_FIXED_HDR_LEN || &buf[..4] != AEA1_MAGIC {
            return Err("aea1: missing AEA1 magic".to_string());
        }
        let profile_word = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        let profile = profile_word & 0x00ff_ffff;
        let scrypt_strength = (profile_word >> 24) as u8;
        let auth_len = u32::from_le_bytes(buf[8..12].try_into().unwrap()) as usize;
        if auth_len > MAX_AUTH_DATA_LEN {
            return Err(format!("aea1: auth_data length {auth_len} exceeds limit"));
        }
        let salt_offset = AEA1_FIXED_HDR_LEN
            .checked_add(auth_len)
            .ok_or_else(|| "aea1: auth_data offset overflow".to_string())?;
        if buf.len() < salt_offset {
            return Err(format!(
                "aea1: buffer ({} B) shorter than header+auth_data ({salt_offset} B)",
                buf.len()
            ));
        }
        let auth_data_raw = buf[AEA1_FIXED_HDR_LEN..salt_offset].to_vec();
        let auth_kv = parse_auth_kv(&auth_data_raw);
        Ok(Self {
            profile_word,
            profile,
            scrypt_strength,
            auth_data_raw,
            auth_kv,
            salt_offset,
        })
    }

    /// Reads and parses the AEA1 header from `reader` starting at `base_offset`,
    /// bounded to `max_len` bytes (for example a ZIP member's exact length).
    pub fn read_from_range(
        reader: &dyn RangeReader,
        base_offset: u64,
        max_len: u64,
    ) -> Result<Self, String> {
        if max_len < AEA1_FIXED_HDR_LEN as u64 {
            return Err(format!(
                "aea1: member length {max_len} smaller than fixed header ({AEA1_FIXED_HDR_LEN} B)"
            ));
        }
        let fixed = reader.read_range(base_offset, AEA1_FIXED_HDR_LEN)?;
        if &fixed[..4] != AEA1_MAGIC {
            return Err("aea1: missing AEA1 magic".to_string());
        }
        let auth_len = u32::from_le_bytes(fixed[8..12].try_into().unwrap()) as usize;
        if auth_len > MAX_AUTH_DATA_LEN {
            return Err(format!("aea1: auth_data length {auth_len} exceeds limit"));
        }
        let total_hdr_len = AEA1_FIXED_HDR_LEN
            .checked_add(auth_len)
            .ok_or_else(|| "aea1: header length overflow".to_string())?;
        if (total_hdr_len as u64) > max_len {
            return Err(format!(
                "aea1: header+auth_data length {total_hdr_len} exceeds member length {max_len}"
            ));
        }
        let full = reader.read_range(base_offset, total_hdr_len)?;
        Self::parse(&full)
    }

    pub fn fcs_key_url(&self) -> Option<String> {
        self.auth_kv
            .get("com.apple.wkms.fcs-key-url")
            .and_then(|v| std::str::from_utf8(v).ok())
            .map(str::to_string)
    }

    pub fn fcs_response_json(&self) -> Option<String> {
        self.auth_kv
            .get("com.apple.wkms.fcs-response")
            .and_then(|v| std::str::from_utf8(v).ok())
            .map(str::to_string)
    }

    /// Unwraps the 32-byte AEA1 symmetric key from `com.apple.wkms.fcs-response`
    /// using the provided P-256 PEM private key.
    pub fn unwrap_fcs_key_with_pem(&self, pem_bytes: &[u8]) -> Result<[u8; 32], String> {
        let fcs_json = self
            .fcs_response_json()
            .ok_or_else(|| "aea1: missing com.apple.wkms.fcs-response auth blob".to_string())?;
        let enc_b64 = extract_json_string_field(&fcs_json, "enc-request")
            .ok_or_else(|| "aea1: fcs-response missing enc-request".to_string())?;
        let wrapped_b64 = extract_json_string_field(&fcs_json, "wrapped-key")
            .ok_or_else(|| "aea1: fcs-response missing wrapped-key".to_string())?;
        let enc_req = decode_base64(enc_b64)?;
        let wrapped = decode_base64(wrapped_b64)?;
        let priv_scalar = parse_p256_private_key_pem(pem_bytes)?;
        let sym = hpke_open_p256_aes256gcm(&priv_scalar, &enc_req, &wrapped, b"", b"")?;
        sym.try_into()
            .map_err(|v: Vec<u8>| format!("aea1: unwrapped key length {} != 32", v.len()))
    }

    /// Fetches the public Apple FCS private key from `com.apple.wkms.fcs-key-url`
    /// and unwraps the 32-byte AEA1 symmetric key.
    pub fn fetch_and_unwrap_public_fcs_key(&self) -> Result<[u8; 32], String> {
        let url = self
            .fcs_key_url()
            .ok_or_else(|| "aea1: missing com.apple.wkms.fcs-key-url auth blob".to_string())?;
        validate_apple_fcs_key_url(&url)?;
        let pem = fetch_url_bytes(&url, MAX_FCS_KEY_BYTES)?;
        self.unwrap_fcs_key_with_pem(&pem)
    }
}

fn aea_verify_hmac(hmac_key: &[u8; 32], expected: &[u8], auth: &[u8], ct: &[u8]) -> Result<(), String> {
    let auth_len_le = (auth.len() as u64).to_le_bytes();
    let mac = hmac_sha256_parts(hmac_key, &[auth, ct, &auth_len_le]);
    if !ct_eq_32(&mac, expected) {
        return Err("aea1: HMAC-SHA256 authentication failed".to_string());
    }
    Ok(())
}

fn derive_main_key(sym_key: &[u8; 32], salt: &[u8; 32], profile_word: u32) -> [u8; 32] {
    let mut info = [0u8; 11];
    info[..7].copy_from_slice(b"AEA_AMK");
    info[7..11].copy_from_slice(&profile_word.to_le_bytes());
    let prk = hkdf_extract(salt, sym_key);
    hkdf_expand(&prk, &info, 32).try_into().unwrap()
}

fn derive_triplet(parent_key: &[u8; 32], info: &[u8]) -> ([u8; 32], [u8; 32], [u8; 16]) {
    let prk = hkdf_extract(b"", parent_key);
    let expanded = hkdf_expand(&prk, info, 80);
    let hmac_key: [u8; 32] = expanded[0..32].try_into().unwrap();
    let aes_key: [u8; 32] = expanded[32..64].try_into().unwrap();
    let aes_iv: [u8; 16] = expanded[64..80].try_into().unwrap();
    (hmac_key, aes_key, aes_iv)
}

fn derive_cluster_key(main_key: &[u8; 32], cluster_idx: u32) -> [u8; 32] {
    let mut info = [0u8; 10];
    info[..6].copy_from_slice(b"AEA_CK");
    info[6..10].copy_from_slice(&cluster_idx.to_le_bytes());
    let prk = hkdf_extract(b"", main_key);
    hkdf_expand(&prk, &info, 32).try_into().unwrap()
}

fn derive_segment_triplet(cluster_key: &[u8; 32], seg_idx: u32) -> ([u8; 32], [u8; 32], [u8; 16]) {
    let mut info = [0u8; 10];
    info[..6].copy_from_slice(b"AEA_SK");
    info[6..10].copy_from_slice(&seg_idx.to_le_bytes());
    derive_triplet(cluster_key, &info)
}

fn parse_root_header_plain(plain: &[u8; AEA1_ROOT_HDR_LEN]) -> Result<AeaRootHeader, String> {
    let raw_size = u64::from_le_bytes(plain[0..8].try_into().unwrap());
    let encrypted_size = u64::from_le_bytes(plain[8..16].try_into().unwrap());
    let segment_size = u32::from_le_bytes(plain[16..20].try_into().unwrap());
    let segments_per_cluster = u32::from_le_bytes(plain[20..24].try_into().unwrap());
    let compression_algorithm = plain[24];
    let checksum_algorithm = plain[25];
    if segment_size == 0 || segment_size > MAX_SEGMENT_SIZE {
        return Err(format!("aea1: invalid segment_size {segment_size}"));
    }
    if segments_per_cluster == 0 || segments_per_cluster > MAX_SEGMENTS_PER_CLUSTER {
        return Err(format!(
            "aea1: invalid segments_per_cluster {segments_per_cluster}"
        ));
    }
    if checksum_algorithm != 0 && checksum_algorithm != 2 {
        return Err(format!(
            "aea1: unsupported checksum algorithm {checksum_algorithm}"
        ));
    }
    Ok(AeaRootHeader {
        raw_size,
        encrypted_size,
        segment_size,
        segments_per_cluster,
        compression_algorithm,
        checksum_algorithm,
    })
}

fn decompress_segment(
    alg: u8,
    compressed: &[u8],
    raw_len: usize,
) -> Result<Vec<u8>, String> {
    if raw_len == 0 {
        if !compressed.is_empty() {
            return Err(format!(
                "aea1: non-empty compressed segment ({} bytes) for zero raw_len",
                compressed.len()
            ));
        }
        return Ok(Vec::new());
    }
    // In AEA1, if compressed_size == raw_size, the segment is stored uncompressed.
    if compressed.len() == raw_len || alg == b'-' {
        if compressed.len() != raw_len {
            return Err(format!(
                "aea1: uncompressed segment length {} != expected {raw_len}",
                compressed.len()
            ));
        }
        return Ok(compressed.to_vec());
    }
    match alg {
        b'e' => {
            let out = lzfse::decompress(compressed, raw_len)?;
            if out.len() != raw_len {
                return Err(format!(
                    "aea1: LZFSE decompressed {} bytes, expected {raw_len}",
                    out.len()
                ));
            }
            Ok(out)
        }
        other => Err(format!(
            "aea1: unsupported compression algorithm {other:#x} ({:?})",
            other as char
        )),
    }
}

fn segment_entry_len(checksum_algorithm: u8) -> Result<usize, String> {
    match checksum_algorithm {
        0 => Ok(8),
        2 => Ok(AEA1_SEG_ENTRY_LEN),
        other => Err(format!("aea1: unsupported checksum algorithm {other}")),
    }
}

fn verify_segment_checksum(chk_alg: u8, expected: &[u8], raw: &[u8]) -> Result<(), String> {
    match chk_alg {
        0 => Ok(()),
        2 => {
            if expected.len() != 32 {
                return Err("aea1: truncated segment SHA-256 checksum".to_string());
            }
            let actual = Sha256::digest(raw);
            if !ct_eq_32(&actual, expected) {
                return Err("aea1: segment SHA-256 digest mismatch".to_string());
            }
            Ok(())
        }
        other => Err(format!("aea1: unsupported checksum algorithm {other}")),
    }
}

/// Authenticated probe result for an `AEA1` archive (root header + decrypted segment 0).
#[derive(Debug, Clone)]
pub struct AeaProbeResult {
    pub header: AeaHeader,
    pub root: AeaRootHeader,
    pub segment0_prefix: Vec<u8>,
}

/// Authenticates and decrypts ONLY the root header and Segment 0 of a Profile 1
/// `AEA1` archive from `reader` at `base_offset` (~48-64 KiB read).
pub fn probe_aea1_profile1(
    reader: &dyn RangeReader,
    base_offset: u64,
    header: AeaHeader,
    sym_key: &[u8; 32],
) -> Result<AeaProbeResult, String> {
    if header.profile != PROFILE_SYMMETRIC {
        return Err(format!(
            "aea1: expected Profile 1 (SymmetricEncryption), got profile {}",
            header.profile
        ));
    }
    let prefix_len = AEA1_SALT_LEN + AEA1_HMAC_LEN + AEA1_ROOT_HDR_LEN + AEA1_HMAC_LEN;
    let salt_off = base_offset
        .checked_add(header.salt_offset as u64)
        .ok_or_else(|| "aea1: salt offset overflow".to_string())?;
    let preamble = reader.read_range(salt_off, prefix_len)?;

    let salt: [u8; 32] = preamble[0..32].try_into().unwrap();
    let root_hmac = &preamble[32..64];
    let root_enc = &preamble[64..112];
    let cluster0_hmac = &preamble[112..144];

    let main_key = derive_main_key(sym_key, &salt, header.profile_word);
    let (rh_hmac_key, rh_aes_key, rh_aes_iv) = derive_triplet(&main_key, b"AEA_RHEK");

    let mut root_auth = Vec::with_capacity(AEA1_HMAC_LEN + header.auth_data_raw.len());
    root_auth.extend_from_slice(cluster0_hmac);
    root_auth.extend_from_slice(&header.auth_data_raw);
    aea_verify_hmac(&rh_hmac_key, root_hmac, &root_auth, root_enc)?;

    let mut root_plain = [0u8; AEA1_ROOT_HDR_LEN];
    root_plain.copy_from_slice(root_enc);
    aes256_ctr_apply(&rh_aes_key, &rh_aes_iv, &mut root_plain);
    let root = parse_root_header_plain(&root_plain)?;

    // Authenticate & decrypt Cluster 0 header + Segment 0.
    let segs_per_cl = root.segments_per_cluster as usize;
    let seg_entry_len = segment_entry_len(root.checksum_algorithm)?;
    let cl_hdr_len = segs_per_cl * seg_entry_len;
    let cl_meta_len = cl_hdr_len + AEA1_HMAC_LEN + segs_per_cl * AEA1_HMAC_LEN;
    let cl0_off = salt_off
        .checked_add(prefix_len as u64)
        .ok_or_else(|| "aea1: cluster 0 offset overflow".to_string())?;
    let cl0_meta = reader.read_range(cl0_off, cl_meta_len)?;

    let cl_hdr_enc = &cl0_meta[..cl_hdr_len];
    let cl_auth = &cl0_meta[cl_hdr_len..cl_meta_len];
    let ck0 = derive_cluster_key(&main_key, 0);
    let (ch_hmac_key, ch_aes_key, ch_aes_iv) = derive_triplet(&ck0, b"AEA_CHEK");
    aea_verify_hmac(&ch_hmac_key, cluster0_hmac, cl_auth, cl_hdr_enc)?;

    let mut cl_hdr_plain = cl_hdr_enc.to_vec();
    aes256_ctr_apply(&ch_aes_key, &ch_aes_iv, &mut cl_hdr_plain);

    let seg0_raw_len = u32::from_le_bytes(cl_hdr_plain[0..4].try_into().unwrap()) as usize;
    let seg0_comp_len = u32::from_le_bytes(cl_hdr_plain[4..8].try_into().unwrap()) as usize;
    let seg0_chk = &cl_hdr_plain[8..seg_entry_len];
    let seg0_hmac = &cl0_meta[cl_hdr_len + AEA1_HMAC_LEN..cl_hdr_len + AEA1_HMAC_LEN * 2];

    if seg0_raw_len > root.segment_size as usize {
        return Err(format!(
            "aea1: cluster 0 seg 0 raw_len {seg0_raw_len} exceeds segment_size {}",
            root.segment_size
        ));
    }
    if seg0_comp_len > (root.segment_size as usize).saturating_add(65536) {
        return Err(format!(
            "aea1: cluster 0 seg 0 comp_len {seg0_comp_len} out of bounds"
        ));
    }

    let seg0_off = cl0_off
        .checked_add(cl_meta_len as u64)
        .ok_or_else(|| "aea1: segment 0 offset overflow".to_string())?;
    let mut seg0_buf = reader.read_range(seg0_off, seg0_comp_len)?;
    let (s_hmac_key, s_aes_key, s_aes_iv) = derive_segment_triplet(&ck0, 0);
    aea_verify_hmac(&s_hmac_key, seg0_hmac, b"", &seg0_buf)?;
    aes256_ctr_apply(&s_aes_key, &s_aes_iv, &mut seg0_buf);
    let seg0_raw = decompress_segment(root.compression_algorithm, &seg0_buf, seg0_raw_len)?;
    verify_segment_checksum(root.checksum_algorithm, seg0_chk, &seg0_raw)?;

    let keep = seg0_raw.len().min(4096);
    Ok(AeaProbeResult {
        header,
        root,
        segment0_prefix: seg0_raw[..keep].to_vec(),
    })
}

fn read_exact_or_err<R: Read + ?Sized>(r: &mut R, buf: &mut [u8], what: &str) -> Result<(), String> {
    r.read_exact(buf)
        .map_err(|e| format!("aea1: read {what} ({} B): {e}", buf.len()))
}

fn write_sparse_segment(
    out: &mut std::fs::File,
    data: &[u8],
    non_zero_written: &mut u64,
    sparse_skipped: &mut u64,
) -> Result<(), String> {
    for chunk in data.chunks(SPARSE_BLOCK_SIZE) {
        if chunk.iter().all(|&b| b == 0) {
            out.seek(SeekFrom::Current(chunk.len() as i64))
                .map_err(|e| format!("aea1: sparse seek failed: {e}"))?;
            *sparse_skipped += chunk.len() as u64;
        } else {
            out.write_all(chunk)
                .map_err(|e| format!("aea1: write output failed: {e}"))?;
            *non_zero_written += chunk.len() as u64;
        }
    }
    Ok(())
}

/// Streams, authenticates, decrypts, and decompresses an entire Profile 1 `AEA1`
/// archive into a sparse output file at `output_path`.
///
/// When `max_output_bytes` is `Some(cap)`, rejects any archive whose declared
/// `root.raw_size` exceeds `cap` before creating or resizing `output_path`.
pub fn extract_aea1_profile1_stream<R: Read + ?Sized>(
    stream: &mut R,
    sym_key: &[u8; 32],
    output_path: &Path,
    max_output_bytes: Option<u64>,
) -> Result<AeaExtractSummary, String> {
    extract_aea1_profile1_stream_with_observer(stream, sym_key, output_path, max_output_bytes, |_| {})
}

/// Streams, authenticates, decrypts, and decompresses an entire Profile 1 `AEA1`
/// archive into a sparse output file at `output_path`, invoking `on_plaintext`
/// with each decrypted segment slice in exact offset order `0..root.raw_size`
/// (including all-zero sparse segments) so callers can verify a manifest digest
/// over the decrypted plaintext payload without re-reading the output file.
pub fn extract_aea1_profile1_stream_with_observer<R, F>(
    stream: &mut R,
    sym_key: &[u8; 32],
    output_path: &Path,
    max_output_bytes: Option<u64>,
    on_plaintext: F,
) -> Result<AeaExtractSummary, String>
where
    R: Read + ?Sized,
    F: FnMut(&[u8]),
{
    extract_aea1_profile1_stream_with_progress(
        stream,
        sym_key,
        output_path,
        max_output_bytes,
        on_plaintext,
        |_, _| {},
    )
}

/// Streams, authenticates, decrypts, and decompresses an entire Profile 1 `AEA1`
/// archive into a sparse output file at `output_path`, invoking `on_plaintext`
/// with each decrypted segment slice and `on_progress(done_bytes, total_bytes)`
/// after each segment.
pub fn extract_aea1_profile1_stream_with_progress<R, F, P>(
    stream: &mut R,
    sym_key: &[u8; 32],
    output_path: &Path,
    max_output_bytes: Option<u64>,
    mut on_plaintext: F,
    mut on_progress: P,
) -> Result<AeaExtractSummary, String>
where
    R: Read + ?Sized,
    F: FnMut(&[u8]),
    P: FnMut(u64, u64),
{
    let mut fixed = [0u8; AEA1_FIXED_HDR_LEN];
    read_exact_or_err(stream, &mut fixed, "fixed header")?;
    if &fixed[..4] != AEA1_MAGIC {
        return Err("aea1: stream missing AEA1 magic".to_string());
    }
    let profile_word = u32::from_le_bytes(fixed[4..8].try_into().unwrap());
    let profile = profile_word & 0x00ff_ffff;
    if profile != PROFILE_SYMMETRIC {
        return Err(format!("aea1: unsupported profile {profile} (expected 1)"));
    }
    let auth_len = u32::from_le_bytes(fixed[8..12].try_into().unwrap()) as usize;
    if auth_len > MAX_AUTH_DATA_LEN {
        return Err(format!("aea1: auth_data length {auth_len} exceeds cap"));
    }
    let mut auth_data = vec![0u8; auth_len];
    read_exact_or_err(stream, &mut auth_data, "auth_data")?;

    let mut salt = [0u8; AEA1_SALT_LEN];
    let mut root_hmac = [0u8; AEA1_HMAC_LEN];
    let mut root_enc = [0u8; AEA1_ROOT_HDR_LEN];
    let mut cluster_hmac = [0u8; AEA1_HMAC_LEN];
    read_exact_or_err(stream, &mut salt, "main salt")?;
    read_exact_or_err(stream, &mut root_hmac, "root header HMAC")?;
    read_exact_or_err(stream, &mut root_enc, "root header")?;
    read_exact_or_err(stream, &mut cluster_hmac, "cluster 0 HMAC")?;

    let main_key = derive_main_key(sym_key, &salt, profile_word);
    let (rh_hmac_key, rh_aes_key, rh_aes_iv) = derive_triplet(&main_key, b"AEA_RHEK");

    let mut root_auth = Vec::with_capacity(AEA1_HMAC_LEN + auth_data.len());
    root_auth.extend_from_slice(&cluster_hmac);
    root_auth.extend_from_slice(&auth_data);
    aea_verify_hmac(&rh_hmac_key, &root_hmac, &root_auth, &root_enc)?;

    let mut root_plain = root_enc;
    aes256_ctr_apply(&rh_aes_key, &rh_aes_iv, &mut root_plain);
    let root = parse_root_header_plain(&root_plain)?;

    if let Some(cap) = max_output_bytes {
        if root.raw_size > cap {
            return Err(format!(
                "aea1: declared raw_size {} exceeds cap {cap}",
                root.raw_size
            ));
        }
    }

    static AEA_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp_seq = AEA_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let file_name = output_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("aea1: invalid output path '{}'", output_path.display()))?;
    let tmp_path = output_path.with_file_name(format!(
        ".{file_name}.aea1.tmp.{}.{tmp_seq}",
        std::process::id()
    ));

    let mut open_opts = OpenOptions::new();
    open_opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut out = open_opts
        .open(&tmp_path)
        .map_err(|e| format!("aea1: create temp {}: {e}", tmp_path.display()))?;

    let result = (|| -> Result<AeaExtractSummary, String> {
        out.set_len(root.raw_size).map_err(|e| {
            format!(
                "aea1: set_len({}) on {}: {e}",
                root.raw_size,
                output_path.display()
            )
        })?;

        let segs_per_cl = root.segments_per_cluster as usize;
        let seg_entry_len = segment_entry_len(root.checksum_algorithm)?;
        let cl_hdr_len = segs_per_cl * seg_entry_len;
        let cl_auth_len = AEA1_HMAC_LEN + segs_per_cl * AEA1_HMAC_LEN;

        let mut cl_hdr_buf = vec![0u8; cl_hdr_len];
        let mut cl_auth_buf = vec![0u8; cl_auth_len];
        let mut seg_buf = Vec::new();

        let mut total_written: u64 = 0;
        let mut non_zero_written: u64 = 0;
        let mut sparse_skipped: u64 = 0;
        let mut cluster_idx: u32 = 0;
        let mut segments_processed: u64 = 0;
        on_progress(0, root.raw_size);

        while total_written < root.raw_size {
            read_exact_or_err(stream, &mut cl_hdr_buf, "cluster header")?;
            read_exact_or_err(stream, &mut cl_auth_buf, "cluster auth HMACs")?;

            let ck = derive_cluster_key(&main_key, cluster_idx);
            let (ch_hmac_key, ch_aes_key, ch_aes_iv) = derive_triplet(&ck, b"AEA_CHEK");
            aea_verify_hmac(&ch_hmac_key, &cluster_hmac, &cl_auth_buf, &cl_hdr_buf)?;

            aes256_ctr_apply(&ch_aes_key, &ch_aes_iv, &mut cl_hdr_buf);
            let next_cluster_hmac: [u8; 32] = cl_auth_buf[0..32].try_into().unwrap();

            for seg_idx in 0..segs_per_cl {
                let e_off = seg_idx * seg_entry_len;
                let raw_len =
                    u32::from_le_bytes(cl_hdr_buf[e_off..e_off + 4].try_into().unwrap()) as usize;
                let comp_len = u32::from_le_bytes(
                    cl_hdr_buf[e_off + 4..e_off + 8].try_into().unwrap(),
                ) as usize;
                let seg_chk = &cl_hdr_buf[e_off + 8..e_off + seg_entry_len];

                if raw_len == 0 {
                    if comp_len == 0 {
                        continue;
                    }
                    return Err(format!(
                        "aea1: cluster {cluster_idx} seg {seg_idx} has raw_len 0 with comp_len {comp_len}"
                    ));
                }
                if raw_len > root.segment_size as usize {
                    return Err(format!(
                        "aea1: cluster {cluster_idx} seg {seg_idx} raw_len {raw_len} exceeds segment_size {}",
                        root.segment_size
                    ));
                }
                if comp_len > (root.segment_size as usize).saturating_add(65536) {
                    return Err(format!(
                        "aea1: cluster {cluster_idx} seg {seg_idx} comp_len {comp_len} out of bounds"
                    ));
                }
                let next_total = total_written
                    .checked_add(raw_len as u64)
                    .ok_or_else(|| "aea1: total extracted byte count overflow".to_string())?;
                if next_total > root.raw_size {
                    return Err(format!(
                        "aea1: cluster {cluster_idx} seg {seg_idx} exceeds declared raw_size {}",
                        root.raw_size
                    ));
                }

                let seg_hmac_off = AEA1_HMAC_LEN + seg_idx * AEA1_HMAC_LEN;
                let seg_hmac = &cl_auth_buf[seg_hmac_off..seg_hmac_off + AEA1_HMAC_LEN];

                seg_buf.resize(comp_len, 0);
                read_exact_or_err(stream, &mut seg_buf, "segment payload")?;

                let (s_hmac_key, s_aes_key, s_aes_iv) = derive_segment_triplet(&ck, seg_idx as u32);
                aea_verify_hmac(&s_hmac_key, seg_hmac, b"", &seg_buf)?;
                aes256_ctr_apply(&s_aes_key, &s_aes_iv, &mut seg_buf);

                let raw_seg = decompress_segment(root.compression_algorithm, &seg_buf, raw_len)?;
                verify_segment_checksum(root.checksum_algorithm, seg_chk, &raw_seg)?;

                on_plaintext(&raw_seg);
                write_sparse_segment(
                    &mut out,
                    &raw_seg,
                    &mut non_zero_written,
                    &mut sparse_skipped,
                )?;
                total_written = next_total;
                segments_processed += 1;
                on_progress(total_written, root.raw_size);
            }

            cluster_hmac = next_cluster_hmac;
            cluster_idx = cluster_idx
                .checked_add(1)
                .ok_or_else(|| "aea1: cluster index overflow".to_string())?;
        }

        if total_written != root.raw_size {
            return Err(format!(
                "aea1: extracted {total_written} bytes, expected {}",
                root.raw_size
            ));
        }
        out.flush()
            .map_err(|e| format!("aea1: flush {}: {e}", output_path.display()))?;

        Ok(AeaExtractSummary {
            raw_bytes: root.raw_size,
            written_non_zero_bytes: non_zero_written,
            sparse_zero_bytes: sparse_skipped,
            clusters_processed: cluster_idx,
            segments_processed,
        })
    })();

    drop(out);
    match result {
        Ok(summary) => {
            if let Err(e) = std::fs::rename(&tmp_path, output_path) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(format!(
                    "aea1: rename {} -> {}: {e}",
                    tmp_path.display(),
                    output_path.display()
                ));
            }
            Ok(summary)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            Err(e)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Cursor;

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn hmac_and_hkdf_match_rfc5869_case1() {
        let ikm = [0x0bu8; 22];
        let salt = hex_to_bytes("000102030405060708090a0b0c");
        let info = hex_to_bytes("f0f1f2f3f4f5f6f7f8f9");
        let prk = hkdf_extract(&salt, &ikm);
        assert_eq!(
            prk.as_slice(),
            hex_to_bytes("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        );
        let okm = hkdf_expand(&prk, &info, 42);
        assert_eq!(
            okm,
            hex_to_bytes(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
            )
        );
    }

    #[test]
    fn p256_public_key_and_ecdh_match_rfc9180_appendix_a3_1() {
        // RFC 9180 Appendix A.3.1: DHKEM(P-256, HKDF-SHA256) Base Mode official test vector.
        let sk_e: [u8; 32] =
            hex_to_bytes("4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb")
                .try_into()
                .unwrap();
        let pk_e_expected = hex_to_bytes(
            "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
        );
        let sk_r: [u8; 32] =
            hex_to_bytes("f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29a4b8ffd05")
                .try_into()
                .unwrap();
        let pk_r_expected = hex_to_bytes(
            "04bc09ebbb2764c76574080fe51a171387194aa7d25a58e60b228259a20c4fbd049b075bc7a379cdbcf05da3cf8af4ea1fd0f3316a2158fdf4d29fb57407986bf9",
        );
        assert_eq!(p256_public_key(&sk_e).unwrap().as_slice(), pk_e_expected);
        assert_eq!(p256_public_key(&sk_r).unwrap().as_slice(), pk_r_expected);

        let dh1 = p256_ecdh(&sk_e, &pk_r_expected).unwrap();
        let dh2 = p256_ecdh(&sk_r, &pk_e_expected).unwrap();
        assert_eq!(dh1, dh2);
    }

    #[test]
    fn hpke_p256_aes256gcm_roundtrip_and_aea1_stream_extract() {
        // Build a valid synthetic Profile 1 AEA1 stream with 2 segments (one data, one all-zero)
        // and verify end-to-end HMAC, AES-256-CTR, SHA-256, and sparse extraction.
        let sym_key = [0x42u8; 32];
        let salt = [0x11u8; 32];
        let profile_word: u32 = PROFILE_SYMMETRIC;
        let auth_data = b"\x0c\x00\x00\x00test\x00val";

        let seg0 = vec![0xabu8; 4096];
        let seg1 = vec![0x00u8; 4096];
        let raw_size = (seg0.len() + seg1.len()) as u64;

        let main_key = derive_main_key(&sym_key, &salt, profile_word);
        let ck0 = derive_cluster_key(&main_key, 0);

        let mut cl_hdr_plain = vec![0u8; 2 * AEA1_SEG_ENTRY_LEN];
        let mut seg_hmacs = Vec::new();
        let mut seg_ciphertexts = Vec::new();
        for (idx, seg) in [&seg0, &seg1].iter().enumerate() {
            let off = idx * AEA1_SEG_ENTRY_LEN;
            cl_hdr_plain[off..off + 4].copy_from_slice(&(seg.len() as u32).to_le_bytes());
            cl_hdr_plain[off + 4..off + 8].copy_from_slice(&(seg.len() as u32).to_le_bytes());
            cl_hdr_plain[off + 8..off + 40].copy_from_slice(&Sha256::digest(seg));

            let (s_hmac_k, s_aes_k, s_aes_iv) = derive_segment_triplet(&ck0, idx as u32);
            let mut ct = (*seg).clone();
            aes256_ctr_apply(&s_aes_k, &s_aes_iv, &mut ct);
            let mac = hmac_sha256_parts(&s_hmac_k, &[b"", &ct, &0u64.to_le_bytes()]);
            seg_hmacs.extend_from_slice(&mac);
            seg_ciphertexts.extend_from_slice(&ct);
        }

        let (ch_hmac_k, ch_aes_k, ch_aes_iv) = derive_triplet(&ck0, b"AEA_CHEK");
        let mut cl_hdr_enc = cl_hdr_plain;
        aes256_ctr_apply(&ch_aes_k, &ch_aes_iv, &mut cl_hdr_enc);
        let mut cl_auth = vec![0u8; 32]; // next_cluster_hmac = zeros for final cluster
        cl_auth.extend_from_slice(&seg_hmacs);
        let cl0_hmac = hmac_sha256_parts(
            &ch_hmac_k,
            &[&cl_auth, &cl_hdr_enc, &(cl_auth.len() as u64).to_le_bytes()],
        );

        let mut root_plain = [0u8; AEA1_ROOT_HDR_LEN];
        root_plain[0..8].copy_from_slice(&raw_size.to_le_bytes());
        root_plain[16..20].copy_from_slice(&4096u32.to_le_bytes());
        root_plain[20..24].copy_from_slice(&2u32.to_le_bytes());
        root_plain[24] = b'-';
        root_plain[25] = 2;
        let (rh_hmac_k, rh_aes_k, rh_aes_iv) = derive_triplet(&main_key, b"AEA_RHEK");
        let mut root_enc = root_plain;
        aes256_ctr_apply(&rh_aes_k, &rh_aes_iv, &mut root_enc);
        let mut root_auth = Vec::new();
        root_auth.extend_from_slice(&cl0_hmac);
        root_auth.extend_from_slice(auth_data);
        let root_hmac = hmac_sha256_parts(
            &rh_hmac_k,
            &[&root_auth, &root_enc, &(root_auth.len() as u64).to_le_bytes()],
        );

        let mut aea = Vec::new();
        aea.extend_from_slice(AEA1_MAGIC);
        aea.extend_from_slice(&profile_word.to_le_bytes());
        aea.extend_from_slice(&(auth_data.len() as u32).to_le_bytes());
        aea.extend_from_slice(auth_data);
        aea.extend_from_slice(&salt);
        aea.extend_from_slice(&root_hmac);
        aea.extend_from_slice(&root_enc);
        aea.extend_from_slice(&cl0_hmac);
        aea.extend_from_slice(&cl_hdr_enc);
        aea.extend_from_slice(&cl_auth);
        aea.extend_from_slice(&seg_ciphertexts);

        let out_path = std::env::temp_dir().join(format!(
            "kido_aea1_unit_{}.raw",
            std::process::id()
        ));
        let mut cursor = Cursor::new(aea);
        let summary =
            extract_aea1_profile1_stream(&mut cursor, &sym_key, &out_path, None).unwrap();
        assert_eq!(summary.raw_bytes, 8192);
        assert_eq!(summary.written_non_zero_bytes, 4096);
        assert_eq!(summary.sparse_zero_bytes, 4096);
        assert_eq!(summary.clusters_processed, 1);
        assert_eq!(summary.segments_processed, 2);

        let written = std::fs::read(&out_path).unwrap();
        let _ = std::fs::remove_file(&out_path);
        assert_eq!(&written[..4096], seg0.as_slice());
        assert_eq!(&written[4096..], seg1.as_slice());
    }

    #[test]
    fn aea1_multi_cluster_chained_hmac_and_lzfse_stream_extract() {
        // Exercises 2 chained clusters (next_cluster_hmac verification) and LZFSE bvx- decompression.
        let sym_key = [0x99u8; 32];
        let salt = [0x33u8; 32];
        let profile_word: u32 = PROFILE_SYMMETRIC;
        let main_key = derive_main_key(&sym_key, &salt, profile_word);

        let seg_c0 = vec![0x55u8; 4096];
        let seg_c1 = vec![0x77u8; 4096];
        let lzfse_wrap = |raw: &[u8]| -> Vec<u8> {
            let mut v = Vec::with_capacity(raw.len() + 12);
            v.extend_from_slice(b"bvx-");
            v.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            v.extend_from_slice(raw);
            v.extend_from_slice(b"bvx$");
            v
        };

        let encode_cluster = |cluster_idx: u32, raw: &[u8], next_hmac: [u8; 32]| -> ([u8; 32], Vec<u8>) {
            let ck = derive_cluster_key(&main_key, cluster_idx);
            let comp = lzfse_wrap(raw);
            let mut hdr_plain = vec![0u8; AEA1_SEG_ENTRY_LEN];
            hdr_plain[0..4].copy_from_slice(&(raw.len() as u32).to_le_bytes());
            hdr_plain[4..8].copy_from_slice(&(comp.len() as u32).to_le_bytes());
            hdr_plain[8..40].copy_from_slice(&Sha256::digest(raw));

            let (shk, sak, saiv) = derive_segment_triplet(&ck, 0);
            let mut ct = comp;
            aes256_ctr_apply(&sak, &saiv, &mut ct);
            let seg_mac = hmac_sha256_parts(&shk, &[b"", &ct, &0u64.to_le_bytes()]);

            let (chk, cak, caiv) = derive_triplet(&ck, b"AEA_CHEK");
            let mut hdr_enc = hdr_plain;
            aes256_ctr_apply(&cak, &caiv, &mut hdr_enc);
            let mut cl_auth = Vec::with_capacity(64);
            cl_auth.extend_from_slice(&next_hmac);
            cl_auth.extend_from_slice(&seg_mac);
            let cl_mac = hmac_sha256_parts(
                &chk,
                &[&cl_auth, &hdr_enc, &(cl_auth.len() as u64).to_le_bytes()],
            );

            let mut body = Vec::new();
            body.extend_from_slice(&hdr_enc);
            body.extend_from_slice(&cl_auth);
            body.extend_from_slice(&ct);
            (cl_mac, body)
        };

        let (cl1_hmac, cl1_body) = encode_cluster(1, &seg_c1, [0u8; 32]);
        let (cl0_hmac, cl0_body) = encode_cluster(0, &seg_c0, cl1_hmac);

        let mut root_plain = [0u8; AEA1_ROOT_HDR_LEN];
        root_plain[0..8].copy_from_slice(&8192u64.to_le_bytes());
        root_plain[16..20].copy_from_slice(&4096u32.to_le_bytes());
        root_plain[20..24].copy_from_slice(&1u32.to_le_bytes());
        root_plain[24] = b'e'; // LZFSE
        root_plain[25] = 2;    // SHA-256
        let (rhk, rak, raiv) = derive_triplet(&main_key, b"AEA_RHEK");
        let mut root_enc = root_plain;
        aes256_ctr_apply(&rak, &raiv, &mut root_enc);
        let root_hmac = hmac_sha256_parts(
            &rhk,
            &[&cl0_hmac, &root_enc, &(cl0_hmac.len() as u64).to_le_bytes()],
        );

        let mut aea = Vec::new();
        aea.extend_from_slice(AEA1_MAGIC);
        aea.extend_from_slice(&profile_word.to_le_bytes());
        aea.extend_from_slice(&0u32.to_le_bytes());
        aea.extend_from_slice(&salt);
        aea.extend_from_slice(&root_hmac);
        aea.extend_from_slice(&root_enc);
        aea.extend_from_slice(&cl0_hmac);
        aea.extend_from_slice(&cl0_body);
        aea.extend_from_slice(&cl1_body);

        let out_path = std::env::temp_dir().join(format!(
            "kido_aea1_multicluster_{}.raw",
            std::process::id()
        ));
        let mut cursor = Cursor::new(aea);
        let summary =
            extract_aea1_profile1_stream(&mut cursor, &sym_key, &out_path, None).unwrap();
        assert_eq!(summary.raw_bytes, 8192);
        assert_eq!(summary.clusters_processed, 2);
        assert_eq!(summary.segments_processed, 2);
        let written = std::fs::read(&out_path).unwrap();
        let _ = std::fs::remove_file(&out_path);
        assert_eq!(&written[..4096], seg_c0.as_slice());
        assert_eq!(&written[4096..], seg_c1.as_slice());
    }

    #[test]
    fn apple_fcs_key_url_enforces_https_and_apple_host_allowlist() {
        assert!(validate_apple_fcs_key_url(
            "https://updates.cdn-apple.com/2025/fcs/key.pem"
        )
        .is_ok());
        assert!(validate_apple_fcs_key_url(
            "https://SWCDN.APPLE.COM:443/keys/public.pem"
        )
        .is_ok());

        for bad in [
            "http://updates.cdn-apple.com/key.pem",
            "https://127.0.0.1/key.pem",
            "https://169.254.169.254/latest/meta-data/",
            "https://localhost/key.pem",
            "https://[::1]/key.pem",
            "https://evil-apple.com/key.pem",
            "https://apple.com.evil.example/key.pem",
            "https://user@updates.cdn-apple.com/key.pem",
            "https://updates.cdn-apple.com:8443/key.pem",
            "https://updates.cdn-apple.com\\evil.example/key.pem",
            "https://.apple.com/key.pem",
        ] {
            assert!(
                validate_apple_fcs_key_url(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn decompress_segment_rejects_nonempty_payload_with_zero_raw_len() {
        assert!(decompress_segment(b'e', b"abc", 0).is_err());
        assert_eq!(decompress_segment(b'e', b"", 0).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn aea1_probe_rejects_oversized_segment0_and_extract_cleans_up_on_overflow() {
        use crate::ipsw::range_io::RangeStats;

        struct MemReader(Vec<u8>);
        impl RangeReader for MemReader {
            fn len(&self) -> u64 {
                self.0.len() as u64
            }
            fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>, String> {
                let s = usize::try_from(offset).map_err(|_| "offset overflow".to_string())?;
                let e = s
                    .checked_add(len)
                    .ok_or_else(|| "range overflow".to_string())?;
                if e > self.0.len() {
                    return Err("out of bounds".to_string());
                }
                Ok(self.0[s..e].to_vec())
            }
            fn open_stream(&self, offset: u64, len: u64) -> Result<Box<dyn Read>, String> {
                let s = offset as usize;
                let e = (offset + len) as usize;
                Ok(Box::new(Cursor::new(self.0[s..e].to_vec())))
            }
            fn stats(&self) -> RangeStats {
                RangeStats::default()
            }
        }

        let build_aea = |declared_raw_size: u64, seg0_raw_len: u32, seg0_comp_len: u32, seg_data: &[u8]| -> (Vec<u8>, [u8; 32]) {
            let sym_key = [0x24u8; 32];
            let salt = [0x12u8; 32];
            let profile_word = PROFILE_SYMMETRIC;
            let main_key = derive_main_key(&sym_key, &salt, profile_word);
            let ck0 = derive_cluster_key(&main_key, 0);

            let mut cl_hdr_plain = vec![0u8; AEA1_SEG_ENTRY_LEN];
            cl_hdr_plain[0..4].copy_from_slice(&seg0_raw_len.to_le_bytes());
            cl_hdr_plain[4..8].copy_from_slice(&seg0_comp_len.to_le_bytes());
            cl_hdr_plain[8..40].copy_from_slice(&Sha256::digest(seg_data));

            let (shk, sak, saiv) = derive_segment_triplet(&ck0, 0);
            let mut ct = seg_data.to_vec();
            aes256_ctr_apply(&sak, &saiv, &mut ct);
            let seg_mac = hmac_sha256_parts(&shk, &[b"", &ct, &0u64.to_le_bytes()]);

            let (chk, cak, caiv) = derive_triplet(&ck0, b"AEA_CHEK");
            let mut cl_hdr_enc = cl_hdr_plain;
            aes256_ctr_apply(&cak, &caiv, &mut cl_hdr_enc);
            let mut cl_auth = vec![0u8; 32];
            cl_auth.extend_from_slice(&seg_mac);
            let cl0_hmac = hmac_sha256_parts(
                &chk,
                &[&cl_auth, &cl_hdr_enc, &(cl_auth.len() as u64).to_le_bytes()],
            );

            let mut root_plain = [0u8; AEA1_ROOT_HDR_LEN];
            root_plain[0..8].copy_from_slice(&declared_raw_size.to_le_bytes());
            root_plain[16..20].copy_from_slice(&4096u32.to_le_bytes());
            root_plain[20..24].copy_from_slice(&1u32.to_le_bytes());
            root_plain[24] = b'-';
            root_plain[25] = 2;
            let (rhk, rak, raiv) = derive_triplet(&main_key, b"AEA_RHEK");
            let mut root_enc = root_plain;
            aes256_ctr_apply(&rak, &raiv, &mut root_enc);
            let root_hmac = hmac_sha256_parts(
                &rhk,
                &[&cl0_hmac, &root_enc, &(cl0_hmac.len() as u64).to_le_bytes()],
            );

            let mut aea = Vec::new();
            aea.extend_from_slice(AEA1_MAGIC);
            aea.extend_from_slice(&profile_word.to_le_bytes());
            aea.extend_from_slice(&0u32.to_le_bytes());
            aea.extend_from_slice(&salt);
            aea.extend_from_slice(&root_hmac);
            aea.extend_from_slice(&root_enc);
            aea.extend_from_slice(&cl0_hmac);
            aea.extend_from_slice(&cl_hdr_enc);
            aea.extend_from_slice(&cl_auth);
            aea.extend_from_slice(&ct);
            (aea, sym_key)
        };

        // Probe must reject oversized seg0_comp_len before reading segment payload.
        let (bad_probe_aea, key) = build_aea(4096, 4096, 512 * 1024, b"");
        let hdr = AeaHeader::parse(&bad_probe_aea).unwrap();
        let reader = MemReader(bad_probe_aea);
        let probe_err = probe_aea1_profile1(&reader, 0, hdr, &key).unwrap_err();
        assert!(
            probe_err.contains("comp_len"),
            "unexpected probe error: {probe_err}"
        );

        // Stream extract must reject segment exceeding declared raw_size and remove partial output.
        let (oversized_aea, key2) = build_aea(1024, 4096, 4096, &[0x33u8; 4096]);
        let out_path = std::env::temp_dir().join(format!(
            "kido_aea1_cleanup_{}.raw",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&out_path);
        let mut cursor = Cursor::new(oversized_aea);
        let err = extract_aea1_profile1_stream(&mut cursor, &key2, &out_path, None).unwrap_err();
        assert!(
            err.contains("exceeds declared raw_size"),
            "unexpected extract error: {err}"
        );
        assert!(
            !out_path.exists(),
            "partial output file must be removed on extraction error"
        );

        // Stream extract must enforce max_output_bytes before creating or resizing output file.
        let (capped_aea, key3) = build_aea(8192, 4096, 4096, &[0x44u8; 4096]);
        let capped_out = std::env::temp_dir().join(format!(
            "kido_aea1_cap_{}.raw",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&capped_out);
        let mut cursor3 = Cursor::new(capped_aea);
        let cap_err =
            extract_aea1_profile1_stream(&mut cursor3, &key3, &capped_out, Some(4096)).unwrap_err();
        assert!(
            cap_err.contains("exceeds cap"),
            "unexpected cap error: {cap_err}"
        );
        assert!(
            !capped_out.exists(),
            "output file must not be created when raw_size exceeds max_output_bytes"
        );

        // AeaHeader::read_from_range must bound header+auth_data to ZIP member length.
        let mut crafted = Vec::new();
        crafted.extend_from_slice(AEA1_MAGIC);
        crafted.extend_from_slice(&PROFILE_SYMMETRIC.to_le_bytes());
        crafted.extend_from_slice(&128u32.to_le_bytes());
        crafted.extend_from_slice(&[0u8; 256]);
        let crafted_reader = MemReader(crafted);
        let hdr_err = AeaHeader::read_from_range(&crafted_reader, 0, 32).unwrap_err();
        assert!(
            hdr_err.contains("exceeds member length"),
            "unexpected member-bound error: {hdr_err}"
        );
    }

    /// Builds a valid Profile 1 AEA1 archive over `plain` for unit tests, splitting into
    /// `segment_size` slices with optional LZFSE `bvx-` wrapping and configurable checksum alg.
    pub(crate) fn build_test_aea1_profile1(
        plain: &[u8],
        sym_key: &[u8; 32],
        segment_size: usize,
        compression_alg: u8,
        checksum_alg: u8,
    ) -> Vec<u8> {
        let salt = [0x27u8; 32];
        let profile_word = PROFILE_SYMMETRIC;
        let main_key = derive_main_key(sym_key, &salt, profile_word);
        let ck0 = derive_cluster_key(&main_key, 0);

        let segs: Vec<&[u8]> = if plain.is_empty() {
            Vec::new()
        } else {
            plain.chunks(segment_size).collect()
        };
        let seg_count = segs.len().max(1);
        let entry_len = segment_entry_len(checksum_alg).unwrap();

        let mut cl_hdr_plain = vec![0u8; seg_count * entry_len];
        let mut seg_hmacs = Vec::new();
        let mut seg_ciphertexts = Vec::new();

        for (idx, seg) in segs.iter().enumerate() {
            let comp = if compression_alg == b'e' {
                let mut v = Vec::with_capacity(seg.len() + 12);
                v.extend_from_slice(b"bvx-");
                v.extend_from_slice(&(seg.len() as u32).to_le_bytes());
                v.extend_from_slice(seg);
                v.extend_from_slice(b"bvx$");
                v
            } else {
                (*seg).to_vec()
            };
            let off = idx * entry_len;
            cl_hdr_plain[off..off + 4].copy_from_slice(&(seg.len() as u32).to_le_bytes());
            cl_hdr_plain[off + 4..off + 8].copy_from_slice(&(comp.len() as u32).to_le_bytes());
            if checksum_alg == 2 {
                cl_hdr_plain[off + 8..off + 40].copy_from_slice(&Sha256::digest(seg));
            }
            let (shk, sak, saiv) = derive_segment_triplet(&ck0, idx as u32);
            let mut ct = comp;
            aes256_ctr_apply(&sak, &saiv, &mut ct);
            let mac = hmac_sha256_parts(&shk, &[b"", &ct, &0u64.to_le_bytes()]);
            seg_hmacs.extend_from_slice(&mac);
            seg_ciphertexts.extend_from_slice(&ct);
        }
        if segs.is_empty() {
            seg_hmacs.extend_from_slice(&[0u8; AEA1_HMAC_LEN]);
        }

        let (chk, cak, caiv) = derive_triplet(&ck0, b"AEA_CHEK");
        let mut cl_hdr_enc = cl_hdr_plain;
        aes256_ctr_apply(&cak, &caiv, &mut cl_hdr_enc);
        let mut cl_auth = vec![0u8; AEA1_HMAC_LEN];
        cl_auth.extend_from_slice(&seg_hmacs);
        let cl0_hmac = hmac_sha256_parts(
            &chk,
            &[&cl_auth, &cl_hdr_enc, &(cl_auth.len() as u64).to_le_bytes()],
        );

        let mut root_plain = [0u8; AEA1_ROOT_HDR_LEN];
        root_plain[0..8].copy_from_slice(&(plain.len() as u64).to_le_bytes());
        root_plain[16..20].copy_from_slice(&(segment_size as u32).to_le_bytes());
        root_plain[20..24].copy_from_slice(&(seg_count as u32).to_le_bytes());
        root_plain[24] = compression_alg;
        root_plain[25] = checksum_alg;
        let (rhk, rak, raiv) = derive_triplet(&main_key, b"AEA_RHEK");
        let mut root_enc = root_plain;
        aes256_ctr_apply(&rak, &raiv, &mut root_enc);
        let root_hmac = hmac_sha256_parts(
            &rhk,
            &[&cl0_hmac, &root_enc, &(cl0_hmac.len() as u64).to_le_bytes()],
        );

        let mut aea = Vec::new();
        aea.extend_from_slice(AEA1_MAGIC);
        aea.extend_from_slice(&profile_word.to_le_bytes());
        aea.extend_from_slice(&0u32.to_le_bytes());
        aea.extend_from_slice(&salt);
        aea.extend_from_slice(&root_hmac);
        aea.extend_from_slice(&root_enc);
        aea.extend_from_slice(&cl0_hmac);
        aea.extend_from_slice(&cl_hdr_enc);
        aea.extend_from_slice(&cl_auth);
        aea.extend_from_slice(&seg_ciphertexts);
        aea
    }

    #[test]
    fn aea1_observer_streams_all_plaintext_including_sparse_zeros_and_checksum0_stride() {
        let mut plain = vec![0u8; 12 * 1024];
        plain[0..4096].fill(0x5a);
        // Middle 4 KiB segment is all zeros (sparse skip on disk, still observed in digest).
        plain[8192..12288].fill(0xc3);

        let key = [0x6du8; 32];
        for chk_alg in [2u8, 0u8] {
            let aea = build_test_aea1_profile1(&plain, &key, 4096, b'e', chk_alg);
            let out_path = std::env::temp_dir().join(format!(
                "kido_aea1_obs_{chk_alg}_{}.raw",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&out_path);
            let mut cursor = Cursor::new(aea);
            let mut observed = Vec::new();
            let sum = extract_aea1_profile1_stream_with_observer(
                &mut cursor,
                &key,
                &out_path,
                Some(16 * 1024),
                |seg| observed.extend_from_slice(seg),
            )
            .unwrap();
            assert_eq!(sum.raw_bytes, plain.len() as u64);
            assert_eq!(sum.written_non_zero_bytes, 8192);
            assert_eq!(sum.sparse_zero_bytes, 4096);
            assert_eq!(observed, plain);
            assert_eq!(std::fs::read(&out_path).unwrap(), plain);
            let _ = std::fs::remove_file(&out_path);
        }

        // Unsupported checksum algorithm must fail closed during root header parse.
        let mut bad_root = [0u8; AEA1_ROOT_HDR_LEN];
        bad_root[16..20].copy_from_slice(&4096u32.to_le_bytes());
        bad_root[20..24].copy_from_slice(&1u32.to_le_bytes());
        bad_root[24] = b'-';
        bad_root[25] = 9;
        assert!(parse_root_header_plain(&bad_root).is_err());
    }
}
