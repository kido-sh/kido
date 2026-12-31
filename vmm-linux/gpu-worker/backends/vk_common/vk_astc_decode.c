/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Zero-dependency pure-C99 Khronos Data Format Specification v1.3
 * ASTC 2D LDR/sRGB block texture decoder (all 14 standard footprints),
 * fast RGBA8-to-BC7 transcoder, and compact compressed shadow buffer.
 */
#include "vk_astc_decode.h"

#include <stdlib.h>
#include <string.h>

/* --- Format Metadata Helpers --- */

bool kido_astc_block_dims(uint32_t mtl_format, uint32_t *out_bw, uint32_t *out_bh) {
  uint32_t bw = 0u;
  uint32_t bh = 0u;
  switch (mtl_format) {
  case KIDO_MTL_FMT_ASTC_4x4_SRGB:
  case KIDO_MTL_FMT_ASTC_4x4_LDR:
    bw = 4u; bh = 4u; break;
  case KIDO_MTL_FMT_ASTC_5x4_SRGB:
  case KIDO_MTL_FMT_ASTC_5x4_LDR:
    bw = 5u; bh = 4u; break;
  case KIDO_MTL_FMT_ASTC_5x5_SRGB:
  case KIDO_MTL_FMT_ASTC_5x5_LDR:
    bw = 5u; bh = 5u; break;
  case KIDO_MTL_FMT_ASTC_6x5_SRGB:
  case KIDO_MTL_FMT_ASTC_6x5_LDR:
    bw = 6u; bh = 5u; break;
  case KIDO_MTL_FMT_ASTC_6x6_SRGB:
  case KIDO_MTL_FMT_ASTC_6x6_LDR:
    bw = 6u; bh = 6u; break;
  case KIDO_MTL_FMT_ASTC_8x5_SRGB:
  case KIDO_MTL_FMT_ASTC_8x5_LDR:
    bw = 8u; bh = 5u; break;
  case KIDO_MTL_FMT_ASTC_8x6_SRGB:
  case KIDO_MTL_FMT_ASTC_8x6_LDR:
    bw = 8u; bh = 6u; break;
  case KIDO_MTL_FMT_ASTC_8x8_SRGB:
  case KIDO_MTL_FMT_ASTC_8x8_LDR:
    bw = 8u; bh = 8u; break;
  case KIDO_MTL_FMT_ASTC_10x5_SRGB:
  case KIDO_MTL_FMT_ASTC_10x5_LDR:
    bw = 10u; bh = 5u; break;
  case KIDO_MTL_FMT_ASTC_10x6_SRGB:
  case KIDO_MTL_FMT_ASTC_10x6_LDR:
    bw = 10u; bh = 6u; break;
  case KIDO_MTL_FMT_ASTC_10x8_SRGB:
  case KIDO_MTL_FMT_ASTC_10x8_LDR:
    bw = 10u; bh = 8u; break;
  case KIDO_MTL_FMT_ASTC_10x10_SRGB:
  case KIDO_MTL_FMT_ASTC_10x10_LDR:
    bw = 10u; bh = 10u; break;
  case KIDO_MTL_FMT_ASTC_12x10_SRGB:
  case KIDO_MTL_FMT_ASTC_12x10_LDR:
    bw = 12u; bh = 10u; break;
  case KIDO_MTL_FMT_ASTC_12x12_SRGB:
  case KIDO_MTL_FMT_ASTC_12x12_LDR:
    bw = 12u; bh = 12u; break;
  default:
    return false;
  }
  if (out_bw) *out_bw = bw;
  if (out_bh) *out_bh = bh;
  return true;
}

bool kido_astc_is_srgb(uint32_t mtl_format) {
  switch (mtl_format) {
  case KIDO_MTL_FMT_ASTC_4x4_SRGB:
  case KIDO_MTL_FMT_ASTC_5x4_SRGB:
  case KIDO_MTL_FMT_ASTC_5x5_SRGB:
  case KIDO_MTL_FMT_ASTC_6x5_SRGB:
  case KIDO_MTL_FMT_ASTC_6x6_SRGB:
  case KIDO_MTL_FMT_ASTC_8x5_SRGB:
  case KIDO_MTL_FMT_ASTC_8x6_SRGB:
  case KIDO_MTL_FMT_ASTC_8x8_SRGB:
  case KIDO_MTL_FMT_ASTC_10x5_SRGB:
  case KIDO_MTL_FMT_ASTC_10x6_SRGB:
  case KIDO_MTL_FMT_ASTC_10x8_SRGB:
  case KIDO_MTL_FMT_ASTC_10x10_SRGB:
  case KIDO_MTL_FMT_ASTC_12x10_SRGB:
  case KIDO_MTL_FMT_ASTC_12x12_SRGB:
    return true;
  default:
    return false;
  }
}

bool kido_astc_is_format(uint32_t mtl_format) {
  return kido_astc_block_dims(mtl_format, NULL, NULL);
}

uint32_t kido_astc_decoded_mtl_format(uint32_t astc_mtl_format) {
  if (!kido_astc_is_format(astc_mtl_format)) return 0u;
  return kido_astc_is_srgb(astc_mtl_format) ? KIDO_MTL_FMT_RGBA8_SRGB : KIDO_MTL_FMT_RGBA8_UNORM;
}

uint32_t kido_astc_bc7_mtl_format(uint32_t astc_mtl_format) {
  if (!kido_astc_is_format(astc_mtl_format)) return 0u;
  return kido_astc_is_srgb(astc_mtl_format) ? KIDO_MTL_FMT_BC7_RGBA_SRGB
                                            : KIDO_MTL_FMT_BC7_RGBA_UNORM;
}

bool kido_astc_formats_view_compatible(uint32_t fmt_a, uint32_t fmt_b) {
  uint32_t bwa = 0u, bha = 0u, bwb = 0u, bhb = 0u;
  if (!kido_astc_block_dims(fmt_a, &bwa, &bha) || !kido_astc_block_dims(fmt_b, &bwb, &bhb)) {
    return false;
  }
  return bwa == bwb && bha == bhb;
}

/* --- Low-Level 128-bit Little-Endian Bit Helpers --- */

typedef struct {
  uint64_t lo;
  uint64_t hi;
} astc_bits128_t;

static inline uint64_t astc_le64(const uint8_t *p) {
  return ((uint64_t)p[0]) | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
         ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
         ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static inline void astc_store_le64(uint8_t *p, uint64_t v) {
  p[0] = (uint8_t)(v & 0xFFu);
  p[1] = (uint8_t)((v >> 8) & 0xFFu);
  p[2] = (uint8_t)((v >> 16) & 0xFFu);
  p[3] = (uint8_t)((v >> 24) & 0xFFu);
  p[4] = (uint8_t)((v >> 32) & 0xFFu);
  p[5] = (uint8_t)((v >> 40) & 0xFFu);
  p[6] = (uint8_t)((v >> 48) & 0xFFu);
  p[7] = (uint8_t)((v >> 56) & 0xFFu);
}

static inline astc_bits128_t astc_bits128_load(const uint8_t blk[16]) {
  astc_bits128_t b;
  b.lo = astc_le64(blk);
  b.hi = astc_le64(blk + 8);
  return b;
}

static inline uint32_t astc_get_bits(astc_bits128_t b, uint32_t pos, uint32_t count) {
  if (count == 0u || pos >= 128u) return 0u;
  if (count > 128u - pos) count = 128u - pos;
  uint64_t mask = (count >= 64u) ? ~0ULL : ((1ULL << count) - 1ULL);
  if (pos + count <= 64u) {
    return (uint32_t)((b.lo >> pos) & mask);
  }
  if (pos >= 64u) {
    return (uint32_t)((b.hi >> (pos - 64u)) & mask);
  }
  uint32_t lo_bits = 64u - pos;
  uint64_t v = (b.lo >> pos) | (b.hi << lo_bits);
  return (uint32_t)(v & mask);
}

static inline astc_bits128_t astc_mask_bits128(astc_bits128_t b, uint32_t keep_bits) {
  if (keep_bits == 0u) {
    b.lo = 0ULL;
    b.hi = 0ULL;
  } else if (keep_bits < 64u) {
    b.lo &= (1ULL << keep_bits) - 1ULL;
    b.hi = 0ULL;
  } else if (keep_bits == 64u) {
    b.hi = 0ULL;
  } else if (keep_bits < 128u) {
    b.hi &= (1ULL << (keep_bits - 64u)) - 1ULL;
  }
  return b;
}

static inline uint8_t astc_rev8(uint8_t x) {
  x = (uint8_t)(((x & 0xF0u) >> 4) | ((x & 0x0Fu) << 4));
  x = (uint8_t)(((x & 0xCCu) >> 2) | ((x & 0x33u) << 2));
  x = (uint8_t)(((x & 0xAAu) >> 1) | ((x & 0x55u) << 1));
  return x;
}

/* Reverse all 128 bits of block so weight bit n (= block bit 127-n) sits at bit n. */
static inline astc_bits128_t astc_load_reversed128(const uint8_t blk[16]) {
  astc_bits128_t w;
  w.lo = ((uint64_t)astc_rev8(blk[15])) | ((uint64_t)astc_rev8(blk[14]) << 8) |
         ((uint64_t)astc_rev8(blk[13]) << 16) | ((uint64_t)astc_rev8(blk[12]) << 24) |
         ((uint64_t)astc_rev8(blk[11]) << 32) | ((uint64_t)astc_rev8(blk[10]) << 40) |
         ((uint64_t)astc_rev8(blk[9]) << 48) | ((uint64_t)astc_rev8(blk[8]) << 56);
  w.hi = ((uint64_t)astc_rev8(blk[7])) | ((uint64_t)astc_rev8(blk[6]) << 8) |
         ((uint64_t)astc_rev8(blk[5]) << 16) | ((uint64_t)astc_rev8(blk[4]) << 24) |
         ((uint64_t)astc_rev8(blk[3]) << 32) | ((uint64_t)astc_rev8(blk[2]) << 40) |
         ((uint64_t)astc_rev8(blk[1]) << 48) | ((uint64_t)astc_rev8(blk[0]) << 56);
  return w;
}

/* --- BISE (Bounded Integer Sequence Encoding, Khronos Spec Section 23.12) --- */

typedef struct {
  uint8_t trits;
  uint8_t quints;
  uint8_t bits;
} astc_bise_desc_t;

/* 12 weight ranges (Table 146): P=0 rho=2..7 -> [0..5], P=1 rho=2..7 -> [6..11]. */
static const astc_bise_desc_t k_weight_bise[12] = {
    {0u, 0u, 1u}, /* 0:  0..1  */
    {1u, 0u, 0u}, /* 1:  0..2  */
    {0u, 0u, 2u}, /* 2:  0..3  */
    {0u, 1u, 0u}, /* 3:  0..4  */
    {1u, 0u, 1u}, /* 4:  0..5  */
    {0u, 0u, 3u}, /* 5:  0..7  */
    {0u, 1u, 1u}, /* 6:  0..9  */
    {1u, 0u, 2u}, /* 7:  0..11 */
    {0u, 0u, 4u}, /* 8:  0..15 */
    {0u, 1u, 2u}, /* 9:  0..19 */
    {1u, 0u, 3u}, /* 10: 0..23 */
    {0u, 0u, 5u}, /* 11: 0..31 */
};

/* 17 color endpoint ranges in descending order of range (Section 23.13 & 23.22). */
static const astc_bise_desc_t k_color_bise[17] = {
    {0u, 0u, 8u}, /* 0:  0..255 */
    {1u, 0u, 6u}, /* 1:  0..191 */
    {0u, 1u, 5u}, /* 2:  0..159 */
    {0u, 0u, 7u}, /* 3:  0..127 */
    {1u, 0u, 5u}, /* 4:  0..95  */
    {0u, 1u, 4u}, /* 5:  0..79  */
    {0u, 0u, 6u}, /* 6:  0..63  */
    {1u, 0u, 4u}, /* 7:  0..47  */
    {0u, 1u, 3u}, /* 8:  0..39  */
    {0u, 0u, 5u}, /* 9:  0..31  */
    {1u, 0u, 3u}, /* 10: 0..23  */
    {0u, 1u, 2u}, /* 11: 0..19  */
    {0u, 0u, 4u}, /* 12: 0..15  */
    {1u, 0u, 2u}, /* 13: 0..11  */
    {0u, 1u, 1u}, /* 14: 0..9   */
    {0u, 0u, 3u}, /* 15: 0..7   */
    {1u, 0u, 1u}, /* 16: 0..5   */
};

static inline uint32_t astc_bise_bit_count(uint32_t count, astc_bise_desc_t d) {
  uint32_t tbits = d.trits ? ((count * 8u + 4u) / 5u) : 0u;
  uint32_t qbits = d.quints ? ((count * 7u + 2u) / 3u) : 0u;
  return tbits + qbits + count * (uint32_t)d.bits;
}

static inline void astc_decode_trits5(uint32_t T, uint8_t t[5]) {
  uint32_t c;
  if (((T >> 2) & 7u) == 7u) {
    c = (((T >> 5) & 7u) << 2) | (T & 3u);
    t[4] = 2u;
    t[3] = 2u;
  } else {
    c = T & 0x1Fu;
    if (((T >> 5) & 3u) == 3u) {
      t[4] = 2u;
      t[3] = (uint8_t)((T >> 7) & 1u);
    } else {
      t[4] = (uint8_t)((T >> 7) & 1u);
      t[3] = (uint8_t)((T >> 5) & 3u);
    }
  }
  if ((c & 3u) == 3u) {
    t[2] = 2u;
    t[1] = (uint8_t)((c >> 4) & 1u);
    uint32_t c3 = (c >> 3) & 1u;
    uint32_t c2 = (c >> 2) & 1u;
    t[0] = (uint8_t)((c3 << 1) | (c2 & (1u ^ c3)));
  } else if (((c >> 2) & 3u) == 3u) {
    t[2] = 2u;
    t[1] = 2u;
    t[0] = (uint8_t)(c & 3u);
  } else {
    t[2] = (uint8_t)((c >> 4) & 1u);
    t[1] = (uint8_t)((c >> 2) & 3u);
    uint32_t c1 = (c >> 1) & 1u;
    uint32_t c0 = c & 1u;
    t[0] = (uint8_t)((c1 << 1) | (c0 & (1u ^ c1)));
  }
}

static inline void astc_decode_quints3(uint32_t Q, uint8_t q[3]) {
  if (((Q >> 1) & 3u) == 3u && ((Q >> 5) & 3u) == 0u) {
    uint32_t b0 = Q & 1u;
    uint32_t inv0 = 1u ^ b0;
    q[2] = (uint8_t)((b0 << 2) | ((((Q >> 4) & 1u) & inv0) << 1) | (((Q >> 3) & 1u) & inv0));
    q[1] = 4u;
    q[0] = 4u;
  } else {
    uint32_t c;
    if (((Q >> 1) & 3u) == 3u) {
      q[2] = 4u;
      c = (((Q >> 3) & 3u) << 3) | ((~(Q >> 5) & 3u) << 1) | (Q & 1u);
    } else {
      q[2] = (uint8_t)((Q >> 5) & 3u);
      c = Q & 0x1Fu;
    }
    if ((c & 7u) == 5u) {
      q[1] = 4u;
      q[0] = (uint8_t)((c >> 3) & 3u);
    } else {
      q[1] = (uint8_t)((c >> 3) & 3u);
      q[0] = (uint8_t)(c & 7u);
    }
  }
}

/* Decode BISE stream (already masked to exact bit length) into out_m[i] and out_d[i] (trit/quint). */
static void astc_bise_decode(astc_bits128_t stream,
                             uint32_t count,
                             astc_bise_desc_t desc,
                             uint8_t *out_m,
                             uint8_t *out_d) {
  uint32_t bits = desc.bits;
  uint32_t pos = 0u;
  if (desc.trits) {
    for (uint32_t i = 0u; i < count; i += 5u) {
      uint32_t m0 = astc_get_bits(stream, pos, bits); pos += bits;
      uint32_t T = astc_get_bits(stream, pos, 2u); pos += 2u;
      uint32_t m1 = astc_get_bits(stream, pos, bits); pos += bits;
      T |= astc_get_bits(stream, pos, 2u) << 2; pos += 2u;
      uint32_t m2 = astc_get_bits(stream, pos, bits); pos += bits;
      T |= astc_get_bits(stream, pos, 1u) << 4; pos += 1u;
      uint32_t m3 = astc_get_bits(stream, pos, bits); pos += bits;
      T |= astc_get_bits(stream, pos, 2u) << 5; pos += 2u;
      uint32_t m4 = astc_get_bits(stream, pos, bits); pos += bits;
      T |= astc_get_bits(stream, pos, 1u) << 7; pos += 1u;
      uint8_t t[5];
      astc_decode_trits5(T, t);
      uint32_t ms[5] = {m0, m1, m2, m3, m4};
      for (uint32_t k = 0u; k < 5u && (i + k) < count; k++) {
        out_m[i + k] = (uint8_t)ms[k];
        out_d[i + k] = t[k];
      }
    }
  } else if (desc.quints) {
    for (uint32_t i = 0u; i < count; i += 3u) {
      uint32_t m0 = astc_get_bits(stream, pos, bits); pos += bits;
      uint32_t Q = astc_get_bits(stream, pos, 3u); pos += 3u;
      uint32_t m1 = astc_get_bits(stream, pos, bits); pos += bits;
      Q |= astc_get_bits(stream, pos, 2u) << 3; pos += 2u;
      uint32_t m2 = astc_get_bits(stream, pos, bits); pos += bits;
      Q |= astc_get_bits(stream, pos, 2u) << 5; pos += 2u;
      uint8_t q[3];
      astc_decode_quints3(Q, q);
      uint32_t ms[3] = {m0, m1, m2};
      for (uint32_t k = 0u; k < 3u && (i + k) < count; k++) {
        out_m[i + k] = (uint8_t)ms[k];
        out_d[i + k] = q[k];
      }
    }
  } else {
    for (uint32_t i = 0u; i < count; i++) {
      out_m[i] = (uint8_t)astc_get_bits(stream, pos, bits);
      out_d[i] = 0u;
      pos += bits;
    }
  }
}

/* --- Weight & Color Endpoint Unquantization (Tables 158, 167, 168) --- */

static inline uint8_t astc_unquant_weight(uint32_t wrange, uint32_t m, uint32_t d) {
  uint32_t unq = 0u;
  switch (wrange) {
  case 0u: /* 1b (0..1) */
    unq = m ? 63u : 0u;
    break;
  case 1u: /* 1t (0..2) */
    unq = (d == 0u) ? 0u : ((d == 1u) ? 32u : 63u);
    break;
  case 2u: /* 2b (0..3) */
    unq = (m << 4) | (m << 2) | m;
    break;
  case 3u: /* 1q (0..4) */
    unq = (d == 0u) ? 0u : ((d == 1u) ? 16u : ((d == 2u) ? 32u : ((d == 3u) ? 47u : 63u)));
    break;
  case 4u: { /* 1t+1b (0..5) */
    uint32_t A = (m & 1u) ? 0x7Fu : 0u;
    unq = (d * 50u) ^ A;
    unq = (A & 0x20u) | (unq >> 2);
    break;
  }
  case 5u: /* 3b (0..7) */
    unq = (m << 3) | m;
    break;
  case 6u: { /* 1q+1b (0..9) */
    uint32_t A = (m & 1u) ? 0x7Fu : 0u;
    unq = (d * 28u) ^ A;
    unq = (A & 0x20u) | (unq >> 2);
    break;
  }
  case 7u: { /* 1t+2b (0..11) */
    uint32_t A = (m & 1u) ? 0x7Fu : 0u;
    uint32_t b = (m >> 1) & 1u;
    uint32_t B = b ? 0x45u : 0u; /* b000b0b */
    unq = (d * 23u + B) ^ A;
    unq = (A & 0x20u) | (unq >> 2);
    break;
  }
  case 8u: /* 4b (0..15) */
    unq = (m << 2) | (m >> 2);
    break;
  case 9u: { /* 1q+2b (0..19) */
    uint32_t A = (m & 1u) ? 0x7Fu : 0u;
    uint32_t b = (m >> 1) & 1u;
    uint32_t B = b ? 0x42u : 0u; /* b0000b0 */
    unq = (d * 13u + B) ^ A;
    unq = (A & 0x20u) | (unq >> 2);
    break;
  }
  case 10u: { /* 1t+3b (0..23) */
    uint32_t A = (m & 1u) ? 0x7Fu : 0u;
    uint32_t cb = (m >> 1) & 3u;
    uint32_t B = (cb << 5) | cb; /* cb000cb */
    unq = (d * 11u + B) ^ A;
    unq = (A & 0x20u) | (unq >> 2);
    break;
  }
  case 11u: /* 5b (0..31) */
    unq = (m << 1) | (m >> 4);
    break;
  default:
    return 0u;
  }
  if (unq > 32u) unq += 1u;
  return (uint8_t)unq;
}

static inline uint8_t astc_unquant_color(uint32_t crange_idx, uint32_t m, uint32_t d) {
  switch (crange_idx) {
  case 0u: /* 8b (0..255) */
    return (uint8_t)m;
  case 1u: { /* 1t+6b (0..191) */
    uint32_t A = (m & 1u) ? 0x1FFu : 0u;
    uint32_t fedcb = (m >> 1) & 0x1Fu;
    uint32_t f = (m >> 5) & 1u;
    uint32_t B = (fedcb << 4) | f; /* fedcb000f */
    uint32_t unq = (d * 5u + B) ^ A;
    return (uint8_t)((A & 0x80u) | (unq >> 2));
  }
  case 2u: { /* 1q+5b (0..159) */
    uint32_t A = (m & 1u) ? 0x1FFu : 0u;
    uint32_t edcb = (m >> 1) & 0xFu;
    uint32_t e = (m >> 4) & 1u;
    uint32_t B = (edcb << 5) | e; /* edcb0000e */
    uint32_t unq = (d * 6u + B) ^ A;
    return (uint8_t)((A & 0x80u) | (unq >> 2));
  }
  case 3u: /* 7b (0..127) */
    return (uint8_t)((m << 1) | (m >> 6));
  case 4u: { /* 1t+5b (0..95) */
    uint32_t A = (m & 1u) ? 0x1FFu : 0u;
    uint32_t edcb = (m >> 1) & 0xFu;
    uint32_t ed = (m >> 3) & 3u;
    uint32_t B = (edcb << 5) | ed; /* edcb000ed */
    uint32_t unq = (d * 11u + B) ^ A;
    return (uint8_t)((A & 0x80u) | (unq >> 2));
  }
  case 5u: { /* 1q+4b (0..79) */
    uint32_t A = (m & 1u) ? 0x1FFu : 0u;
    uint32_t dcb = (m >> 1) & 7u;
    uint32_t dc = (m >> 2) & 3u;
    uint32_t B = (dcb << 6) | dc; /* dcb0000dc */
    uint32_t unq = (d * 13u + B) ^ A;
    return (uint8_t)((A & 0x80u) | (unq >> 2));
  }
  case 6u: /* 6b (0..63) */
    return (uint8_t)((m << 2) | (m >> 4));
  case 7u: { /* 1t+4b (0..47) */
    uint32_t A = (m & 1u) ? 0x1FFu : 0u;
    uint32_t dcb = (m >> 1) & 7u;
    uint32_t B = (dcb << 6) | dcb; /* dcb000dcb */
    uint32_t unq = (d * 22u + B) ^ A;
    return (uint8_t)((A & 0x80u) | (unq >> 2));
  }
  case 8u: { /* 1q+3b (0..39) */
    uint32_t A = (m & 1u) ? 0x1FFu : 0u;
    uint32_t cb = (m >> 1) & 3u;
    uint32_t c = (m >> 2) & 1u;
    uint32_t B = (cb << 7) | (cb << 1) | c; /* cb0000cbc */
    uint32_t unq = (d * 26u + B) ^ A;
    return (uint8_t)((A & 0x80u) | (unq >> 2));
  }
  case 9u: /* 5b (0..31) */
    return (uint8_t)((m << 3) | (m >> 2));
  case 10u: { /* 1t+3b (0..23) */
    uint32_t A = (m & 1u) ? 0x1FFu : 0u;
    uint32_t cb = (m >> 1) & 3u;
    uint32_t B = (cb << 7) | (cb << 2) | cb; /* cb000cbcb */
    uint32_t unq = (d * 44u + B) ^ A;
    return (uint8_t)((A & 0x80u) | (unq >> 2));
  }
  case 11u: { /* 1q+2b (0..19) */
    uint32_t A = (m & 1u) ? 0x1FFu : 0u;
    uint32_t b = (m >> 1) & 1u;
    uint32_t B = b ? 0x10Cu : 0u; /* b0000bb00 */
    uint32_t unq = (d * 54u + B) ^ A;
    return (uint8_t)((A & 0x80u) | (unq >> 2));
  }
  case 12u: /* 4b (0..15) */
    return (uint8_t)((m << 4) | m);
  case 13u: { /* 1t+2b (0..11) */
    uint32_t A = (m & 1u) ? 0x1FFu : 0u;
    uint32_t b = (m >> 1) & 1u;
    uint32_t B = b ? 0x116u : 0u; /* b000b0bb0 */
    uint32_t unq = (d * 93u + B) ^ A;
    return (uint8_t)((A & 0x80u) | (unq >> 2));
  }
  case 14u: { /* 1q+1b (0..9) */
    uint32_t A = (m & 1u) ? 0x1FFu : 0u;
    uint32_t unq = (d * 113u) ^ A;
    return (uint8_t)((A & 0x80u) | (unq >> 2));
  }
  case 15u: /* 3b (0..7) */
    return (uint8_t)((m << 5) | (m << 2) | (m >> 1));
  case 16u: { /* 1t+1b (0..5) */
    uint32_t A = (m & 1u) ? 0x1FFu : 0u;
    uint32_t unq = (d * 204u) ^ A;
    return (uint8_t)((A & 0x80u) | (unq >> 2));
  }
  default:
    return 0u;
  }
}

/* --- Partition Pattern Generation (Khronos Spec Section 23.21) --- */

static inline uint32_t astc_hash52(uint32_t p) {
  p ^= p >> 15;
  p -= p << 17;
  p += p << 7;
  p += p << 4;
  p ^= p >> 5;
  p += p << 16;
  p ^= p >> 7;
  p ^= p >> 3;
  p ^= p << 6;
  p ^= p >> 17;
  return p;
}

typedef struct {
  uint32_t s1, s2, s3, s4, s5, s6, s7, s8;
  uint32_t r14, r10, r6, r2;
  uint32_t part_count;
  uint32_t shift_xy;
} astc_part_ctx_t;

static inline void astc_part_init(astc_part_ctx_t *pc,
                                  uint32_t seed,
                                  uint32_t part_count,
                                  bool small_block) {
  uint32_t adj_seed = seed + (part_count - 1u) * 1024u;
  uint32_t rnum = astc_hash52(adj_seed);
  uint32_t s1 = rnum & 0xFu;
  uint32_t s2 = (rnum >> 4) & 0xFu;
  uint32_t s3 = (rnum >> 8) & 0xFu;
  uint32_t s4 = (rnum >> 12) & 0xFu;
  uint32_t s5 = (rnum >> 16) & 0xFu;
  uint32_t s6 = (rnum >> 20) & 0xFu;
  uint32_t s7 = (rnum >> 24) & 0xFu;
  uint32_t s8 = (rnum >> 28) & 0xFu;
  s1 *= s1; s2 *= s2; s3 *= s3; s4 *= s4;
  s5 *= s5; s6 *= s6; s7 *= s7; s8 *= s8;

  uint32_t sh1, sh2;
  if (adj_seed & 1u) {
    sh1 = (adj_seed & 2u) ? 4u : 5u;
    sh2 = (part_count == 3u) ? 6u : 5u;
  } else {
    sh1 = (part_count == 3u) ? 6u : 5u;
    sh2 = (adj_seed & 2u) ? 4u : 5u;
  }
  pc->s1 = s1 >> sh1;
  pc->s2 = s2 >> sh2;
  pc->s3 = s3 >> sh1;
  pc->s4 = s4 >> sh2;
  pc->s5 = s5 >> sh1;
  pc->s6 = s6 >> sh2;
  pc->s7 = s7 >> sh1;
  pc->s8 = s8 >> sh2;
  pc->r14 = rnum >> 14;
  pc->r10 = rnum >> 10;
  pc->r6 = rnum >> 6;
  pc->r2 = rnum >> 2;
  pc->part_count = part_count;
  pc->shift_xy = small_block ? 1u : 0u;
}

static inline uint32_t astc_part_select_2d(const astc_part_ctx_t *pc, uint32_t x, uint32_t y) {
  x <<= pc->shift_xy;
  y <<= pc->shift_xy;
  uint32_t a = (pc->s1 * x + pc->s2 * y + pc->r14) & 0x3Fu;
  uint32_t b = (pc->s3 * x + pc->s4 * y + pc->r10) & 0x3Fu;
  uint32_t c = (pc->part_count >= 3u) ? ((pc->s5 * x + pc->s6 * y + pc->r6) & 0x3Fu) : 0u;
  uint32_t d = (pc->part_count >= 4u) ? ((pc->s7 * x + pc->s8 * y + pc->r2) & 0x3Fu) : 0u;
  if (a >= b && a >= c && a >= d) return 0u;
  if (b >= c && b >= d) return 1u;
  if (c >= d) return 2u;
  return 3u;
}

/* --- LDR Color Endpoint Decoding (Khronos Spec Section 23.14) --- */

static inline int32_t astc_asr1(int32_t x) {
  return (x >= 0) ? (x >> 1) : -((-x + 1) >> 1);
}

static inline uint8_t astc_clamp_u8(int32_t x) {
  if (x < 0) return 0u;
  if (x > 255) return 255u;
  return (uint8_t)x;
}

static inline void astc_bit_transfer_signed(int32_t *a, int32_t *b) {
  *b = (*b >> 1) | (*a & 0x80);
  *a = (*a >> 1) & 0x3F;
  if ((*a & 0x20) != 0) *a -= 0x40;
}

static inline void astc_blue_contract(int32_t r, int32_t g, int32_t b, int32_t a,
                                      int32_t out[4]) {
  out[0] = astc_asr1(r + b);
  out[1] = astc_asr1(g + b);
  out[2] = b;
  out[3] = a;
}

/* Returns false if cem is an HDR mode (2,3,7,11,14,15) so caller emits per-partition error color. */
static bool astc_decode_ldr_endpoints(uint32_t cem,
                                      const uint8_t *v,
                                      uint8_t e0[4],
                                      uint8_t e1[4]) {
  int32_t c0[4] = {0, 0, 0, 255};
  int32_t c1[4] = {0, 0, 0, 255};
  switch (cem) {
  case 0u: /* LDR Luminance, direct */
    c0[0] = c0[1] = c0[2] = v[0]; c0[3] = 255;
    c1[0] = c1[1] = c1[2] = v[1]; c1[3] = 255;
    break;
  case 1u: { /* LDR Luminance, base+offset */
    int32_t l0 = (v[0] >> 2) | (v[1] & 0xC0);
    int32_t l1 = l0 + (v[1] & 0x3F);
    if (l1 > 255) l1 = 255;
    c0[0] = c0[1] = c0[2] = l0; c0[3] = 255;
    c1[0] = c1[1] = c1[2] = l1; c1[3] = 255;
    break;
  }
  case 4u: /* LDR Luminance+Alpha, direct */
    c0[0] = c0[1] = c0[2] = v[0]; c0[3] = v[2];
    c1[0] = c1[1] = c1[2] = v[1]; c1[3] = v[3];
    break;
  case 5u: { /* LDR Luminance+Alpha, base+offset */
    int32_t v0 = v[0], v1 = v[1], v2 = v[2], v3 = v[3];
    astc_bit_transfer_signed(&v1, &v0);
    astc_bit_transfer_signed(&v3, &v2);
    c0[0] = c0[1] = c0[2] = v0;      c0[3] = v2;
    c1[0] = c1[1] = c1[2] = v0 + v1; c1[3] = v2 + v3;
    break;
  }
  case 6u: /* LDR RGB, base+scale */
    c0[0] = ((uint32_t)v[0] * (uint32_t)v[3]) >> 8;
    c0[1] = ((uint32_t)v[1] * (uint32_t)v[3]) >> 8;
    c0[2] = ((uint32_t)v[2] * (uint32_t)v[3]) >> 8;
    c0[3] = 255;
    c1[0] = v[0]; c1[1] = v[1]; c1[2] = v[2]; c1[3] = 255;
    break;
  case 8u: { /* LDR RGB, direct */
    int32_t s0 = v[0] + v[2] + v[4];
    int32_t s1 = v[1] + v[3] + v[5];
    if (s1 >= s0) {
      c0[0] = v[0]; c0[1] = v[2]; c0[2] = v[4]; c0[3] = 255;
      c1[0] = v[1]; c1[1] = v[3]; c1[2] = v[5]; c1[3] = 255;
    } else {
      astc_blue_contract(v[1], v[3], v[5], 255, c0);
      astc_blue_contract(v[0], v[2], v[4], 255, c1);
    }
    break;
  }
  case 9u: { /* LDR RGB, base+offset */
    int32_t v0 = v[0], v1 = v[1], v2 = v[2], v3 = v[3], v4 = v[4], v5 = v[5];
    astc_bit_transfer_signed(&v1, &v0);
    astc_bit_transfer_signed(&v3, &v2);
    astc_bit_transfer_signed(&v5, &v4);
    if (v1 + v3 + v5 >= 0) {
      c0[0] = v0;      c0[1] = v2;      c0[2] = v4;      c0[3] = 255;
      c1[0] = v0 + v1; c1[1] = v2 + v3; c1[2] = v4 + v5; c1[3] = 255;
    } else {
      astc_blue_contract(v0 + v1, v2 + v3, v4 + v5, 255, c0);
      astc_blue_contract(v0, v2, v4, 255, c1);
    }
    break;
  }
  case 10u: /* LDR RGB, base+scale plus two A */
    c0[0] = ((uint32_t)v[0] * (uint32_t)v[3]) >> 8;
    c0[1] = ((uint32_t)v[1] * (uint32_t)v[3]) >> 8;
    c0[2] = ((uint32_t)v[2] * (uint32_t)v[3]) >> 8;
    c0[3] = v[4];
    c1[0] = v[0]; c1[1] = v[1]; c1[2] = v[2]; c1[3] = v[5];
    break;
  case 12u: { /* LDR RGBA, direct */
    int32_t s0 = v[0] + v[2] + v[4];
    int32_t s1 = v[1] + v[3] + v[5];
    if (s1 >= s0) {
      c0[0] = v[0]; c0[1] = v[2]; c0[2] = v[4]; c0[3] = v[6];
      c1[0] = v[1]; c1[1] = v[3]; c1[2] = v[5]; c1[3] = v[7];
    } else {
      astc_blue_contract(v[1], v[3], v[5], v[7], c0);
      astc_blue_contract(v[0], v[2], v[4], v[6], c1);
    }
    break;
  }
  case 13u: { /* LDR RGBA, base+offset */
    int32_t v0 = v[0], v1 = v[1], v2 = v[2], v3 = v[3];
    int32_t v4 = v[4], v5 = v[5], v6 = v[6], v7 = v[7];
    astc_bit_transfer_signed(&v1, &v0);
    astc_bit_transfer_signed(&v3, &v2);
    astc_bit_transfer_signed(&v5, &v4);
    astc_bit_transfer_signed(&v7, &v6);
    if (v1 + v3 + v5 >= 0) {
      c0[0] = v0;      c0[1] = v2;      c0[2] = v4;      c0[3] = v6;
      c1[0] = v0 + v1; c1[1] = v2 + v3; c1[2] = v4 + v5; c1[3] = v6 + v7;
    } else {
      astc_blue_contract(v0 + v1, v2 + v3, v4 + v5, v6 + v7, c0);
      astc_blue_contract(v0, v2, v4, v6, c1);
    }
    break;
  }
  default:
    /* HDR modes (2, 3, 7, 11, 14, 15) return error color in LDR profile. */
    return false;
  }

  for (uint32_t ch = 0u; ch < 4u; ch++) {
    e0[ch] = astc_clamp_u8(c0[ch]);
    e1[ch] = astc_clamp_u8(c1[ch]);
  }
  return true;
}

static inline void astc_fill_error(uint8_t *out_rgba, uint32_t n_pixels) {
  for (uint32_t i = 0u; i < n_pixels; i++) {
    out_rgba[i * 4u + 0u] = 255u;
    out_rgba[i * 4u + 1u] = 0u;
    out_rgba[i * 4u + 2u] = 255u;
    out_rgba[i * 4u + 3u] = 255u;
  }
}

/* --- Single 2D ASTC LDR/sRGB Block Decoder (Khronos Spec Chapter 23) --- */

void kido_astc_decode_block(const uint8_t block[16],
                            uint32_t block_w,
                            uint32_t block_h,
                            bool is_srgb,
                            uint8_t *out_rgba) {
  if (!block || !out_rgba || block_w < 4u || block_w > 12u || block_h < 4u || block_h > 12u) {
    return;
  }
  uint32_t n_pixels = block_w * block_h;
  astc_bits128_t blk = astc_bits128_load(block);
  uint32_t mode = astc_get_bits(blk, 0u, 11u);

  /* Check 2D Void-Extent block (Section 23.23): bits [8:0] == 0b111111100 (0x1FC). */
  if ((mode & 0x1FFu) == 0x1FCu) {
    uint32_t is_hdr = (mode >> 9) & 1u;
    uint32_t rsv_bits = astc_get_bits(blk, 10u, 2u);
    if (is_hdr != 0u || rsv_bits != 3u) {
      astc_fill_error(out_rgba, n_pixels);
      return;
    }
    uint32_t min_s = astc_get_bits(blk, 12u, 13u);
    uint32_t max_s = astc_get_bits(blk, 25u, 13u);
    uint32_t min_t = astc_get_bits(blk, 38u, 13u);
    uint32_t max_t = astc_get_bits(blk, 51u, 13u);
    bool all_ones = (min_s == 0x1FFFu && max_s == 0x1FFFu &&
                     min_t == 0x1FFFu && max_t == 0x1FFFu);
    if (!all_ones && (min_s >= max_s || min_t >= max_t)) {
      astc_fill_error(out_rgba, n_pixels);
      return;
    }
    uint8_t cr = (uint8_t)(astc_get_bits(blk, 64u, 16u) >> 8);
    uint8_t cg = (uint8_t)(astc_get_bits(blk, 80u, 16u) >> 8);
    uint8_t cb = (uint8_t)(astc_get_bits(blk, 96u, 16u) >> 8);
    uint8_t ca = (uint8_t)(astc_get_bits(blk, 112u, 16u) >> 8);
    for (uint32_t i = 0u; i < n_pixels; i++) {
      out_rgba[i * 4u + 0u] = cr;
      out_rgba[i * 4u + 1u] = cg;
      out_rgba[i * 4u + 2u] = cb;
      out_rgba[i * 4u + 3u] = ca;
    }
    return;
  }

  /* Decode 2D Block Mode (Table 147). */
  uint32_t ww = 0u;
  uint32_t wh = 0u;
  uint32_t rho = 0u;
  uint32_t high_prec = 0u;
  uint32_t dual_plane = 0u;

  if ((mode & 3u) == 0u) {
    /* Bottom rows of Table 147: bits [1:0] == 00. */
    if ((mode & 0xFu) == 0u || (mode & 0x1C3u) == 0x1C0u) {
      astc_fill_error(out_rgba, n_pixels);
      return;
    }
    rho = (((mode >> 3) & 1u) << 2) | (((mode >> 2) & 1u) << 1) | ((mode >> 4) & 1u);
    uint32_t sel = (mode >> 7) & 3u;
    if (sel == 0u) {
      ww = 12u;
      wh = ((mode >> 5) & 3u) + 2u;
      high_prec = (mode >> 9) & 1u;
      dual_plane = (mode >> 10) & 1u;
    } else if (sel == 1u) {
      ww = ((mode >> 5) & 3u) + 2u;
      wh = 12u;
      high_prec = (mode >> 9) & 1u;
      dual_plane = (mode >> 10) & 1u;
    } else if (sel == 2u) {
      ww = ((mode >> 5) & 3u) + 6u;
      wh = ((mode >> 9) & 3u) + 6u;
      high_prec = 0u;
      dual_plane = 0u;
    } else {
      /* sel == 3, bit6 == 0 (bit6 == 1 caught above as void-extent or reserved). */
      if (((mode >> 5) & 1u) == 0u) {
        ww = 6u; wh = 10u;
      } else {
        ww = 10u; wh = 6u;
      }
      high_prec = (mode >> 9) & 1u;
      dual_plane = (mode >> 10) & 1u;
    }
  } else {
    /* Top 5 rows of Table 147: bits [1:0] != 00. */
    rho = (((mode >> 1) & 1u) << 2) | ((mode & 1u) << 1) | ((mode >> 4) & 1u);
    high_prec = (mode >> 9) & 1u;
    dual_plane = (mode >> 10) & 1u;
    uint32_t rsel = (mode >> 2) & 3u;
    if (rsel == 0u) {
      ww = ((mode >> 7) & 3u) + 4u;
      wh = ((mode >> 5) & 3u) + 2u;
    } else if (rsel == 1u) {
      ww = ((mode >> 7) & 3u) + 8u;
      wh = ((mode >> 5) & 3u) + 2u;
    } else if (rsel == 2u) {
      ww = ((mode >> 5) & 3u) + 2u;
      wh = ((mode >> 7) & 3u) + 8u;
    } else {
      if (((mode >> 8) & 1u) == 0u) {
        ww = ((mode >> 5) & 3u) + 2u;
        wh = ((mode >> 7) & 1u) + 6u;
      } else {
        ww = ((mode >> 7) & 1u) + 2u;
        wh = ((mode >> 5) & 3u) + 2u;
      }
    }
  }

  if (rho < 2u || rho > 7u || ww > block_w || wh > block_h) {
    astc_fill_error(out_rgba, n_pixels);
    return;
  }

  uint32_t wrange = (high_prec ? 6u : 0u) + (rho - 2u);
  uint32_t grid_weights = ww * wh;
  uint32_t num_weights = dual_plane ? (grid_weights * 2u) : grid_weights;
  if (num_weights > 64u) {
    astc_fill_error(out_rgba, n_pixels);
    return;
  }
  uint32_t weight_bits = astc_bise_bit_count(num_weights, k_weight_bise[wrange]);
  if (weight_bits < 24u || weight_bits > 96u) {
    astc_fill_error(out_rgba, n_pixels);
    return;
  }

  /* Partition count & Color Endpoint Modes (Section 23.11 & 23.22). */
  uint32_t part_count = astc_get_bits(blk, 11u, 2u) + 1u;
  if (dual_plane && part_count == 4u) {
    astc_fill_error(out_rgba, n_pixels);
    return;
  }

  uint32_t part_seed = 0u;
  uint32_t cems[4] = {0u, 0u, 0u, 0u};
  uint32_t config_bits = 17u;
  uint32_t color_start = 17u;
  uint32_t extra_cem_bits = 0u;

  if (part_count == 1u) {
    cems[0] = astc_get_bits(blk, 13u, 4u);
    config_bits = 17u;
    color_start = 17u;
  } else {
    part_seed = astc_get_bits(blk, 13u, 10u);
    uint32_t cem_low6 = astc_get_bits(blk, 23u, 6u);
    uint32_t cem_sel = cem_low6 & 3u;
    color_start = 29u;
    if (cem_sel == 0u) {
      uint32_t shared_cem = cem_low6 >> 2;
      for (uint32_t p = 0u; p < part_count; p++) cems[p] = shared_cem;
      config_bits = 29u;
      extra_cem_bits = 0u;
    } else {
      uint32_t base_class = cem_sel - 1u;
      extra_cem_bits = 3u * part_count - 4u;
      config_bits = 25u + 3u * part_count;
      uint32_t extra_pos = 128u - weight_bits - extra_cem_bits;
      uint32_t extra_val = astc_get_bits(blk, extra_pos, extra_cem_bits);
      uint32_t all_cem = (cem_low6 >> 2) | (extra_val << 4);
      for (uint32_t p = 0u; p < part_count; p++) {
        uint32_t ci = (all_cem >> p) & 1u;
        uint32_t mi = (all_cem >> (part_count + 2u * p)) & 3u;
        cems[p] = ((base_class + ci) << 2) | mi;
      }
    }
  }

  uint32_t ccs = 0u;
  if (dual_plane) {
    config_bits += 2u;
  }
  if (config_bits + weight_bits > 128u) {
    astc_fill_error(out_rgba, n_pixels);
    return;
  }
  if (dual_plane) {
    uint32_t ccs_pos = 128u - weight_bits - extra_cem_bits - 2u;
    ccs = astc_get_bits(blk, ccs_pos, 2u);
  }

  uint32_t num_color_ints = 0u;
  for (uint32_t p = 0u; p < part_count; p++) {
    num_color_ints += ((cems[p] >> 2) + 1u) * 2u;
  }
  uint32_t remaining_bits = 128u - config_bits - weight_bits;
  if (num_color_ints > 18u || remaining_bits * 5u < 13u * num_color_ints) {
    astc_fill_error(out_rgba, n_pixels);
    return;
  }

  /* Select largest color endpoint BISE range fitting in remaining_bits. */
  uint32_t crange_idx = 16u;
  uint32_t color_bits = 0u;
  bool found_crange = false;
  for (uint32_t r = 0u; r < 17u; r++) {
    uint32_t need = astc_bise_bit_count(num_color_ints, k_color_bise[r]);
    if (need <= remaining_bits) {
      crange_idx = r;
      color_bits = need;
      found_crange = true;
      break;
    }
  }
  if (!found_crange) {
    astc_fill_error(out_rgba, n_pixels);
    return;
  }

  /* Decode & unquantize color endpoint integers (strictly masked to color_bits). */
  astc_bits128_t cstream;
  cstream.lo = (blk.lo >> color_start) | (blk.hi << (64u - color_start));
  cstream.hi = blk.hi >> color_start;
  cstream = astc_mask_bits128(cstream, color_bits);

  uint8_t col_m[20];
  uint8_t col_d[20];
  uint8_t col_vals[20];
  memset(col_vals, 0, sizeof(col_vals));
  astc_bise_decode(cstream, num_color_ints, k_color_bise[crange_idx], col_m, col_d);
  for (uint32_t i = 0u; i < num_color_ints; i++) {
    col_vals[i] = astc_unquant_color(crange_idx, col_m[i], col_d[i]);
  }

  uint8_t ep0[4][4];
  uint8_t ep1[4][4];
  bool ep_is_hdr[4] = {false, false, false, false};
  uint32_t col_off = 0u;
  for (uint32_t p = 0u; p < part_count; p++) {
    uint32_t n = ((cems[p] >> 2) + 1u) * 2u;
    if (!astc_decode_ldr_endpoints(cems[p], col_vals + col_off, ep0[p], ep1[p])) {
      ep_is_hdr[p] = true;
    }
    col_off += n;
  }

  /* Decode & unquantize weight grid (reversed 128-bit stream, masked to weight_bits). */
  astc_bits128_t wstream = astc_mask_bits128(astc_load_reversed128(block), weight_bits);
  uint8_t wt_m[68];
  uint8_t wt_d[68];
  astc_bise_decode(wstream, num_weights, k_weight_bise[wrange], wt_m, wt_d);

  /* Zero-padded (+16 guard) so bilinear corner fetch at edges is branchless and strictly in-bounds. */
  uint8_t wgrid0[80];
  uint8_t wgrid1[80];
  memset(wgrid0, 0, sizeof(wgrid0));
  if (dual_plane) {
    memset(wgrid1, 0, sizeof(wgrid1));
    for (uint32_t i = 0u; i < grid_weights; i++) {
      wgrid0[i] = astc_unquant_weight(wrange, wt_m[i * 2u], wt_d[i * 2u]);
      wgrid1[i] = astc_unquant_weight(wrange, wt_m[i * 2u + 1u], wt_d[i * 2u + 1u]);
    }
  } else {
    for (uint32_t i = 0u; i < grid_weights; i++) {
      wgrid0[i] = astc_unquant_weight(wrange, wt_m[i], wt_d[i]);
    }
  }

  /* Precompute 1D weight-grid infill coordinates along s (X) and t (Y) (Section 23.18). */
  uint32_t ds = (1024u + (block_w >> 1)) / (block_w - 1u);
  uint32_t dt = (1024u + (block_h >> 1)) / (block_h - 1u);
  uint32_t js_arr[12], fs_arr[12];
  uint32_t jt_arr[12], ft_arr[12];
  bool direct_grid = (ww == block_w && wh == block_h);
  if (!direct_grid) {
    for (uint32_t s = 0u; s < block_w; s++) {
      uint32_t gs = (ds * s * (ww - 1u) + 32u) >> 6;
      js_arr[s] = gs >> 4;
      fs_arr[s] = gs & 0xFu;
    }
    for (uint32_t t = 0u; t < block_h; t++) {
      uint32_t gt = (dt * t * (wh - 1u) + 32u) >> 6;
      jt_arr[t] = gt >> 4;
      ft_arr[t] = gt & 0xFu;
    }
  }

  astc_part_ctx_t pctx;
  if (part_count > 1u) {
    astc_part_init(&pctx, part_seed, part_count, n_pixels < 31u);
  }

  /* Precompute per-partition 16-bit endpoint base and signed delta outside the texel loop. */
  int32_t ep_base[4][4];
  int32_t ep_delta[4][4];
  for (uint32_t p = 0u; p < part_count; p++) {
    for (uint32_t c = 0u; c < 4u; c++) {
      bool srgb_ch = is_srgb && (c < 3u);
      int32_t c0 = srgb_ch ? (((int32_t)ep0[p][c] << 8) | 0x80) : (((int32_t)ep0[p][c] << 8) | (int32_t)ep0[p][c]);
      int32_t c1 = srgb_ch ? (((int32_t)ep1[p][c] << 8) | 0x80) : (((int32_t)ep1[p][c] << 8) | (int32_t)ep1[p][c]);
      ep_base[p][c] = c0 * 64 + 32;
      ep_delta[p][c] = c1 - c0;
    }
  }

  for (uint32_t t = 0u; t < block_h; t++) {
    uint32_t jt = direct_grid ? t : jt_arr[t];
    uint32_t ft = direct_grid ? 0u : ft_arr[t];
    uint32_t row_base = jt * ww;
    for (uint32_t s = 0u; s < block_w; s++) {
      uint32_t p = (part_count > 1u) ? astc_part_select_2d(&pctx, s, t) : 0u;
      uint8_t *dst = out_rgba + (t * block_w + s) * 4u;
      if (ep_is_hdr[p]) {
        dst[0] = 255u;
        dst[1] = 0u;
        dst[2] = 255u;
        dst[3] = 255u;
        continue;
      }

      uint32_t w0, w1;
      if (direct_grid) {
        uint32_t idx = row_base + s;
        w0 = wgrid0[idx];
        w1 = dual_plane ? wgrid1[idx] : w0;
      } else {
        uint32_t js = js_arr[s];
        uint32_t fs = fs_arr[s];
        uint32_t v0 = row_base + js;
        uint32_t fw11 = (fs * ft + 8u) >> 4;
        uint32_t fw10 = ft - fw11;
        uint32_t fw01 = fs - fw11;
        uint32_t fw00 = 16u - fs - ft + fw11;
        w0 = (wgrid0[v0] * fw00 + wgrid0[v0 + 1u] * fw01 +
              wgrid0[v0 + ww] * fw10 + wgrid0[v0 + ww + 1u] * fw11 + 8u) >> 4;
        if (dual_plane) {
          w1 = (wgrid1[v0] * fw00 + wgrid1[v0 + 1u] * fw01 +
                wgrid1[v0 + ww] * fw10 + wgrid1[v0 + ww + 1u] * fw11 + 8u) >> 4;
        } else {
          w1 = w0;
        }
      }

      int32_t wr = (int32_t)((dual_plane && ccs == 0u) ? w1 : w0);
      int32_t wg = (int32_t)((dual_plane && ccs == 1u) ? w1 : w0);
      int32_t wb = (int32_t)((dual_plane && ccs == 2u) ? w1 : w0);
      int32_t wa = (int32_t)((dual_plane && ccs == 3u) ? w1 : w0);
      dst[0] = (uint8_t)((uint32_t)(ep_base[p][0] + ep_delta[p][0] * wr) >> 14);
      dst[1] = (uint8_t)((uint32_t)(ep_base[p][1] + ep_delta[p][1] * wg) >> 14);
      dst[2] = (uint8_t)((uint32_t)(ep_base[p][2] + ep_delta[p][2] * wb) >> 14);
      dst[3] = (uint8_t)((uint32_t)(ep_base[p][3] + ep_delta[p][3] * wa) >> 14);
    }
  }
}

/* --- Overflow-Checked Region Validation Helpers --- */

static bool astc_validate_region_bounds(uint64_t row_bytes,
                                        uint64_t rows,
                                        uint32_t depth,
                                        uint64_t bpr_in,
                                        uint64_t bpi_in,
                                        size_t buf_bytes,
                                        uint64_t *out_bpr,
                                        uint64_t *out_bpi) {
  if (row_bytes == 0ULL || rows == 0ULL || depth == 0u) return false;
  uint64_t bpr = bpr_in ? bpr_in : row_bytes;
  if (bpr < row_bytes) return false;
  if (rows > 1ULL && bpr > UINT64_MAX / rows) return false;
  uint64_t min_img = bpr * rows;
  uint64_t bpi = bpi_in ? bpi_in : min_img;
  if (depth > 1u && bpi < min_img) return false;

  uint64_t span = row_bytes;
  if (rows > 1ULL) {
    uint64_t rspan = (rows - 1ULL) * bpr;
    if (rspan > UINT64_MAX - span) return false;
    span += rspan;
  }
  if (depth > 1u) {
    if ((uint64_t)(depth - 1u) > (UINT64_MAX - span) / bpi) return false;
    span += (uint64_t)(depth - 1u) * bpi;
  }
  if (span > (uint64_t)buf_bytes) return false;
  *out_bpr = bpr;
  *out_bpi = bpi;
  return true;
}

bool kido_astc_decode_region(uint32_t astc_mtl_format,
                             const uint8_t *src,
                             size_t src_bytes,
                             uint64_t src_bytes_per_row,
                             uint64_t src_bytes_per_image,
                             uint8_t *dst,
                             size_t dst_bytes,
                             uint64_t dst_bytes_per_row,
                             uint64_t dst_bytes_per_image,
                             uint32_t width,
                             uint32_t height,
                             uint32_t depth) {
  uint32_t bw = 0u, bh = 0u;
  if (!kido_astc_block_dims(astc_mtl_format, &bw, &bh)) return false;
  if (!src || !dst || width == 0u || height == 0u || depth == 0u) return false;

  uint64_t bx = ((uint64_t)width + bw - 1ULL) / bw;
  uint64_t by = ((uint64_t)height + bh - 1ULL) / bh;
  if (bx > UINT64_MAX / KIDO_ASTC_BLOCK_BYTES) return false;
  uint64_t src_min_row = bx * KIDO_ASTC_BLOCK_BYTES;
  uint64_t dst_min_row = (uint64_t)width * 4ULL;

  uint64_t src_bpr = 0ULL, src_bpi = 0ULL;
  uint64_t dst_bpr = 0ULL, dst_bpi = 0ULL;
  if (!astc_validate_region_bounds(src_min_row, by, depth, src_bytes_per_row, src_bytes_per_image,
                                   src_bytes, &src_bpr, &src_bpi) ||
      !astc_validate_region_bounds(dst_min_row, (uint64_t)height, depth, dst_bytes_per_row,
                                   dst_bytes_per_image, dst_bytes, &dst_bpr, &dst_bpi)) {
    return false;
  }

  bool is_srgb = kido_astc_is_srgb(astc_mtl_format);
  uint8_t tmp_blk[KIDO_ASTC_MAX_BLOCK_PIXELS * 4u];

  for (uint32_t z = 0u; z < depth; z++) {
    uint64_t sz = (uint64_t)z * src_bpi;
    uint64_t dz = (uint64_t)z * dst_bpi;
    for (uint64_t y = 0ULL; y < by; y++) {
      uint64_t py = y * bh;
      uint32_t copy_h = (uint32_t)((height - py < bh) ? (height - py) : bh);
      uint64_t srow = sz + y * src_bpr;
      for (uint64_t x = 0ULL; x < bx; x++) {
        uint64_t px = x * bw;
        uint32_t copy_w = (uint32_t)((width - px < bw) ? (width - px) : bw);
        kido_astc_decode_block(src + srow + x * KIDO_ASTC_BLOCK_BYTES, bw, bh, is_srgb, tmp_blk);
        size_t copy_bytes = (size_t)copy_w * 4u;
        for (uint32_t ry = 0u; ry < copy_h; ry++) {
          memcpy(dst + dz + (py + ry) * dst_bpr + px * 4ULL,
                 tmp_blk + (size_t)ry * bw * 4u,
                 copy_bytes);
        }
      }
    }
  }
  return true;
}

/* --- RGBA8 -> BC7 Encoder (Modes 5, 6, 1, 7) --- */

typedef struct {
  uint64_t lo;
  uint64_t hi;
  uint32_t pos;
} bc7_writer_t;

static inline void bc7_put_bits(bc7_writer_t *w, uint32_t val, uint32_t count) {
  if (count == 0u) return;
  uint64_t v = (uint64_t)(val & ((1u << count) - 1u));
  if (w->pos + count <= 64u) {
    w->lo |= v << w->pos;
  } else if (w->pos >= 64u) {
    w->hi |= v << (w->pos - 64u);
  } else {
    uint32_t lo_bits = 64u - w->pos;
    w->lo |= v << w->pos;
    w->hi |= v >> lo_bits;
  }
  w->pos += count;
}

static inline void bc7_writer_finish(const bc7_writer_t *w, uint8_t out[16]) {
  astc_store_le64(out, w->lo);
  astc_store_le64(out + 8, w->hi);
}

static const uint8_t k_bc7_w2[4] = {0u, 21u, 43u, 64u};
static const uint8_t k_bc7_w3[8] = {0u, 9u, 18u, 27u, 37u, 46u, 55u, 64u};
static const uint8_t k_bc7_w4[16] = {
    0u, 4u, 9u, 13u, 17u, 21u, 26u, 30u, 34u, 38u, 43u, 47u, 51u, 55u, 60u, 64u,
};

/* 16 high-value 2-subset partitions from Khronos Table 114 (vertical, horizontal, diagonal, slopes). */
static const uint8_t k_bc7_fast_part_id[16] = {
    0u, 1u, 2u, 3u, 4u, 6u, 12u, 13u, 14u, 15u, 17u, 19u, 26u, 32u, 33u, 34u,
};
static const uint16_t k_bc7_fast_part_mask[16] = {
    0xCCCCu, 0x8888u, 0xEEEEu, 0xECC8u, 0xC880u, 0xFEC8u, 0xFFE8u, 0xFF00u,
    0xFFF0u, 0xF000u, 0x008Eu, 0x08CEu, 0x6666u, 0xAAAAu, 0xF0F0u, 0x5A5Au,
};
static const uint8_t k_bc7_fast_part_anchor[16] = {
    15u, 15u, 15u, 15u, 15u, 15u, 15u, 15u,
    15u, 15u,  2u,  2u,  2u, 15u, 15u,  6u,
};

static inline uint32_t bc7_exp7(uint32_t v) {
  return (v << 1) | (v >> 6);
}

static inline uint32_t bc7_exp6(uint32_t v) {
  return (v << 2) | (v >> 4);
}

static inline uint32_t bc7_interp_u8(uint32_t e0, uint32_t e1, uint32_t w) {
  return ((64u - w) * e0 + w * e1 + 32u) >> 6;
}

/* Encode constant RGBA8 block using BC7 Mode 5 (exact for every RGBA8 value). */
static void bc7_encode_const_mode5(uint8_t r, uint8_t g, uint8_t b, uint8_t a, uint8_t out[16]) {
  uint8_t rgb[3] = {r, g, b};
  uint32_t ep0[3] = {0u, 0u, 0u};
  uint32_t ep1[3] = {0u, 0u, 0u};
  for (uint32_t ch = 0u; ch < 3u; ch++) {
    uint32_t target = rgb[ch];
    int32_t base = (int32_t)(target >> 1);
    uint32_t best_err = 999u;
    uint32_t bi = (uint32_t)base, bj = (uint32_t)base;
    for (int32_t di = -2; di <= 2 && best_err > 0u; di++) {
      int32_t ii = base + di;
      if (ii < 0 || ii > 127) continue;
      uint32_t e0 = bc7_exp7((uint32_t)ii);
      for (int32_t dj = -2; dj <= 2; dj++) {
        int32_t jj = base + dj;
        if (jj < 0 || jj > 127) continue;
        uint32_t e1 = bc7_exp7((uint32_t)jj);
        uint32_t v = bc7_interp_u8(e0, e1, 21u);
        uint32_t err = (v > target) ? (v - target) : (target - v);
        if (err < best_err) {
          best_err = err;
          bi = (uint32_t)ii;
          bj = (uint32_t)jj;
          if (err == 0u) break;
        }
      }
    }
    ep0[ch] = bi;
    ep1[ch] = bj;
  }

  bc7_writer_t bw = {0ULL, 0ULL, 0u};
  bc7_put_bits(&bw, 0x20u, 6u); /* Mode 5 */
  bc7_put_bits(&bw, 0u, 2u);    /* rot = 0 */
  bc7_put_bits(&bw, ep0[0], 7u);
  bc7_put_bits(&bw, ep1[0], 7u);
  bc7_put_bits(&bw, ep0[1], 7u);
  bc7_put_bits(&bw, ep1[1], 7u);
  bc7_put_bits(&bw, ep0[2], 7u);
  bc7_put_bits(&bw, ep1[2], 7u);
  bc7_put_bits(&bw, a, 8u);
  bc7_put_bits(&bw, a, 8u);
  /* Color indices: all = 1 (weight 21); pixel 0 is 1-bit anchor (= 1). */
  bc7_put_bits(&bw, 1u, 1u);
  for (uint32_t i = 1u; i < 16u; i++) bc7_put_bits(&bw, 1u, 2u);
  /* Alpha indices: all = 0; pixel 0 is 1-bit anchor (= 0). */
  bc7_put_bits(&bw, 0u, 1u);
  for (uint32_t i = 1u; i < 16u; i++) bc7_put_bits(&bw, 0u, 2u);
  bc7_writer_finish(&bw, out);
}

/* Compute principal-axis initial endpoints for a pixel subset (mask bit i = member i). */
static void bc7_fit_subset_endpoints(const uint8_t rgba[64],
                                     uint16_t mask,
                                     uint32_t n_ch,
                                     float out_e0[4],
                                     float out_e1[4]) {
  float mean[4] = {0.0f, 0.0f, 0.0f, 0.0f};
  uint32_t cnt = 0u;
  for (uint32_t i = 0u; i < 16u; i++) {
    if (((mask >> i) & 1u) == 0u) continue;
    cnt++;
    for (uint32_t c = 0u; c < n_ch; c++) {
      mean[c] += (float)rgba[i * 4u + c];
    }
  }
  if (cnt == 0u) {
    for (uint32_t c = 0u; c < 4u; c++) { out_e0[c] = 0.0f; out_e1[c] = 0.0f; }
    return;
  }
  float inv_cnt = 1.0f / (float)cnt;
  for (uint32_t c = 0u; c < n_ch; c++) mean[c] *= inv_cnt;

  /* Initialize principal axis from pixel farthest from mean (guaranteed non-orthogonal to cov). */
  float axis[4] = {0.0f, 0.0f, 0.0f, 0.0f};
  float max_d2 = -1.0f;
  float cov[4][4];
  memset(cov, 0, sizeof(cov));
  for (uint32_t i = 0u; i < 16u; i++) {
    if (((mask >> i) & 1u) == 0u) continue;
    float d[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    float d2 = 0.0f;
    for (uint32_t c = 0u; c < n_ch; c++) {
      d[c] = (float)rgba[i * 4u + c] - mean[c];
      d2 += d[c] * d[c];
    }
    if (d2 > max_d2) {
      max_d2 = d2;
      for (uint32_t c = 0u; c < n_ch; c++) axis[c] = d[c];
    }
    for (uint32_t a = 0u; a < n_ch; a++) {
      for (uint32_t b = a; b < n_ch; b++) {
        cov[a][b] += d[a] * d[b];
      }
    }
  }
  for (uint32_t a = 0u; a < n_ch; a++) {
    for (uint32_t b = 0u; b < a; b++) cov[a][b] = cov[b][a];
  }
  for (int it = 0; it < 3; it++) {
    float nxt[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    float max_abs = 0.0f;
    for (uint32_t a = 0u; a < n_ch; a++) {
      float s = 0.0f;
      for (uint32_t b = 0u; b < n_ch; b++) s += cov[a][b] * axis[b];
      nxt[a] = s;
      float ab = (s < 0.0f) ? -s : s;
      if (ab > max_abs) max_abs = ab;
    }
    if (max_abs < 1e-6f) break;
    float scale = 1.0f / max_abs;
    for (uint32_t a = 0u; a < n_ch; a++) axis[a] = nxt[a] * scale;
  }

  float min_p = 1e30f, max_p = -1e30f;
  uint32_t min_i = 0u, max_i = 0u;
  for (uint32_t i = 0u; i < 16u; i++) {
    if (((mask >> i) & 1u) == 0u) continue;
    float dot = 0.0f;
    for (uint32_t c = 0u; c < n_ch; c++) dot += ((float)rgba[i * 4u + c] - mean[c]) * axis[c];
    if (dot < min_p) { min_p = dot; min_i = i; }
    if (dot > max_p) { max_p = dot; max_i = i; }
  }
  for (uint32_t c = 0u; c < n_ch; c++) {
    out_e0[c] = (float)rgba[min_i * 4u + c];
    out_e1[c] = (float)rgba[max_i * 4u + c];
  }
  for (uint32_t c = n_ch; c < 4u; c++) {
    out_e0[c] = 255.0f;
    out_e1[c] = 255.0f;
  }
}

/* One closed-form least-squares refinement step of endpoints given quantized integer weights. */
static void bc7_refine_lsq(const uint8_t rgba[64],
                           uint16_t mask,
                           const uint8_t idx[16],
                           const uint8_t *wtbl,
                           uint32_t n_ch,
                           float e0[4],
                           float e1[4]) {
  float a00 = 0.0f, a01 = 0.0f, a11 = 0.0f;
  float b0[4] = {0.0f, 0.0f, 0.0f, 0.0f};
  float b1[4] = {0.0f, 0.0f, 0.0f, 0.0f};
  for (uint32_t i = 0u; i < 16u; i++) {
    if (((mask >> i) & 1u) == 0u) continue;
    float w1 = (float)wtbl[idx[i]] * (1.0f / 64.0f);
    float w0 = 1.0f - w1;
    a00 += w0 * w0;
    a01 += w0 * w1;
    a11 += w1 * w1;
    for (uint32_t c = 0u; c < n_ch; c++) {
      float v = (float)rgba[i * 4u + c];
      b0[c] += w0 * v;
      b1[c] += w1 * v;
    }
  }
  float det = a00 * a11 - a01 * a01;
  if (det < 1e-4f) return;
  float inv_det = 1.0f / det;
  for (uint32_t c = 0u; c < n_ch; c++) {
    float r0 = (a11 * b0[c] - a01 * b1[c]) * inv_det;
    float r1 = (a00 * b1[c] - a01 * b0[c]) * inv_det;
    if (r0 < 0.0f) r0 = 0.0f; else if (r0 > 255.0f) r0 = 255.0f;
    if (r1 < 0.0f) r1 = 0.0f; else if (r1 > 255.0f) r1 = 255.0f;
    e0[c] = r0;
    e1[c] = r1;
  }
}

static inline uint32_t bc7_quant_7_p(float f, uint32_t p) {
  int32_t v = (int32_t)(f + 0.5f);
  int32_t q = (v - (int32_t)p + 1) >> 1;
  if (q < 0) q = 0;
  if (q > 127) q = 127;
  return (uint32_t)q;
}

static inline uint32_t bc7_quant_bits(float f, uint32_t bits) {
  uint32_t max_q = (1u << bits) - 1u;
  int32_t q = (int32_t)((f * (float)max_q) / 255.0f + 0.5f);
  if (q < 0) q = 0;
  if ((uint32_t)q > max_q) q = (int32_t)max_q;
  return (uint32_t)q;
}

/* Assign closest weights for a subset and return exact integer SSE (early-exiting at limit). */
static uint32_t bc7_assign_indices(const uint8_t rgba[64],
                                   uint16_t mask,
                                   const uint32_t ep0[4],
                                   const uint32_t ep1[4],
                                   const uint8_t *wtbl,
                                   uint32_t n_levels,
                                   uint32_t n_ch,
                                   uint32_t limit,
                                   uint8_t idx[16]) {
  int32_t d[4];
  int32_t d2 = 0;
  for (uint32_t c = 0u; c < n_ch; c++) {
    d[c] = (int32_t)ep1[c] - (int32_t)ep0[c];
    d2 += d[c] * d[c];
  }
  uint32_t total_sse = 0u;
  uint32_t pal[16][4];
  for (uint32_t k = 0u; k < n_levels; k++) {
    for (uint32_t c = 0u; c < n_ch; c++) {
      pal[k][c] = bc7_interp_u8(ep0[c], ep1[c], wtbl[k]);
    }
  }
  float proj_scale = (d2 > 0) ? ((float)(n_levels - 1u) / (float)d2) : 0.0f;
  for (uint32_t i = 0u; i < 16u; i++) {
    if (((mask >> i) & 1u) == 0u) continue;
    uint32_t best_k = 0u;
    uint32_t best_e = UINT32_MAX;
    if (d2 == 0) {
      best_k = 0u;
      best_e = 0u;
      for (uint32_t c = 0u; c < n_ch; c++) {
        int32_t diff = (int32_t)rgba[i * 4u + c] - (int32_t)pal[0][c];
        best_e += (uint32_t)(diff * diff);
      }
    } else {
      int32_t proj = 0;
      for (uint32_t c = 0u; c < n_ch; c++) {
        proj += ((int32_t)rgba[i * 4u + c] - (int32_t)ep0[c]) * d[c];
      }
      int32_t approx = (int32_t)((float)proj * proj_scale + 0.5f);
      if (approx < 0) approx = 0;
      if ((uint32_t)approx >= n_levels) approx = (int32_t)(n_levels - 1u);
      int32_t lo = (approx > 0) ? (approx - 1) : 0;
      int32_t hi = ((uint32_t)approx + 1u < n_levels) ? (approx + 1) : (int32_t)(n_levels - 1u);
      for (int32_t k = lo; k <= hi; k++) {
        uint32_t err = 0u;
        for (uint32_t c = 0u; c < n_ch; c++) {
          int32_t diff = (int32_t)rgba[i * 4u + c] - (int32_t)pal[k][c];
          err += (uint32_t)(diff * diff);
        }
        if (err < best_e) {
          best_e = err;
          best_k = (uint32_t)k;
        }
      }
    }
    idx[i] = (uint8_t)best_k;
    total_sse += best_e;
    if (total_sse >= limit) return limit;
  }
  return total_sse;
}

static uint32_t bc7_try_mode6(const uint8_t rgba[64], bool opaque, uint8_t out[16]) {
  float fe0[4], fe1[4];
  bc7_fit_subset_endpoints(rgba, 0xFFFFu, opaque ? 3u : 4u, fe0, fe1);

  uint8_t idx[16];
  for (int pass = 0; pass < 2; pass++) {
    uint32_t ie0[4], ie1[4];
    for (uint32_t c = 0u; c < 4u; c++) {
      ie0[c] = (uint32_t)(fe0[c] + 0.5f);
      ie1[c] = (uint32_t)(fe1[c] + 0.5f);
    }
    (void)bc7_assign_indices(rgba, 0xFFFFu, ie0, ie1, k_bc7_w4, 16u, opaque ? 3u : 4u, UINT32_MAX, idx);
    bc7_refine_lsq(rgba, 0xFFFFu, idx, k_bc7_w4, opaque ? 3u : 4u, fe0, fe1);
    if (opaque) { fe0[3] = 255.0f; fe1[3] = 255.0f; }
  }

  uint32_t best_sse = UINT32_MAX;
  uint32_t best_q0[4] = {0}, best_q1[4] = {0};
  uint32_t best_p0 = 0u, best_p1 = 0u;
  uint8_t best_idx[16];
  memset(best_idx, 0, sizeof(best_idx));

  for (uint32_t p0 = opaque ? 1u : 0u; p0 < 2u; p0++) {
    for (uint32_t p1 = opaque ? 1u : 0u; p1 < 2u; p1++) {
      uint32_t q0[4], q1[4], e0[4], e1[4];
      for (uint32_t c = 0u; c < 4u; c++) {
        q0[c] = (opaque && c == 3u) ? 127u : bc7_quant_7_p(fe0[c], p0);
        q1[c] = (opaque && c == 3u) ? 127u : bc7_quant_7_p(fe1[c], p1);
        e0[c] = (q0[c] << 1) | p0;
        e1[c] = (q1[c] << 1) | p1;
      }
      uint32_t sse = bc7_assign_indices(rgba, 0xFFFFu, e0, e1, k_bc7_w4, 16u, 4u, best_sse, idx);
      if (sse < best_sse) {
        best_sse = sse;
        best_p0 = p0; best_p1 = p1;
        memcpy(best_q0, q0, sizeof(q0));
        memcpy(best_q1, q1, sizeof(q1));
        memcpy(best_idx, idx, 16u);
      }
    }
  }

  if (best_idx[0] >= 8u) {
    for (uint32_t c = 0u; c < 4u; c++) {
      uint32_t t = best_q0[c]; best_q0[c] = best_q1[c]; best_q1[c] = t;
    }
    uint32_t tp = best_p0; best_p0 = best_p1; best_p1 = tp;
    for (uint32_t i = 0u; i < 16u; i++) best_idx[i] = (uint8_t)(15u - best_idx[i]);
  }

  bc7_writer_t bw = {0ULL, 0ULL, 0u};
  bc7_put_bits(&bw, 0x40u, 7u); /* Mode 6 */
  for (uint32_t c = 0u; c < 4u; c++) {
    bc7_put_bits(&bw, best_q0[c], 7u);
    bc7_put_bits(&bw, best_q1[c], 7u);
  }
  bc7_put_bits(&bw, best_p0, 1u);
  bc7_put_bits(&bw, best_p1, 1u);
  bc7_put_bits(&bw, best_idx[0], 3u);
  for (uint32_t i = 1u; i < 16u; i++) bc7_put_bits(&bw, best_idx[i], 4u);
  bc7_writer_finish(&bw, out);
  return best_sse;
}

static uint32_t bc7_try_mode5(const uint8_t rgba[64], uint8_t out[16]) {
  float fe0[4], fe1[4];
  bc7_fit_subset_endpoints(rgba, 0xFFFFu, 3u, fe0, fe1);
  uint8_t cidx[16];
  uint32_t ie0[4], ie1[4];
  for (uint32_t c = 0u; c < 3u; c++) {
    ie0[c] = (uint32_t)(fe0[c] + 0.5f);
    ie1[c] = (uint32_t)(fe1[c] + 0.5f);
  }
  ie0[3] = 255u; ie1[3] = 255u;
  (void)bc7_assign_indices(rgba, 0xFFFFu, ie0, ie1, k_bc7_w2, 4u, 3u, UINT32_MAX, cidx);
  bc7_refine_lsq(rgba, 0xFFFFu, cidx, k_bc7_w2, 3u, fe0, fe1);

  uint32_t q0[3], q1[3], ce0[4] = {0}, ce1[4] = {0};
  for (uint32_t c = 0u; c < 3u; c++) {
    q0[c] = bc7_quant_bits(fe0[c], 7u);
    q1[c] = bc7_quant_bits(fe1[c], 7u);
    ce0[c] = bc7_exp7(q0[c]);
    ce1[c] = bc7_exp7(q1[c]);
  }
  uint32_t sse = bc7_assign_indices(rgba, 0xFFFFu, ce0, ce1, k_bc7_w2, 4u, 3u, UINT32_MAX, cidx);
  if (cidx[0] >= 2u) {
    for (uint32_t c = 0u; c < 3u; c++) {
      uint32_t t = q0[c]; q0[c] = q1[c]; q1[c] = t;
    }
    for (uint32_t i = 0u; i < 16u; i++) cidx[i] = (uint8_t)(3u - cidx[i]);
  }

  uint32_t amin = 255u, amax = 0u;
  for (uint32_t i = 0u; i < 16u; i++) {
    uint32_t a = rgba[i * 4u + 3u];
    if (a < amin) amin = a;
    if (a > amax) amax = a;
  }
  uint8_t aidx[16];
  uint32_t apal[4];
  for (uint32_t k = 0u; k < 4u; k++) apal[k] = bc7_interp_u8(amin, amax, k_bc7_w2[k]);
  for (uint32_t i = 0u; i < 16u; i++) {
    uint32_t a = rgba[i * 4u + 3u];
    uint32_t best_k = 0u, best_e = UINT32_MAX;
    for (uint32_t k = 0u; k < 4u; k++) {
      int32_t diff = (int32_t)a - (int32_t)apal[k];
      uint32_t e = (uint32_t)(diff * diff);
      if (e < best_e) { best_e = e; best_k = k; }
    }
    aidx[i] = (uint8_t)best_k;
    sse += best_e;
  }
  if (aidx[0] >= 2u) {
    uint32_t t = amin; amin = amax; amax = t;
    for (uint32_t i = 0u; i < 16u; i++) aidx[i] = (uint8_t)(3u - aidx[i]);
  }

  bc7_writer_t bw = {0ULL, 0ULL, 0u};
  bc7_put_bits(&bw, 0x20u, 6u);
  bc7_put_bits(&bw, 0u, 2u);
  for (uint32_t c = 0u; c < 3u; c++) {
    bc7_put_bits(&bw, q0[c], 7u);
    bc7_put_bits(&bw, q1[c], 7u);
  }
  bc7_put_bits(&bw, amin, 8u);
  bc7_put_bits(&bw, amax, 8u);
  bc7_put_bits(&bw, cidx[0], 1u);
  for (uint32_t i = 1u; i < 16u; i++) bc7_put_bits(&bw, cidx[i], 2u);
  bc7_put_bits(&bw, aidx[0], 1u);
  for (uint32_t i = 1u; i < 16u; i++) bc7_put_bits(&bw, aidx[i], 2u);
  bc7_writer_finish(&bw, out);
  return sse;
}

/* Rank top-4 candidate 2-subset partitions using exact integer between-subset variance score. */
static void bc7_rank_top_partitions(const uint8_t rgba[64], uint32_t n_ch, uint8_t top_idx[4]) {
  int32_t tot[4] = {0, 0, 0, 0};
  for (uint32_t i = 0u; i < 16u; i++) {
    tot[0] += rgba[i * 4u + 0u];
    tot[1] += rgba[i * 4u + 1u];
    tot[2] += rgba[i * 4u + 2u];
    if (n_ch > 3u) tot[3] += rgba[i * 4u + 3u];
  }
  double top_score[4] = {-1.0, -1.0, -1.0, -1.0};
  top_idx[0] = 0u; top_idx[1] = 1u; top_idx[2] = 2u; top_idx[3] = 3u;
  for (uint32_t pi = 0u; pi < 16u; pi++) {
    uint16_t pmask = k_bc7_fast_part_mask[pi];
    int32_t s[4] = {0, 0, 0, 0};
    uint32_t c1 = 0u;
    for (uint32_t i = 0u; i < 16u; i++) {
      if (((pmask >> i) & 1u) != 0u) {
        s[0] += rgba[i * 4u + 0u];
        s[1] += rgba[i * 4u + 1u];
        s[2] += rgba[i * 4u + 2u];
        if (n_ch > 3u) s[3] += rgba[i * 4u + 3u];
        c1++;
      }
    }
    uint32_t c0 = 16u - c1;
    int32_t r0 = tot[0] - s[0], r1 = tot[1] - s[1], r2 = tot[2] - s[2], r3 = tot[3] - s[3];
    double score =
        ((double)r0 * r0 + (double)r1 * r1 + (double)r2 * r2 + (double)r3 * r3) / (double)c0 +
        ((double)s[0] * s[0] + (double)s[1] * s[1] + (double)s[2] * s[2] + (double)s[3] * s[3]) /
            (double)c1;
    if (score > top_score[3]) {
      uint32_t ins = 3u;
      while (ins > 0u && score > top_score[ins - 1u]) {
        top_score[ins] = top_score[ins - 1u];
        top_idx[ins] = top_idx[ins - 1u];
        ins--;
      }
      top_score[ins] = score;
      top_idx[ins] = (uint8_t)pi;
    }
  }
}

static uint32_t bc7_try_mode1_opaque(const uint8_t rgba[64], uint32_t limit_sse, uint8_t out[16]) {
  uint32_t best_sse = limit_sse;
  bool improved = false;
  uint32_t best_part = 0u;
  uint32_t best_anchor = 15u;
  uint32_t best_q[4][3];
  uint32_t best_sp[2] = {0u, 0u};
  uint8_t best_idx[16];
  memset(best_q, 0, sizeof(best_q));
  memset(best_idx, 0, sizeof(best_idx));

  uint8_t top_parts[4];
  bc7_rank_top_partitions(rgba, 3u, top_parts);

  for (uint32_t ti = 0u; ti < 4u; ti++) {
    uint32_t pi = top_parts[ti];
    uint16_t pmask = k_bc7_fast_part_mask[pi];
    uint16_t smasks[2] = {(uint16_t)(~pmask), pmask};
    uint32_t q[4][3];
    uint32_t sp[2] = {0u, 0u};
    uint8_t idx[16];
    memset(idx, 0, sizeof(idx));
    uint32_t total_sse = 0u;

    for (uint32_t s = 0u; s < 2u; s++) {
      float fe0[4], fe1[4];
      bc7_fit_subset_endpoints(rgba, smasks[s], 3u, fe0, fe1);
      uint32_t ie0[4] = {(uint32_t)(fe0[0] + 0.5f), (uint32_t)(fe0[1] + 0.5f),
                         (uint32_t)(fe0[2] + 0.5f), 255u};
      uint32_t ie1[4] = {(uint32_t)(fe1[0] + 0.5f), (uint32_t)(fe1[1] + 0.5f),
                         (uint32_t)(fe1[2] + 0.5f), 255u};
      (void)bc7_assign_indices(rgba, smasks[s], ie0, ie1, k_bc7_w3, 8u, 3u, UINT32_MAX, idx);
      bc7_refine_lsq(rgba, smasks[s], idx, k_bc7_w3, 3u, fe0, fe1);

      uint32_t sub_best = UINT32_MAX;
      uint32_t bq0[3] = {0}, bq1[3] = {0}, bsp = 0u;
      uint8_t bidx[16];
      memcpy(bidx, idx, 16u);
      for (uint32_t p = 0u; p < 2u; p++) {
        uint32_t cq0[3], cq1[3], ce0[4] = {0, 0, 0, 255}, ce1[4] = {0, 0, 0, 255};
        for (uint32_t c = 0u; c < 3u; c++) {
          int32_t v0 = (int32_t)(fe0[c] * 127.0f / 255.0f + 0.5f);
          int32_t q6a = (v0 - (int32_t)p + 1) >> 1;
          if (q6a < 0) q6a = 0; else if (q6a > 63) q6a = 63;
          cq0[c] = (uint32_t)q6a;
          ce0[c] = bc7_exp7((cq0[c] << 1) | p);

          int32_t v1 = (int32_t)(fe1[c] * 127.0f / 255.0f + 0.5f);
          int32_t q6b = (v1 - (int32_t)p + 1) >> 1;
          if (q6b < 0) q6b = 0; else if (q6b > 63) q6b = 63;
          cq1[c] = (uint32_t)q6b;
          ce1[c] = bc7_exp7((cq1[c] << 1) | p);
        }
        uint8_t tidx[16];
        memcpy(tidx, idx, 16u);
        uint32_t ss = bc7_assign_indices(rgba, smasks[s], ce0, ce1, k_bc7_w3, 8u, 3u, sub_best, tidx);
        if (ss < sub_best) {
          sub_best = ss;
          bsp = p;
          memcpy(bq0, cq0, sizeof(cq0));
          memcpy(bq1, cq1, sizeof(cq1));
          memcpy(bidx, tidx, 16u);
        }
      }
      total_sse += sub_best;
      if (total_sse >= best_sse) break;
      sp[s] = bsp;
      memcpy(q[s * 2u], bq0, sizeof(bq0));
      memcpy(q[s * 2u + 1u], bq1, sizeof(bq1));
      memcpy(idx, bidx, 16u);
    }

    if (total_sse < best_sse) {
      best_sse = total_sse;
      improved = true;
      best_part = k_bc7_fast_part_id[pi];
      best_anchor = k_bc7_fast_part_anchor[pi];
      memcpy(best_q, q, sizeof(q));
      best_sp[0] = sp[0]; best_sp[1] = sp[1];
      memcpy(best_idx, idx, 16u);
      /* Anchor fixups per subset. */
      for (uint32_t s = 0u; s < 2u; s++) {
        uint32_t anc = (s == 0u) ? 0u : best_anchor;
        if (best_idx[anc] >= 4u) {
          for (uint32_t c = 0u; c < 3u; c++) {
            uint32_t t = best_q[s * 2u][c];
            best_q[s * 2u][c] = best_q[s * 2u + 1u][c];
            best_q[s * 2u + 1u][c] = t;
          }
          for (uint32_t i = 0u; i < 16u; i++) {
            if (((smasks[s] >> i) & 1u) != 0u) best_idx[i] = (uint8_t)(7u - best_idx[i]);
          }
        }
      }
    }
  }

  if (!improved) return limit_sse;

  bc7_writer_t bw = {0ULL, 0ULL, 0u};
  bc7_put_bits(&bw, 0x02u, 2u); /* Mode 1 */
  bc7_put_bits(&bw, best_part, 6u);
  for (uint32_t c = 0u; c < 3u; c++) {
    for (uint32_t e = 0u; e < 4u; e++) bc7_put_bits(&bw, best_q[e][c], 6u);
  }
  bc7_put_bits(&bw, best_sp[0], 1u);
  bc7_put_bits(&bw, best_sp[1], 1u);
  for (uint32_t i = 0u; i < 16u; i++) {
    bool is_anc = (i == 0u || i == best_anchor);
    bc7_put_bits(&bw, best_idx[i], is_anc ? 2u : 3u);
  }
  bc7_writer_finish(&bw, out);
  return best_sse;
}

static uint32_t bc7_try_mode7_rgba(const uint8_t rgba[64], uint32_t limit_sse, uint8_t out[16]) {
  uint32_t best_sse = limit_sse;
  bool improved = false;
  uint32_t best_part = 0u;
  uint32_t best_anchor = 15u;
  uint32_t best_q[4][4];
  uint32_t best_p[4] = {0u, 0u, 0u, 0u};
  uint8_t best_idx[16];
  memset(best_q, 0, sizeof(best_q));
  memset(best_idx, 0, sizeof(best_idx));

  uint8_t top_parts[4];
  bc7_rank_top_partitions(rgba, 4u, top_parts);

  for (uint32_t ti = 0u; ti < 4u; ti++) {
    uint32_t pi = top_parts[ti];
    uint16_t pmask = k_bc7_fast_part_mask[pi];
    uint16_t smasks[2] = {(uint16_t)(~pmask), pmask};
    uint32_t q[4][4];
    uint32_t pb[4] = {0u, 0u, 0u, 0u};
    uint8_t idx[16];
    memset(idx, 0, sizeof(idx));
    uint32_t total_sse = 0u;

    for (uint32_t s = 0u; s < 2u; s++) {
      float fe0[4], fe1[4];
      bc7_fit_subset_endpoints(rgba, smasks[s], 4u, fe0, fe1);
      uint32_t ie0[4], ie1[4];
      for (uint32_t c = 0u; c < 4u; c++) {
        ie0[c] = (uint32_t)(fe0[c] + 0.5f);
        ie1[c] = (uint32_t)(fe1[c] + 0.5f);
      }
      (void)bc7_assign_indices(rgba, smasks[s], ie0, ie1, k_bc7_w2, 4u, 4u, UINT32_MAX, idx);
      bc7_refine_lsq(rgba, smasks[s], idx, k_bc7_w2, 4u, fe0, fe1);

      uint32_t cq0[4], cq1[4], ce0[4], ce1[4];
      uint32_t p0_sum = 0u, p1_sum = 0u;
      for (uint32_t c = 0u; c < 4u; c++) {
        uint32_t q6a = bc7_quant_bits(fe0[c], 6u);
        uint32_t q6b = bc7_quant_bits(fe1[c], 6u);
        p0_sum += (q6a & 1u);
        p1_sum += (q6b & 1u);
      }
      uint32_t p0 = (p0_sum >= 2u) ? 1u : 0u;
      uint32_t p1 = (p1_sum >= 2u) ? 1u : 0u;
      for (uint32_t c = 0u; c < 4u; c++) {
        cq0[c] = bc7_quant_bits(fe0[c], 6u) >> 1;
        cq1[c] = bc7_quant_bits(fe1[c], 6u) >> 1;
        ce0[c] = bc7_exp6((cq0[c] << 1) | p0);
        ce1[c] = bc7_exp6((cq1[c] << 1) | p1);
      }
      uint32_t rem_lim = (best_sse > total_sse) ? (best_sse - total_sse) : 0u;
      uint32_t ss = bc7_assign_indices(rgba, smasks[s], ce0, ce1, k_bc7_w2, 4u, 4u, rem_lim, idx);
      total_sse += ss;
      if (total_sse >= best_sse) break;
      pb[s * 2u] = p0;
      pb[s * 2u + 1u] = p1;
      memcpy(q[s * 2u], cq0, sizeof(cq0));
      memcpy(q[s * 2u + 1u], cq1, sizeof(cq1));
    }

    if (total_sse < best_sse) {
      best_sse = total_sse;
      improved = true;
      best_part = k_bc7_fast_part_id[pi];
      best_anchor = k_bc7_fast_part_anchor[pi];
      memcpy(best_q, q, sizeof(q));
      memcpy(best_p, pb, sizeof(pb));
      memcpy(best_idx, idx, 16u);
      for (uint32_t s = 0u; s < 2u; s++) {
        uint32_t anc = (s == 0u) ? 0u : best_anchor;
        if (best_idx[anc] >= 2u) {
          for (uint32_t c = 0u; c < 4u; c++) {
            uint32_t t = best_q[s * 2u][c];
            best_q[s * 2u][c] = best_q[s * 2u + 1u][c];
            best_q[s * 2u + 1u][c] = t;
          }
          uint32_t tp = best_p[s * 2u];
          best_p[s * 2u] = best_p[s * 2u + 1u];
          best_p[s * 2u + 1u] = tp;
          for (uint32_t i = 0u; i < 16u; i++) {
            if (((smasks[s] >> i) & 1u) != 0u) best_idx[i] = (uint8_t)(3u - best_idx[i]);
          }
        }
      }
    }
  }

  if (!improved) return limit_sse;

  bc7_writer_t bw = {0ULL, 0ULL, 0u};
  bc7_put_bits(&bw, 0x80u, 8u); /* Mode 7 */
  bc7_put_bits(&bw, best_part, 6u);
  for (uint32_t c = 0u; c < 4u; c++) {
    for (uint32_t e = 0u; e < 4u; e++) bc7_put_bits(&bw, best_q[e][c], 5u);
  }
  for (uint32_t e = 0u; e < 4u; e++) bc7_put_bits(&bw, best_p[e], 1u);
  for (uint32_t i = 0u; i < 16u; i++) {
    bool is_anc = (i == 0u || i == best_anchor);
    bc7_put_bits(&bw, best_idx[i], is_anc ? 1u : 2u);
  }
  bc7_writer_finish(&bw, out);
  return best_sse;
}

void kido_astc_encode_bc7_block(const uint8_t rgba[64], uint8_t out_bc7[16]) {
  if (!rgba || !out_bc7) return;
  uint8_t r0 = rgba[0], g0 = rgba[1], b0 = rgba[2], a0 = rgba[3];
  bool is_const = true;
  bool opaque = (a0 == 255u);
  for (uint32_t i = 1u; i < 16u; i++) {
    uint8_t r = rgba[i * 4u + 0u];
    uint8_t g = rgba[i * 4u + 1u];
    uint8_t b = rgba[i * 4u + 2u];
    uint8_t a = rgba[i * 4u + 3u];
    if (r != r0 || g != g0 || b != b0 || a != a0) is_const = false;
    if (a != 255u) opaque = false;
  }
  if (is_const) {
    bc7_encode_const_mode5(r0, g0, b0, a0, out_bc7);
    return;
  }

  uint32_t best_sse = bc7_try_mode6(rgba, opaque, out_bc7);
  if (best_sse <= 192u) return;

  uint8_t cand[16];
  if (!opaque) {
    uint32_t m5_sse = bc7_try_mode5(rgba, cand);
    if (m5_sse < best_sse) {
      best_sse = m5_sse;
      memcpy(out_bc7, cand, 16u);
    }
    if (best_sse > 192u) {
      uint32_t m7_sse = bc7_try_mode7_rgba(rgba, best_sse, cand);
      if (m7_sse < best_sse) {
        memcpy(out_bc7, cand, 16u);
      }
    }
  } else {
    uint32_t m1_sse = bc7_try_mode1_opaque(rgba, best_sse, cand);
    if (m1_sse < best_sse) {
      memcpy(out_bc7, cand, 16u);
    }
  }
}

/* --- ASTC -> BC7 Region Transcoder (All 14 Footprints Including Non-4x4) --- */

bool kido_astc_transcode_region_bc7(uint32_t astc_mtl_format,
                                    const uint8_t *src,
                                    size_t src_bytes,
                                    uint64_t src_bytes_per_row,
                                    uint64_t src_bytes_per_image,
                                    uint8_t *dst_bc7,
                                    size_t dst_bytes,
                                    uint64_t dst_bytes_per_row,
                                    uint64_t dst_bytes_per_image,
                                    uint32_t width,
                                    uint32_t height,
                                    uint32_t depth) {
  uint32_t bw = 0u, bh = 0u;
  if (!kido_astc_block_dims(astc_mtl_format, &bw, &bh)) return false;
  if (!src || !dst_bc7 || width == 0u || height == 0u || depth == 0u) return false;

  uint64_t abx = ((uint64_t)width + bw - 1ULL) / bw;
  uint64_t aby = ((uint64_t)height + bh - 1ULL) / bh;
  uint64_t bbx = ((uint64_t)width + 3ULL) / 4ULL;
  uint64_t bby = ((uint64_t)height + 3ULL) / 4ULL;
  if (abx > UINT64_MAX / 16ULL || bbx > UINT64_MAX / 16ULL) return false;
  uint64_t src_min_row = abx * 16ULL;
  uint64_t dst_min_row = bbx * 16ULL;

  uint64_t src_bpr = 0ULL, src_bpi = 0ULL;
  uint64_t dst_bpr = 0ULL, dst_bpi = 0ULL;
  if (!astc_validate_region_bounds(src_min_row, aby, depth, src_bytes_per_row, src_bytes_per_image,
                                   src_bytes, &src_bpr, &src_bpi) ||
      !astc_validate_region_bounds(dst_min_row, bby, depth, dst_bytes_per_row, dst_bytes_per_image,
                                   dst_bytes, &dst_bpr, &dst_bpi)) {
    return false;
  }

  bool is_srgb = kido_astc_is_srgb(astc_mtl_format);

  /* Fast zero-alloc 1:1 path for 4x4 ASTC -> 4x4 BC7 with repeated-block cache. */
  if (bw == 4u && bh == 4u) {
    uint8_t blk_px[64];
    uint8_t prev_astc[16];
    uint8_t prev_bc7[16];
    bool have_prev = false;
    for (uint32_t z = 0u; z < depth; z++) {
      uint64_t sz = (uint64_t)z * src_bpi;
      uint64_t dz = (uint64_t)z * dst_bpi;
      for (uint64_t by = 0ULL; by < bby; by++) {
        uint64_t py = by * 4ULL;
        uint32_t valid_h = (uint32_t)((height - py < 4ULL) ? (height - py) : 4ULL);
        for (uint64_t bx = 0ULL; bx < bbx; bx++) {
          uint64_t px = bx * 4ULL;
          uint32_t valid_w = (uint32_t)((width - px < 4ULL) ? (width - px) : 4ULL);
          const uint8_t *sblk = src + sz + by * src_bpr + bx * 16ULL;
          uint8_t *dblk = dst_bc7 + dz + by * dst_bpr + bx * 16ULL;
          if (valid_w == 4u && valid_h == 4u) {
            if (have_prev && memcmp(sblk, prev_astc, 16u) == 0) {
              memcpy(dblk, prev_bc7, 16u);
              continue;
            }
            kido_astc_decode_block(sblk, 4u, 4u, is_srgb, blk_px);
            kido_astc_encode_bc7_block(blk_px, dblk);
            memcpy(prev_astc, sblk, 16u);
            memcpy(prev_bc7, dblk, 16u);
            have_prev = true;
          } else {
            kido_astc_decode_block(sblk, 4u, 4u, is_srgb, blk_px);
            for (uint32_t ry = 0u; ry < 4u; ry++) {
              uint32_t sy = (ry < valid_h) ? ry : (valid_h - 1u);
              for (uint32_t rx = 0u; rx < 4u; rx++) {
                uint32_t sx = (rx < valid_w) ? rx : (valid_w - 1u);
                if (rx >= valid_w || ry >= valid_h) {
                  memcpy(blk_px + (ry * 4u + rx) * 4u, blk_px + (sy * 4u + sx) * 4u, 4u);
                }
              }
            }
            kido_astc_encode_bc7_block(blk_px, dblk);
          }
        }
      }
    }
    return true;
  }

  /* General streaming-band path for non-4x4 ASTC footprints (5x4 .. 12x12 -> 4x4 BC7).
   * Caches at most 2 ASTC block rows in RAM (width * 24 * 4 bytes max). */
  if (width > UINT32_MAX / (4u * 24u)) return false;
  uint32_t row_stride = width * 4u;
  uint32_t band_h = bh * 2u;
  uint8_t *band = (uint8_t *)malloc((size_t)row_stride * band_h);
  if (!band) return false;
  uint8_t tmp_blk[KIDO_ASTC_MAX_BLOCK_PIXELS * 4u];
  uint8_t bc7_in[64];

  for (uint32_t z = 0u; z < depth; z++) {
    uint64_t sz = (uint64_t)z * src_bpi;
    uint64_t dz = (uint64_t)z * dst_bpi;
    uint64_t loaded_row[2] = {UINT64_MAX, UINT64_MAX};

    for (uint64_t by = 0ULL; by < bby; by++) {
      uint64_t py0 = by * 4ULL;
      uint64_t py1 = (py0 + 3ULL < (uint64_t)height) ? (py0 + 3ULL) : ((uint64_t)height - 1ULL);
      uint64_t ay0 = py0 / bh;
      uint64_t ay1 = py1 / bh;

      for (uint64_t ay = ay0; ay <= ay1; ay++) {
        uint32_t slot = (uint32_t)(ay & 1ULL);
        if (loaded_row[slot] == ay) continue;
        uint8_t *slot_base = band + (size_t)slot * bh * row_stride;
        uint64_t base_y = ay * bh;
        uint32_t copy_h = (uint32_t)((height - base_y < bh) ? (height - base_y) : bh);
        uint64_t srow = sz + ay * src_bpr;
        for (uint64_t ax = 0ULL; ax < abx; ax++) {
          uint64_t base_x = ax * bw;
          uint32_t copy_w = (uint32_t)((width - base_x < bw) ? (width - base_x) : bw);
          kido_astc_decode_block(src + srow + ax * 16ULL, bw, bh, is_srgb, tmp_blk);
          size_t copy_bytes = (size_t)copy_w * 4u;
          for (uint32_t ry = 0u; ry < copy_h; ry++) {
            memcpy(slot_base + (size_t)ry * row_stride + base_x * 4ULL,
                   tmp_blk + (size_t)ry * bw * 4u,
                   copy_bytes);
          }
        }
        loaded_row[slot] = ay;
      }

      for (uint64_t bx = 0ULL; bx < bbx; bx++) {
        uint64_t px0 = bx * 4ULL;
        for (uint32_t ry = 0u; ry < 4u; ry++) {
          uint64_t y = py0 + ry;
          if (y >= (uint64_t)height) y = (uint64_t)height - 1ULL;
          uint64_t ay = y / bh;
          uint32_t slot = (uint32_t)(ay & 1ULL);
          uint32_t local_y = (uint32_t)(y - ay * bh);
          const uint8_t *sline = band + ((size_t)slot * bh + local_y) * row_stride;
          for (uint32_t rx = 0u; rx < 4u; rx++) {
            uint64_t x = px0 + rx;
            if (x >= (uint64_t)width) x = (uint64_t)width - 1ULL;
            memcpy(bc7_in + (ry * 4u + rx) * 4u, sline + x * 4ULL, 4u);
          }
        }
        kido_astc_encode_bc7_block(bc7_in, dst_bc7 + dz + by * dst_bpr + bx * 16ULL);
      }
    }
  }
  free(band);
  return true;
}

/* --- Compact Compressed ASTC Shadow Store --- */

typedef struct {
  uint8_t *data;
  uint8_t *written; /* 1-bit-per-block bitmap distinguishing written vs untouched blocks */
  uint64_t bytes;
  uint64_t written_bytes;
  uint64_t total_blocks;
  uint64_t written_blocks;
  bool dirty;
} astc_shadow_sub_t;

static inline bool astc_bit_get(const uint8_t *bm, uint64_t idx) {
  return bm && ((bm[idx >> 3] >> (idx & 7u)) & 1u) != 0u;
}

static inline void astc_bit_set(uint8_t *bm, uint64_t idx, uint64_t *written_cnt) {
  uint8_t mask = (uint8_t)(1u << (idx & 7u));
  if ((bm[idx >> 3] & mask) == 0u) {
    bm[idx >> 3] |= mask;
    if (written_cnt) (*written_cnt)++;
  }
}

static inline void astc_bit_assign(uint8_t *bm, uint64_t idx, bool val, uint64_t *written_cnt) {
  uint8_t mask = (uint8_t)(1u << (idx & 7u));
  bool prev = (bm[idx >> 3] & mask) != 0u;
  if (val && !prev) {
    bm[idx >> 3] |= mask;
    if (written_cnt) (*written_cnt)++;
  } else if (!val && prev) {
    bm[idx >> 3] &= (uint8_t)~mask;
    if (written_cnt && *written_cnt > 0ULL) (*written_cnt)--;
  }
}

struct kido_astc_shadow {
  uint32_t mtl_format;
  uint32_t block_w;
  uint32_t block_h;
  uint32_t width;
  uint32_t height;
  uint32_t depth;
  uint32_t mip_levels;
  uint32_t array_layers;
  bool is_3d;
  uint64_t total_allocated;
  uint32_t dirty_mip_mask;
  uint32_t dirty_mip_counts[16];
  astc_shadow_sub_t *subs; /* array_layers * mip_levels */
};

static inline uint32_t astc_mip_dim(uint32_t base, uint32_t mip) {
  uint32_t v = (mip < 32u) ? (base >> mip) : 0u;
  return v ? v : 1u;
}

kido_astc_shadow_t *kido_astc_shadow_create(uint32_t astc_mtl_format,
                                            uint32_t width,
                                            uint32_t height,
                                            uint32_t depth,
                                            uint32_t mip_levels,
                                            uint32_t array_layers,
                                            bool is_3d) {
  uint32_t bw = 0u, bh = 0u;
  if (!kido_astc_block_dims(astc_mtl_format, &bw, &bh)) return NULL;
  if (width == 0u || height == 0u || depth == 0u ||
      width > 16384u || height > 16384u || depth > 2048u ||
      mip_levels == 0u || mip_levels > 16u ||
      array_layers == 0u || array_layers > 2048u) {
    return NULL;
  }
  if (is_3d && array_layers != 1u) return NULL;
  if (!is_3d && depth != 1u) return NULL;
  size_t n_subs = (size_t)array_layers * (size_t)mip_levels;
  if (n_subs == 0u || n_subs > 32768u) return NULL;

  kido_astc_shadow_t *sh = (kido_astc_shadow_t *)calloc(1u, sizeof(*sh));
  if (!sh) return NULL;
  sh->subs = (astc_shadow_sub_t *)calloc(n_subs, sizeof(*sh->subs));
  if (!sh->subs) {
    free(sh);
    return NULL;
  }
  sh->mtl_format = astc_mtl_format;
  sh->block_w = bw;
  sh->block_h = bh;
  sh->width = width;
  sh->height = height;
  sh->depth = depth;
  sh->mip_levels = mip_levels;
  sh->array_layers = array_layers;
  sh->is_3d = is_3d;
  return sh;
}

void kido_astc_shadow_destroy(kido_astc_shadow_t *sh) {
  if (!sh) return;
  size_t n_subs = (size_t)sh->array_layers * (size_t)sh->mip_levels;
  if (sh->subs) {
    for (size_t i = 0u; i < n_subs; i++) {
      free(sh->subs[i].data);
      free(sh->subs[i].written);
    }
    free(sh->subs);
  }
  free(sh);
}

uint64_t kido_astc_shadow_allocated_bytes(const kido_astc_shadow_t *sh) {
  return sh ? sh->total_allocated : 0ULL;
}

uint32_t kido_astc_shadow_dirty_mip_mask(const kido_astc_shadow_t *sh) {
  return sh ? sh->dirty_mip_mask : 0u;
}

bool kido_astc_shadow_subimg_dims(const kido_astc_shadow_t *sh,
                                  uint32_t mip,
                                  uint32_t *out_w,
                                  uint32_t *out_h,
                                  uint32_t *out_d,
                                  uint64_t *out_bpr,
                                  uint64_t *out_bpi,
                                  uint64_t *out_total_bytes) {
  if (!sh || mip >= sh->mip_levels) return false;
  uint32_t mw = astc_mip_dim(sh->width, mip);
  uint32_t mh = astc_mip_dim(sh->height, mip);
  uint32_t md = sh->is_3d ? astc_mip_dim(sh->depth, mip) : 1u;
  uint64_t bx = ((uint64_t)mw + sh->block_w - 1ULL) / sh->block_w;
  uint64_t by = ((uint64_t)mh + sh->block_h - 1ULL) / sh->block_h;
  if (bx > UINT64_MAX / 16ULL) return false;
  uint64_t bpr = bx * 16ULL;
  if (by > UINT64_MAX / bpr) return false;
  uint64_t bpi = bpr * by;
  if ((uint64_t)md > UINT64_MAX / bpi) return false;
  uint64_t total = bpi * (uint64_t)md;
  if (out_w) *out_w = mw;
  if (out_h) *out_h = mh;
  if (out_d) *out_d = md;
  if (out_bpr) *out_bpr = bpr;
  if (out_bpi) *out_bpi = bpi;
  if (out_total_bytes) *out_total_bytes = total;
  return true;
}

static bool astc_shadow_validate_box(const kido_astc_shadow_t *sh,
                                     uint32_t slice,
                                     uint32_t mip,
                                     uint32_t ox,
                                     uint32_t oy,
                                     uint32_t oz,
                                     uint32_t w,
                                     uint32_t h,
                                     uint32_t d,
                                     uint64_t *out_sub_bpr,
                                     uint64_t *out_sub_bpi,
                                     uint64_t *out_sub_total) {
  if (!sh || slice >= sh->array_layers || mip >= sh->mip_levels || w == 0u || h == 0u || d == 0u) {
    return false;
  }
  uint32_t mw = 0u, mh = 0u, md = 0u;
  if (!kido_astc_shadow_subimg_dims(sh, mip, &mw, &mh, &md, out_sub_bpr, out_sub_bpi,
                                    out_sub_total)) {
    return false;
  }
  if (ox > mw || w > mw - ox || oy > mh || h > mh - oy || oz > md || d > md - oz) return false;
  if ((ox % sh->block_w) != 0u || (oy % sh->block_h) != 0u) return false;
  if ((ox + w < mw && (w % sh->block_w) != 0u) || (oy + h < mh && (h % sh->block_h) != 0u)) {
    return false;
  }
  return true;
}

static bool astc_shadow_ensure_sub(kido_astc_shadow_t *sh,
                                   uint32_t slice,
                                   uint32_t mip,
                                   uint64_t sub_total,
                                   uint64_t max_total_bytes,
                                   uint64_t *out_delta_bytes) {
  if (out_delta_bytes) *out_delta_bytes = 0ULL;
  astc_shadow_sub_t *sub = &sh->subs[(size_t)slice * sh->mip_levels + mip];
  if (sub->data) return true;
  uint64_t total_blocks = sub_total / 16ULL;
  uint64_t bm_bytes = (total_blocks + 7ULL) / 8ULL;
  if (sub_total == 0ULL || bm_bytes == 0ULL || sub_total > UINT64_MAX - bm_bytes) {
    return false;
  }
  uint64_t alloc_total = sub_total + bm_bytes;
  if (alloc_total > (uint64_t)SIZE_MAX) return false;
  if (max_total_bytes != KIDO_ASTC_SHADOW_NO_LIMIT &&
      (alloc_total > max_total_bytes || sh->total_allocated > max_total_bytes - alloc_total)) {
    return false;
  }
  uint8_t *buf = (uint8_t *)calloc(1u, (size_t)sub_total);
  uint8_t *bm = (uint8_t *)calloc(1u, (size_t)bm_bytes);
  if (!buf || !bm) {
    free(buf);
    free(bm);
    return false;
  }
  sub->data = buf;
  sub->written = bm;
  sub->bytes = sub_total;
  sub->written_bytes = bm_bytes;
  sub->total_blocks = total_blocks;
  sub->written_blocks = 0ULL;
  sh->total_allocated += alloc_total;
  if (out_delta_bytes) *out_delta_bytes = alloc_total;
  return true;
}

bool kido_astc_shadow_write_region(kido_astc_shadow_t *sh,
                                   uint32_t slice,
                                   uint32_t mip,
                                   uint32_t ox,
                                   uint32_t oy,
                                   uint32_t oz,
                                   uint32_t w,
                                   uint32_t h,
                                   uint32_t d,
                                   const uint8_t *src,
                                   size_t src_bytes,
                                   uint64_t src_bpr_in,
                                   uint64_t src_bpi_in,
                                   uint64_t max_total_bytes,
                                   uint64_t *out_delta_bytes) {
  if (out_delta_bytes) *out_delta_bytes = 0ULL;
  if (!sh || !src) return false;
  uint64_t sub_bpr = 0ULL, sub_bpi = 0ULL, sub_total = 0ULL;
  if (!astc_shadow_validate_box(sh, slice, mip, ox, oy, oz, w, h, d, &sub_bpr, &sub_bpi,
                                &sub_total)) {
    return false;
  }
  uint64_t bx = ((uint64_t)w + sh->block_w - 1ULL) / sh->block_w;
  uint64_t by = ((uint64_t)h + sh->block_h - 1ULL) / sh->block_h;
  uint64_t row_bytes = bx * 16ULL;
  uint64_t src_bpr = 0ULL, src_bpi = 0ULL;
  if (!astc_validate_region_bounds(row_bytes, by, d, src_bpr_in, src_bpi_in, src_bytes,
                                   &src_bpr, &src_bpi)) {
    return false;
  }
  if (!astc_shadow_ensure_sub(sh, slice, mip, sub_total, max_total_bytes, out_delta_bytes)) {
    return false;
  }
  astc_shadow_sub_t *sub = &sh->subs[(size_t)slice * sh->mip_levels + mip];
  uint64_t ox_blk = (uint64_t)ox / sh->block_w;
  uint64_t oy_blk = (uint64_t)oy / sh->block_h;
  uint64_t sub_bx = sub_bpr / 16ULL;
  uint64_t sub_bpi_blks = sub_bpi / 16ULL;
  for (uint32_t z = 0u; z < d; z++) {
    uint64_t sz = (uint64_t)z * src_bpi;
    uint64_t dz = (uint64_t)(oz + z) * sub_bpi;
    uint64_t dz_blk = (uint64_t)(oz + z) * sub_bpi_blks;
    for (uint64_t y = 0ULL; y < by; y++) {
      memcpy(sub->data + dz + (oy_blk + y) * sub_bpr + ox_blk * 16ULL,
             src + sz + y * src_bpr,
             (size_t)row_bytes);
      uint64_t row_blk = dz_blk + (oy_blk + y) * sub_bx + ox_blk;
      for (uint64_t x = 0ULL; x < bx; x++) {
        astc_bit_set(sub->written, row_blk + x, &sub->written_blocks);
      }
    }
  }
  return true;
}

bool kido_astc_shadow_read_region(const kido_astc_shadow_t *sh,
                                  uint32_t slice,
                                  uint32_t mip,
                                  uint32_t ox,
                                  uint32_t oy,
                                  uint32_t oz,
                                  uint32_t w,
                                  uint32_t h,
                                  uint32_t d,
                                  uint8_t *dst,
                                  size_t dst_bytes,
                                  uint64_t dst_bpr_in,
                                  uint64_t dst_bpi_in) {
  if (!sh || !dst) return false;
  uint64_t sub_bpr = 0ULL, sub_bpi = 0ULL, sub_total = 0ULL;
  if (!astc_shadow_validate_box(sh, slice, mip, ox, oy, oz, w, h, d, &sub_bpr, &sub_bpi,
                                &sub_total)) {
    return false;
  }
  uint64_t bx = ((uint64_t)w + sh->block_w - 1ULL) / sh->block_w;
  uint64_t by = ((uint64_t)h + sh->block_h - 1ULL) / sh->block_h;
  uint64_t row_bytes = bx * 16ULL;
  uint64_t dst_bpr = 0ULL, dst_bpi = 0ULL;
  if (!astc_validate_region_bounds(row_bytes, by, d, dst_bpr_in, dst_bpi_in, dst_bytes,
                                   &dst_bpr, &dst_bpi)) {
    return false;
  }
  const astc_shadow_sub_t *sub = &sh->subs[(size_t)slice * sh->mip_levels + mip];
  uint64_t ox_blk = (uint64_t)ox / sh->block_w;
  uint64_t oy_blk = (uint64_t)oy / sh->block_h;
  for (uint32_t z = 0u; z < d; z++) {
    uint64_t dz = (uint64_t)z * dst_bpi;
    uint64_t sz = (uint64_t)(oz + z) * sub_bpi;
    for (uint64_t y = 0ULL; y < by; y++) {
      uint8_t *dst_row = dst + dz + y * dst_bpr;
      if (sub->data) {
        memcpy(dst_row, sub->data + sz + (oy_blk + y) * sub_bpr + ox_blk * 16ULL, (size_t)row_bytes);
      } else {
        memset(dst_row, 0, (size_t)row_bytes);
      }
    }
  }
  return true;
}

bool kido_astc_shadow_copy_region(kido_astc_shadow_t *dst,
                                  uint32_t dst_slice,
                                  uint32_t dst_mip,
                                  uint32_t dx,
                                  uint32_t dy,
                                  uint32_t dz,
                                  const kido_astc_shadow_t *src,
                                  uint32_t src_slice,
                                  uint32_t src_mip,
                                  uint32_t sx,
                                  uint32_t sy,
                                  uint32_t sz,
                                  uint32_t w,
                                  uint32_t h,
                                  uint32_t d,
                                  uint64_t max_total_bytes,
                                  uint64_t *out_delta_bytes) {
  if (out_delta_bytes) *out_delta_bytes = 0ULL;
  if (!dst || !src || dst->block_w != src->block_w || dst->block_h != src->block_h) return false;
  uint64_t dbpr = 0ULL, dbpi = 0ULL, dtotal = 0ULL;
  uint64_t sbpr = 0ULL, sbpi = 0ULL, stotal = 0ULL;
  if (!astc_shadow_validate_box(dst, dst_slice, dst_mip, dx, dy, dz, w, h, d,
                                &dbpr, &dbpi, &dtotal) ||
      !astc_shadow_validate_box(src, src_slice, src_mip, sx, sy, sz, w, h, d,
                                &sbpr, &sbpi, &stotal)) {
    return false;
  }
  const astc_shadow_sub_t *ssub = &src->subs[(size_t)src_slice * src->mip_levels + src_mip];
  astc_shadow_sub_t *dsub = &dst->subs[(size_t)dst_slice * dst->mip_levels + dst_mip];
  if (!ssub->data && !dsub->data) return true;
  if (!astc_shadow_ensure_sub(dst, dst_slice, dst_mip, dtotal, max_total_bytes, out_delta_bytes)) {
    return false;
  }
  uint64_t bx = ((uint64_t)w + dst->block_w - 1ULL) / dst->block_w;
  uint64_t by = ((uint64_t)h + dst->block_h - 1ULL) / dst->block_h;
  uint64_t row_bytes = bx * 16ULL;
  uint64_t sx_blk = (uint64_t)sx / src->block_w;
  uint64_t sy_blk = (uint64_t)sy / src->block_h;
  uint64_t dx_blk = (uint64_t)dx / dst->block_w;
  uint64_t dy_blk = (uint64_t)dy / dst->block_h;

  /* Handle self-overlapping copies cleanly using memmove and reverse iteration when needed. */
  bool same_sub = (dsub == ssub);
  uint64_t s_bx = sbpr / 16ULL, s_bpi_blks = sbpi / 16ULL;
  uint64_t d_bx = dbpr / 16ULL, d_bpi_blks = dbpi / 16ULL;
  for (uint32_t zi = 0u; zi < d; zi++) {
    uint32_t z = (same_sub && dz > sz) ? (d - 1u - zi) : zi;
    uint64_t s_zoff = (uint64_t)(sz + z) * sbpi;
    uint64_t d_zoff = (uint64_t)(dz + z) * dbpi;
    uint64_t s_zblk = (uint64_t)(sz + z) * s_bpi_blks;
    uint64_t d_zblk = (uint64_t)(dz + z) * d_bpi_blks;
    for (uint64_t yi = 0ULL; yi < by; yi++) {
      uint64_t y = (same_sub && dz == sz && dy > sy) ? (by - 1ULL - yi) : yi;
      uint8_t *dst_row = dsub->data + d_zoff + (dy_blk + y) * dbpr + dx_blk * 16ULL;
      uint64_t d_rblk = d_zblk + (dy_blk + y) * d_bx + dx_blk;
      if (ssub->data) {
        const uint8_t *src_row = ssub->data + s_zoff + (sy_blk + y) * sbpr + sx_blk * 16ULL;
        uint64_t s_rblk = s_zblk + (sy_blk + y) * s_bx + sx_blk;
        memmove(dst_row, src_row, (size_t)row_bytes);
        bool rev_x = (same_sub && dz == sz && dy == sy && dx > sx);
        for (uint64_t xi = 0ULL; xi < bx; xi++) {
          uint64_t x = rev_x ? (bx - 1ULL - xi) : xi;
          bool wbit = astc_bit_get(ssub->written, s_rblk + x);
          astc_bit_assign(dsub->written, d_rblk + x, wbit, &dsub->written_blocks);
        }
      } else {
        memset(dst_row, 0, (size_t)row_bytes);
        for (uint64_t x = 0ULL; x < bx; x++) {
          astc_bit_assign(dsub->written, d_rblk + x, false, &dsub->written_blocks);
        }
      }
    }
  }
  return true;
}

const uint8_t *kido_astc_shadow_get_subimg(const kido_astc_shadow_t *sh,
                                           uint32_t slice,
                                           uint32_t mip,
                                           uint64_t *out_bytes,
                                           uint64_t *out_bpr,
                                           uint64_t *out_bpi,
                                           bool *out_dirty) {
  if (out_bytes) *out_bytes = 0ULL;
  if (out_bpr) *out_bpr = 0ULL;
  if (out_bpi) *out_bpi = 0ULL;
  if (out_dirty) *out_dirty = false;
  if (!sh || slice >= sh->array_layers || mip >= sh->mip_levels) return NULL;
  uint64_t bpr = 0ULL, bpi = 0ULL, total = 0ULL;
  if (!kido_astc_shadow_subimg_dims(sh, mip, NULL, NULL, NULL, &bpr, &bpi, &total)) return NULL;
  const astc_shadow_sub_t *sub = &sh->subs[(size_t)slice * sh->mip_levels + mip];
  if (out_bytes) *out_bytes = sub->data ? sub->bytes : 0ULL;
  if (out_bpr) *out_bpr = bpr;
  if (out_bpi) *out_bpi = bpi;
  if (out_dirty) *out_dirty = sub->dirty;
  return sub->data;
}

bool kido_astc_shadow_subimg_has_unwritten(const kido_astc_shadow_t *sh,
                                           uint32_t slice,
                                           uint32_t mip) {
  if (!sh || slice >= sh->array_layers || mip >= sh->mip_levels) return false;
  const astc_shadow_sub_t *sub = &sh->subs[(size_t)slice * sh->mip_levels + mip];
  return sub->data != NULL && sub->written_blocks < sub->total_blocks;
}

bool kido_astc_shadow_copy_subimg_for_hw(const kido_astc_shadow_t *sh,
                                         uint32_t slice,
                                         uint32_t mip,
                                         uint8_t *dst,
                                         size_t dst_bytes) {
  if (!sh || !dst || slice >= sh->array_layers || mip >= sh->mip_levels) return false;
  const astc_shadow_sub_t *sub = &sh->subs[(size_t)slice * sh->mip_levels + mip];
  if (!sub->data || (uint64_t)dst_bytes < sub->bytes) return false;
  memcpy(dst, sub->data, (size_t)sub->bytes);
  if (sub->written_blocks == sub->total_blocks) return true;
  static const uint8_t k_transparent_void[16] = {
      0xFCu, 0xFDu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
      0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
  };
  for (uint64_t b = 0ULL; b < sub->total_blocks; b++) {
    if (!astc_bit_get(sub->written, b)) {
      memcpy(dst + b * 16ULL, k_transparent_void, 16u);
    }
  }
  return true;
}

bool kido_astc_shadow_set_subimg_dirty(kido_astc_shadow_t *sh,
                                       uint32_t slice,
                                       uint32_t mip,
                                       bool dirty) {
  if (!sh || slice >= sh->array_layers || mip >= sh->mip_levels) return false;
  astc_shadow_sub_t *sub = &sh->subs[(size_t)slice * sh->mip_levels + mip];
  if (sub->dirty == dirty) return true;
  sub->dirty = dirty;
  if (dirty) {
    sh->dirty_mip_counts[mip]++;
    sh->dirty_mip_mask |= (1u << mip);
  } else if (sh->dirty_mip_counts[mip] > 0u) {
    sh->dirty_mip_counts[mip]--;
    if (sh->dirty_mip_counts[mip] == 0u) {
      sh->dirty_mip_mask &= ~(1u << mip);
    }
  }
  return true;
}

bool kido_astc_shadow_decode_subrect_rgba8(const kido_astc_shadow_t *sh,
                                           uint32_t slice,
                                           uint32_t mip,
                                           uint32_t ox,
                                           uint32_t oy,
                                           uint32_t oz,
                                           uint32_t w,
                                           uint32_t h,
                                           uint32_t d,
                                           uint8_t *dst,
                                           size_t dst_bytes,
                                           uint64_t dst_bpr_in,
                                           uint64_t dst_bpi_in) {
  if (!sh || !dst || slice >= sh->array_layers || mip >= sh->mip_levels ||
      w == 0u || h == 0u || d == 0u) {
    return false;
  }
  uint32_t mw = 0u, mh = 0u, md = 0u;
  uint64_t sub_bpr = 0ULL, sub_bpi = 0ULL, sub_total = 0ULL;
  if (!kido_astc_shadow_subimg_dims(sh, mip, &mw, &mh, &md, &sub_bpr, &sub_bpi, &sub_total)) {
    return false;
  }
  if (ox > mw || w > mw - ox || oy > mh || h > mh - oy || oz > md || d > md - oz) return false;
  uint64_t dst_bpr = 0ULL, dst_bpi = 0ULL;
  if (!astc_validate_region_bounds((uint64_t)w * 4ULL, (uint64_t)h, d, dst_bpr_in, dst_bpi_in,
                                   dst_bytes, &dst_bpr, &dst_bpi)) {
    return false;
  }
  const astc_shadow_sub_t *sub = &sh->subs[(size_t)slice * sh->mip_levels + mip];
  if (!sub->data) {
    for (uint32_t z = 0u; z < d; z++) {
      for (uint32_t y = 0u; y < h; y++) {
        memset(dst + (uint64_t)z * dst_bpi + (uint64_t)y * dst_bpr, 0, (size_t)w * 4u);
      }
    }
    return true;
  }

  bool is_srgb = kido_astc_is_srgb(sh->mtl_format);
  uint32_t bw = sh->block_w;
  uint32_t bh = sh->block_h;
  uint32_t bx0 = ox / bw;
  uint32_t bx1 = (ox + w - 1u) / bw;
  uint32_t by0 = oy / bh;
  uint32_t by1 = (oy + h - 1u) / bh;
  uint8_t tmp_blk[KIDO_ASTC_MAX_BLOCK_PIXELS * 4u];

  uint64_t sub_bx = sub_bpr / 16ULL;
  uint64_t sub_bpi_blks = sub_bpi / 16ULL;
  bool all_written = (sub->written_blocks == sub->total_blocks);

  for (uint32_t z = 0u; z < d; z++) {
    uint64_t sz = (uint64_t)(oz + z) * sub_bpi;
    uint64_t sz_blk = (uint64_t)(oz + z) * sub_bpi_blks;
    uint64_t dz = (uint64_t)z * dst_bpi;
    for (uint32_t by = by0; by <= by1; by++) {
      uint32_t blk_y0 = by * bh;
      uint32_t y0 = (blk_y0 < oy) ? oy : blk_y0;
      uint32_t y1 = (blk_y0 + bh < oy + h) ? (blk_y0 + bh) : (oy + h);
      for (uint32_t bx = bx0; bx <= bx1; bx++) {
        uint32_t blk_x0 = bx * bw;
        uint32_t x0 = (blk_x0 < ox) ? ox : blk_x0;
        uint32_t x1 = (blk_x0 + bw < ox + w) ? (blk_x0 + bw) : (ox + w);
        uint64_t blk_idx = sz_blk + (uint64_t)by * sub_bx + (uint64_t)bx;
        if (all_written || astc_bit_get(sub->written, blk_idx)) {
          kido_astc_decode_block(sub->data + sz + (uint64_t)by * sub_bpr + (uint64_t)bx * 16ULL,
                                 bw, bh, is_srgb, tmp_blk);
        } else {
          memset(tmp_blk, 0, (size_t)bw * bh * 4u);
        }
        size_t copy_bytes = (size_t)(x1 - x0) * 4u;
        uint32_t local_x0 = x0 - blk_x0;
        for (uint32_t y = y0; y < y1; y++) {
          uint32_t local_y = y - blk_y0;
          memcpy(dst + dz + (uint64_t)(y - oy) * dst_bpr + (uint64_t)(x0 - ox) * 4ULL,
                 tmp_blk + ((size_t)local_y * bw + local_x0) * 4u,
                 copy_bytes);
        }
      }
    }
  }
  return true;
}

bool kido_astc_shadow_transcode_subrect_bc7(const kido_astc_shadow_t *sh,
                                            uint32_t slice,
                                            uint32_t mip,
                                            uint32_t ox,
                                            uint32_t oy,
                                            uint32_t oz,
                                            uint32_t w,
                                            uint32_t h,
                                            uint32_t d,
                                            uint8_t *dst_bc7,
                                            size_t dst_bytes,
                                            uint64_t dst_bpr_in,
                                            uint64_t dst_bpi_in) {
  if (!sh || !dst_bc7 || slice >= sh->array_layers || mip >= sh->mip_levels ||
      w == 0u || h == 0u || d == 0u) {
    return false;
  }
  uint32_t mw = 0u, mh = 0u, md = 0u;
  uint64_t sub_bpr = 0ULL, sub_bpi = 0ULL, sub_total = 0ULL;
  if (!kido_astc_shadow_subimg_dims(sh, mip, &mw, &mh, &md, &sub_bpr, &sub_bpi, &sub_total)) {
    return false;
  }
  /* BC7 output subrect origin must be 4x4 aligned; trailing edge may be non-multiple-of-4. */
  if ((ox & 3u) != 0u || (oy & 3u) != 0u) return false;
  if (ox > mw || w > mw - ox || oy > mh || h > mh - oy || oz > md || d > md - oz) return false;
  if ((ox + w < mw && (w & 3u) != 0u) || (oy + h < mh && (h & 3u) != 0u)) return false;

  uint64_t bbx = ((uint64_t)w + 3ULL) / 4ULL;
  uint64_t bby = ((uint64_t)h + 3ULL) / 4ULL;
  if (bbx > UINT64_MAX / 16ULL) return false;
  uint64_t dst_bpr = 0ULL, dst_bpi = 0ULL;
  if (!astc_validate_region_bounds(bbx * 16ULL, bby, d, dst_bpr_in, dst_bpi_in, dst_bytes,
                                   &dst_bpr, &dst_bpi)) {
    return false;
  }
  const astc_shadow_sub_t *sub = &sh->subs[(size_t)slice * sh->mip_levels + mip];
  if (!sub->data) {
    uint8_t zero_bc7[16];
    bc7_encode_const_mode5(0u, 0u, 0u, 0u, zero_bc7);
    for (uint32_t z = 0u; z < d; z++) {
      for (uint64_t by = 0ULL; by < bby; by++) {
        uint8_t *row = dst_bc7 + (uint64_t)z * dst_bpi + by * dst_bpr;
        for (uint64_t bx = 0ULL; bx < bbx; bx++) memcpy(row + bx * 16ULL, zero_bc7, 16u);
      }
    }
    return true;
  }

  /* Fast 4x4 ASTC -> 4x4 BC7 subrect path (zero heap allocation when fully populated). */
  if (sh->block_w == 4u && sh->block_h == 4u && sub->written_blocks == sub->total_blocks) {
    uint64_t src_off = (uint64_t)oz * sub_bpi + ((uint64_t)(oy >> 2)) * sub_bpr +
                       ((uint64_t)(ox >> 2)) * 16ULL;
    if (src_off > sub->bytes) return false;
    return kido_astc_transcode_region_bc7(sh->mtl_format, sub->data + src_off,
                                          (size_t)(sub->bytes - src_off), sub_bpr, sub_bpi,
                                          dst_bc7, dst_bytes, dst_bpr, dst_bpi, w, h, d);
  }

  /* General subrect path: maintain a 2-ASTC-row rolling RGBA8 band so each ASTC block is decoded
   * once even for non-4x4 footprints (5x5..12x12) before encoding 4x4 BC7 blocks. */
  uint32_t bh = sh->block_h;
  uint64_t band_row = (uint64_t)w * 4ULL;
  if (band_row > UINT64_MAX / (uint64_t)(bh * 2u)) return false;
  uint64_t band_bytes = band_row * (uint64_t)(bh * 2u);
  if (band_bytes > (uint64_t)SIZE_MAX) return false;
  uint8_t *band = (uint8_t *)malloc((size_t)band_bytes);
  if (!band) return false;
  uint8_t bc7_in[64];

  for (uint32_t z = 0u; z < d; z++) {
    uint64_t dz = (uint64_t)z * dst_bpi;
    int64_t slot_row[2] = {-1, -1};
    for (uint64_t by = 0ULL; by < bby; by++) {
      uint32_t y_top = oy + (uint32_t)(by * 4ULL);
      uint32_t y_bot = (y_top + 3u < oy + h) ? (y_top + 3u) : (oy + h - 1u);
      uint32_t ar0 = y_top / bh;
      uint32_t ar1 = y_bot / bh;
      for (uint32_t ar = ar0; ar <= ar1; ar++) {
        uint32_t slot = ar & 1u;
        if (slot_row[slot] == (int64_t)ar) continue;
        uint32_t r0 = (ar * bh < oy) ? oy : (ar * bh);
        uint32_t r1 = ((ar + 1u) * bh < oy + h) ? ((ar + 1u) * bh) : (oy + h);
        if (r1 > r0) {
          uint64_t band_off = ((uint64_t)slot * bh + (uint64_t)(r0 - ar * bh)) * band_row;
          if (!kido_astc_shadow_decode_subrect_rgba8(
                  sh, slice, mip, ox, r0, oz + z, w, r1 - r0, 1u,
                  band + band_off, (size_t)(band_bytes - band_off), band_row, 0ULL)) {
            free(band);
            return false;
          }
        }
        slot_row[slot] = (int64_t)ar;
      }
      for (uint64_t bx = 0ULL; bx < bbx; bx++) {
        uint32_t px = (uint32_t)(bx * 4ULL);
        for (uint32_t ry = 0u; ry < 4u; ry++) {
          uint32_t ty = (y_top + ry < oy + h) ? (y_top + ry) : (oy + h - 1u);
          uint32_t ar = ty / bh;
          const uint8_t *sline =
              band + ((uint64_t)(ar & 1u) * bh + (uint64_t)(ty - ar * bh)) * band_row;
          for (uint32_t rx = 0u; rx < 4u; rx++) {
            uint32_t sx = (px + rx < w) ? (px + rx) : (w - 1u);
            memcpy(bc7_in + (ry * 4u + rx) * 4u, sline + (size_t)sx * 4u, 4u);
          }
        }
        kido_astc_encode_bc7_block(bc7_in, dst_bc7 + dz + by * dst_bpr + bx * 16ULL);
      }
    }
  }
  free(band);
  return true;
}
