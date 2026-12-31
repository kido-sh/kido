/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Zero-dependency pure-C99 Khronos Data Format Specification v1.3
 * BC1..BC7 (S3TC / RGTC / BPTC) 4x4 block texture decoder.
 */
#include "vk_common_bc_decode.h"

#include <string.h>

/* --- Format Metadata Helpers --- */

bool kido_bc_is_format(uint32_t mtl_format) {
  return kido_bc_decoded_mtl_format(mtl_format) != 0u;
}

uint32_t kido_bc_decoded_mtl_format(uint32_t bc_mtl_format) {
  switch (bc_mtl_format) {
  case KIDO_MTL_FMT_BC1_RGBA:
  case KIDO_MTL_FMT_BC2_RGBA:
  case KIDO_MTL_FMT_BC3_RGBA:
  case KIDO_MTL_FMT_BC7_RGBA_UNORM:
    return KIDO_MTL_FMT_RGBA8_UNORM;
  case KIDO_MTL_FMT_BC1_RGBA_SRGB:
  case KIDO_MTL_FMT_BC2_RGBA_SRGB:
  case KIDO_MTL_FMT_BC3_RGBA_SRGB:
  case KIDO_MTL_FMT_BC7_RGBA_SRGB:
    return KIDO_MTL_FMT_RGBA8_SRGB;
  case KIDO_MTL_FMT_BC4_R_UNORM:
    return KIDO_MTL_FMT_R8_UNORM;
  case KIDO_MTL_FMT_BC4_R_SNORM:
    return KIDO_MTL_FMT_R8_SNORM;
  case KIDO_MTL_FMT_BC5_RG_UNORM:
    return KIDO_MTL_FMT_RG8_UNORM;
  case KIDO_MTL_FMT_BC5_RG_SNORM:
    return KIDO_MTL_FMT_RG8_SNORM;
  case KIDO_MTL_FMT_BC6H_RGB_FLOAT:
  case KIDO_MTL_FMT_BC6H_RGB_UFLOAT:
    return KIDO_MTL_FMT_RGBA16_FLOAT;
  default:
    return 0u;
  }
}

uint32_t kido_bc_block_bytes(uint32_t bc_mtl_format) {
  switch (bc_mtl_format) {
  case KIDO_MTL_FMT_BC1_RGBA:
  case KIDO_MTL_FMT_BC1_RGBA_SRGB:
  case KIDO_MTL_FMT_BC4_R_UNORM:
  case KIDO_MTL_FMT_BC4_R_SNORM:
    return 8u;
  case KIDO_MTL_FMT_BC2_RGBA:
  case KIDO_MTL_FMT_BC2_RGBA_SRGB:
  case KIDO_MTL_FMT_BC3_RGBA:
  case KIDO_MTL_FMT_BC3_RGBA_SRGB:
  case KIDO_MTL_FMT_BC5_RG_UNORM:
  case KIDO_MTL_FMT_BC5_RG_SNORM:
  case KIDO_MTL_FMT_BC6H_RGB_FLOAT:
  case KIDO_MTL_FMT_BC6H_RGB_UFLOAT:
  case KIDO_MTL_FMT_BC7_RGBA_UNORM:
  case KIDO_MTL_FMT_BC7_RGBA_SRGB:
    return 16u;
  default:
    return 0u;
  }
}

uint32_t kido_bc_decoded_pixel_bytes(uint32_t bc_mtl_format) {
  switch (bc_mtl_format) {
  case KIDO_MTL_FMT_BC4_R_UNORM:
  case KIDO_MTL_FMT_BC4_R_SNORM:
    return 1u;
  case KIDO_MTL_FMT_BC5_RG_UNORM:
  case KIDO_MTL_FMT_BC5_RG_SNORM:
    return 2u;
  case KIDO_MTL_FMT_BC1_RGBA:
  case KIDO_MTL_FMT_BC1_RGBA_SRGB:
  case KIDO_MTL_FMT_BC2_RGBA:
  case KIDO_MTL_FMT_BC2_RGBA_SRGB:
  case KIDO_MTL_FMT_BC3_RGBA:
  case KIDO_MTL_FMT_BC3_RGBA_SRGB:
  case KIDO_MTL_FMT_BC7_RGBA_UNORM:
  case KIDO_MTL_FMT_BC7_RGBA_SRGB:
    return 4u;
  case KIDO_MTL_FMT_BC6H_RGB_FLOAT:
  case KIDO_MTL_FMT_BC6H_RGB_UFLOAT:
    return 8u;
  default:
    return 0u;
  }
}

/* --- Low-Level Bit Helpers --- */

static inline uint16_t bc_le16(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t bc_le32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t bc_le64(const uint8_t *p) {
  return (uint64_t)bc_le32(p) | ((uint64_t)bc_le32(p + 4) << 32);
}

/* 128-bit little-endian bit reader (0 <= bit_pos, 1 <= count <= 16, bit_pos + count <= 128). */
typedef struct {
  uint64_t lo;
  uint64_t hi;
} bc_bits128_t;

static inline bc_bits128_t bc_bits128_load(const uint8_t blk[16]) {
  bc_bits128_t b;
  b.lo = bc_le64(blk);
  b.hi = bc_le64(blk + 8);
  return b;
}

static inline uint32_t bc_get_bits(bc_bits128_t b, uint32_t pos, uint32_t count) {
  uint64_t mask = (1ULL << count) - 1ULL;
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

static inline uint32_t bc_get_bits_rev(bc_bits128_t b, uint32_t pos, uint32_t count) {
  uint32_t v = bc_get_bits(b, pos, count);
  uint32_t r = 0u;
  for (uint32_t i = 0u; i < count; i++) {
    r = (r << 1) | (v & 1u);
    v >>= 1;
  }
  return r;
}

static inline uint32_t bc_read_seq(bc_bits128_t b, uint32_t *pos, uint32_t count) {
  uint32_t v = bc_get_bits(b, *pos, count);
  *pos += count;
  return v;
}

/* Sign-extend a width-bit two's complement value (1 <= width <= 16) without signed-shift UB. */
static inline int32_t bc_sign_extend(uint32_t v, uint32_t width) {
  uint32_t sign_bit = 1u << (width - 1u);
  uint32_t mask = (1u << width) - 1u;
  v &= mask;
  if (v & sign_bit) {
    return (int32_t)v - (int32_t)(1u << width);
  }
  return (int32_t)v;
}

/* --- BC1 / BC2 / BC3 (S3TC) --- */

static inline void bc_rgb565_to_rgb8(uint16_t c, uint8_t *r, uint8_t *g, uint8_t *b) {
  uint32_t r5 = (c >> 11) & 31u;
  uint32_t g6 = (c >> 5) & 63u;
  uint32_t b5 = c & 31u;
  *r = (uint8_t)((r5 << 3) | (r5 >> 2));
  *g = (uint8_t)((g6 << 2) | (g6 >> 4));
  *b = (uint8_t)((b5 << 3) | (b5 >> 2));
}

static void bc1_decode_rgb_core(const uint8_t block[8], bool allow_3color, uint8_t out_rgba[64]) {
  uint16_t c0 = bc_le16(block);
  uint16_t c1 = bc_le16(block + 2);
  uint32_t idx = bc_le32(block + 4);

  uint8_t pal[4][4];
  bc_rgb565_to_rgb8(c0, &pal[0][0], &pal[0][1], &pal[0][2]);
  pal[0][3] = 255u;
  bc_rgb565_to_rgb8(c1, &pal[1][0], &pal[1][1], &pal[1][2]);
  pal[1][3] = 255u;

  if (!allow_3color || c0 > c1) {
    for (int ch = 0; ch < 3; ch++) {
      pal[2][ch] = (uint8_t)((2u * pal[0][ch] + pal[1][ch] + 1u) / 3u);
      pal[3][ch] = (uint8_t)((pal[0][ch] + 2u * pal[1][ch] + 1u) / 3u);
    }
    pal[2][3] = 255u;
    pal[3][3] = 255u;
  } else {
    for (int ch = 0; ch < 3; ch++) {
      pal[2][ch] = (uint8_t)((pal[0][ch] + pal[1][ch]) / 2u);
      pal[3][ch] = 0u;
    }
    pal[2][3] = 255u;
    pal[3][3] = 0u;
  }

  for (int i = 0; i < 16; i++) {
    uint32_t sel = (idx >> (2 * i)) & 3u;
    out_rgba[i * 4 + 0] = pal[sel][0];
    out_rgba[i * 4 + 1] = pal[sel][1];
    out_rgba[i * 4 + 2] = pal[sel][2];
    out_rgba[i * 4 + 3] = pal[sel][3];
  }
}

void kido_bc1_decode_block(const uint8_t block[8], uint8_t out_rgba[64]) {
  bc1_decode_rgb_core(block, true, out_rgba);
}

void kido_bc2_decode_block(const uint8_t block[16], uint8_t out_rgba[64]) {
  /* Color sub-block always uses 4-color interpolation per Khronos Spec Section 18.3. */
  bc1_decode_rgb_core(block + 8, false, out_rgba);
  uint64_t alpha_bits = bc_le64(block);
  for (int i = 0; i < 16; i++) {
    uint32_t a4 = (uint32_t)((alpha_bits >> (4 * i)) & 0xFu);
    out_rgba[i * 4 + 3] = (uint8_t)((a4 << 4) | a4);
  }
}

/* --- BC4 / BC5 (RGTC) --- */

static void bc4_decode_unorm_strided(const uint8_t block[8], uint8_t *out, size_t stride) {
  uint32_t e0 = block[0];
  uint32_t e1 = block[1];
  uint64_t bits = ((uint64_t)block[2]) | ((uint64_t)block[3] << 8) |
                  ((uint64_t)block[4] << 16) | ((uint64_t)block[5] << 24) |
                  ((uint64_t)block[6] << 32) | ((uint64_t)block[7] << 40);

  uint8_t lut[8];
  lut[0] = (uint8_t)e0;
  lut[1] = (uint8_t)e1;
  if (e0 > e1) {
    lut[2] = (uint8_t)((6u * e0 + 1u * e1 + 3u) / 7u);
    lut[3] = (uint8_t)((5u * e0 + 2u * e1 + 3u) / 7u);
    lut[4] = (uint8_t)((4u * e0 + 3u * e1 + 3u) / 7u);
    lut[5] = (uint8_t)((3u * e0 + 4u * e1 + 3u) / 7u);
    lut[6] = (uint8_t)((2u * e0 + 5u * e1 + 3u) / 7u);
    lut[7] = (uint8_t)((1u * e0 + 6u * e1 + 3u) / 7u);
  } else {
    lut[2] = (uint8_t)((4u * e0 + 1u * e1 + 2u) / 5u);
    lut[3] = (uint8_t)((3u * e0 + 2u * e1 + 2u) / 5u);
    lut[4] = (uint8_t)((2u * e0 + 3u * e1 + 2u) / 5u);
    lut[5] = (uint8_t)((1u * e0 + 4u * e1 + 2u) / 5u);
    lut[6] = 0u;
    lut[7] = 255u;
  }

  for (int i = 0; i < 16; i++) {
    uint32_t sel = (uint32_t)((bits >> (3 * i)) & 7u);
    out[(size_t)i * stride] = lut[sel];
  }
}

static inline int8_t bc_div_round_sym(int32_t num, int32_t den) {
  int32_t q = (num >= 0) ? ((num + den / 2) / den) : -(((-num) + den / 2) / den);
  if (q < -127) q = -127;
  if (q > 127) q = 127;
  return (int8_t)q;
}

static void bc4_decode_snorm_strided(const uint8_t block[8], int8_t *out, size_t stride) {
  int32_t raw0 = (int8_t)block[0];
  int32_t raw1 = (int8_t)block[1];
  int32_t e0 = (raw0 == -128) ? -127 : raw0;
  int32_t e1 = (raw1 == -128) ? -127 : raw1;
  uint64_t bits = ((uint64_t)block[2]) | ((uint64_t)block[3] << 8) |
                  ((uint64_t)block[4] << 16) | ((uint64_t)block[5] << 24) |
                  ((uint64_t)block[6] << 32) | ((uint64_t)block[7] << 40);

  int8_t lut[8];
  lut[0] = (int8_t)e0;
  lut[1] = (int8_t)e1;
  if (raw0 > raw1) {
    lut[2] = bc_div_round_sym(6 * e0 + 1 * e1, 7);
    lut[3] = bc_div_round_sym(5 * e0 + 2 * e1, 7);
    lut[4] = bc_div_round_sym(4 * e0 + 3 * e1, 7);
    lut[5] = bc_div_round_sym(3 * e0 + 4 * e1, 7);
    lut[6] = bc_div_round_sym(2 * e0 + 5 * e1, 7);
    lut[7] = bc_div_round_sym(1 * e0 + 6 * e1, 7);
  } else {
    lut[2] = bc_div_round_sym(4 * e0 + 1 * e1, 5);
    lut[3] = bc_div_round_sym(3 * e0 + 2 * e1, 5);
    lut[4] = bc_div_round_sym(2 * e0 + 3 * e1, 5);
    lut[5] = bc_div_round_sym(1 * e0 + 4 * e1, 5);
    lut[6] = -127;
    lut[7] = 127;
  }

  for (int i = 0; i < 16; i++) {
    uint32_t sel = (uint32_t)((bits >> (3 * i)) & 7u);
    out[(size_t)i * stride] = lut[sel];
  }
}

void kido_bc3_decode_block(const uint8_t block[16], uint8_t out_rgba[64]) {
  /* Color sub-block always uses 4-color interpolation per Khronos Spec Section 18.4. */
  bc1_decode_rgb_core(block + 8, false, out_rgba);
  bc4_decode_unorm_strided(block, out_rgba + 3, 4u);
}

void kido_bc4_decode_block_unorm(const uint8_t block[8], uint8_t out_r[16]) {
  bc4_decode_unorm_strided(block, out_r, 1u);
}

void kido_bc4_decode_block_snorm(const uint8_t block[8], int8_t out_r[16]) {
  bc4_decode_snorm_strided(block, out_r, 1u);
}

void kido_bc5_decode_block_unorm(const uint8_t block[16], uint8_t out_rg[32]) {
  bc4_decode_unorm_strided(block, out_rg + 0, 2u);
  bc4_decode_unorm_strided(block + 8, out_rg + 1, 2u);
}

void kido_bc5_decode_block_snorm(const uint8_t block[16], int8_t out_rg[32]) {
  bc4_decode_snorm_strided(block, out_rg + 0, 2u);
  bc4_decode_snorm_strided(block + 8, out_rg + 1, 2u);
}

/* --- Shared BPTC Partition, Anchor, and Interpolation Tables (Khronos Spec Tables 114-119) --- */

/* 2-subset partition masks: bit i = subset (0 or 1) for pixel i. */
static const uint16_t k_bptc_part2[64] = {
    0xCCCCu, 0x8888u, 0xEEEEu, 0xECC8u, 0xC880u, 0xFEECu, 0xFEC8u, 0xEC80u,
    0xC800u, 0xFFECu, 0xFE80u, 0xE800u, 0xFFE8u, 0xFF00u, 0xFFF0u, 0xF000u,
    0xF710u, 0x008Eu, 0x7100u, 0x08CEu, 0x008Cu, 0x7310u, 0x3100u, 0x8CCEu,
    0x088Cu, 0x3110u, 0x6666u, 0x366Cu, 0x17E8u, 0x0FF0u, 0x718Eu, 0x399Cu,
    0xAAAAu, 0xF0F0u, 0x5A5Au, 0x33CCu, 0x3C3Cu, 0x55AAu, 0x9696u, 0xA55Au,
    0x73CEu, 0x13C8u, 0x324Cu, 0x3BDCu, 0x6996u, 0xC33Cu, 0x9966u, 0x0660u,
    0x0272u, 0x04E4u, 0x4E40u, 0x2720u, 0xC936u, 0x936Cu, 0x39C6u, 0x639Cu,
    0x9336u, 0x9CC6u, 0x817Eu, 0xE718u, 0xCCF0u, 0x0FCCu, 0x7744u, 0xEE22u,
};

/* 3-subset partition masks: bits [2*i+1 : 2*i] = subset (0, 1, or 2) for pixel i. */
static const uint32_t k_bptc_part3[64] = {
    0xAA685050u, 0x6A5A5040u, 0x5A5A4200u, 0x5450A0A8u,
    0xA5A50000u, 0xA0A05050u, 0x5555A0A0u, 0x5A5A5050u,
    0xAA550000u, 0xAA555500u, 0xAAAA5500u, 0x90909090u,
    0x94949494u, 0xA4A4A4A4u, 0xA9A59450u, 0x2A0A4250u,
    0xA5945040u, 0x0A425054u, 0xA5A5A500u, 0x55A0A0A0u,
    0xA8A85454u, 0x6A6A4040u, 0xA4A45000u, 0x1A1A0500u,
    0x0050A4A4u, 0xAAA59090u, 0x14696914u, 0x69691400u,
    0xA08585A0u, 0xAA821414u, 0x50A4A450u, 0x6A5A0200u,
    0xA9A58000u, 0x5090A0A8u, 0xA8A09050u, 0x24242424u,
    0x00AA5500u, 0x24924924u, 0x24499224u, 0x50A50A50u,
    0x500AA550u, 0xAAAA4444u, 0x66660000u, 0xA5A0A5A0u,
    0x50A050A0u, 0x69286928u, 0x44AAAA44u, 0x66666600u,
    0xAA444444u, 0x54A854A8u, 0x95809580u, 0x96969600u,
    0xA85454A8u, 0x80959580u, 0xAA141414u, 0x96960000u,
    0xAAAA1414u, 0xA05050A0u, 0xA0A5A5A0u, 0x96000000u,
    0x40804080u, 0xA9A8A9A8u, 0xAAAAAA44u, 0x2A4A5254u,
};

static const uint8_t k_bptc_anchor2[64] = {
    15u, 15u, 15u, 15u, 15u, 15u, 15u, 15u, 15u, 15u, 15u, 15u, 15u, 15u, 15u, 15u,
    15u,  2u,  8u,  2u,  2u,  8u,  8u, 15u,  2u,  8u,  2u,  2u,  8u,  8u,  2u,  2u,
    15u, 15u,  6u,  8u,  2u,  8u, 15u, 15u,  2u,  8u,  2u,  2u,  2u, 15u, 15u,  6u,
     6u,  2u,  6u,  8u, 15u, 15u,  2u,  2u, 15u, 15u, 15u, 15u, 15u,  2u,  2u, 15u,
};

static const uint8_t k_bptc_anchor3_1[64] = {
     3u,  3u, 15u, 15u,  8u,  3u, 15u, 15u,  8u,  8u,  6u,  6u,  6u,  5u,  3u,  3u,
     3u,  3u,  8u, 15u,  3u,  3u,  6u, 10u,  5u,  8u,  8u,  6u,  8u,  5u, 15u, 15u,
     8u, 15u,  3u,  5u,  6u, 10u,  8u, 15u, 15u,  3u, 15u,  5u, 15u, 15u, 15u, 15u,
     3u, 15u,  5u,  5u,  5u,  8u,  5u, 10u,  5u, 10u,  8u, 13u, 15u, 12u,  3u,  3u,
};

static const uint8_t k_bptc_anchor3_2[64] = {
    15u,  8u,  8u,  3u, 15u, 15u,  3u,  8u, 15u, 15u, 15u, 15u, 15u, 15u, 15u,  8u,
    15u,  8u, 15u,  3u, 15u,  8u, 15u,  8u,  3u, 15u,  6u, 10u, 15u, 15u, 10u,  8u,
    15u,  3u, 15u, 10u, 10u,  8u,  9u, 10u,  6u, 15u,  8u, 15u,  3u,  6u,  6u,  8u,
    15u,  3u, 15u, 15u, 15u, 15u, 15u, 15u, 15u, 15u, 15u, 15u,  3u, 15u, 15u,  8u,
};

static const uint8_t k_bptc_w2[4] = {0u, 21u, 43u, 64u};
static const uint8_t k_bptc_w3[8] = {0u, 9u, 18u, 27u, 37u, 46u, 55u, 64u};
static const uint8_t k_bptc_w4[16] = {
    0u, 4u, 9u, 13u, 17u, 21u, 26u, 30u, 34u, 38u, 43u, 47u, 51u, 55u, 60u, 64u,
};

/* --- BC6H (BPTC Float / Half-Float, Khronos Spec Section 20.2) --- */

static inline int32_t bc6h_unquantize(int32_t x, uint32_t epb, bool is_signed) {
  if (!is_signed) {
    if (epb >= 15u) return x;
    if (x == 0) return 0;
    if (x == ((1 << epb) - 1)) return 0xFFFF;
    return (int32_t)((((uint32_t)x << 15) + 0x4000u) >> (epb - 1u));
  }
  if (epb >= 16u) return x;
  bool neg = false;
  if (x < 0) {
    neg = true;
    x = -x;
  }
  int32_t unq;
  if (x == 0) {
    unq = 0;
  } else if (x >= ((1 << (epb - 1u)) - 1)) {
    unq = 0x7FFF;
  } else {
    unq = (int32_t)((((uint32_t)x << 15) + 0x4000u) >> (epb - 1u));
  }
  return neg ? -unq : unq;
}

static inline int32_t bc6h_interp(int32_t e0, int32_t e1, uint32_t w) {
  int32_t sum = (int32_t)(64u - w) * e0 + (int32_t)w * e1 + 32;
  /* Arithmetic floor-division by 64 without implementation-defined signed shift. */
  if (sum >= 0) return sum / 64;
  return -((-sum + 63) / 64);
}

static inline uint16_t bc6h_finish_unquantize(int32_t comp, bool is_signed) {
  if (!is_signed) {
    if (comp <= 0) return 0x0000u;
    uint32_t h = ((uint32_t)comp * 31u) >> 6;
    if (h > 0x7BFFu) h = 0x7BFFu;
    return (uint16_t)h;
  }
  if (comp < 0) {
    uint32_t mag = (uint32_t)(-comp);
    uint32_t h = (mag * 31u) >> 5;
    /* Clamp -0x8000 (-Inf) to finite -65504.0 (0xFBFF) so NaN/Inf never escape. */
    if (h > 0x7BFFu) h = 0x7BFFu;
    return (uint16_t)(0x8000u | h);
  }
  uint32_t h = ((uint32_t)comp * 31u) >> 5;
  if (h > 0x7BFFu) h = 0x7BFFu;
  return (uint16_t)h;
}

void kido_bc6h_decode_block(const uint8_t block[16], bool is_signed, uint16_t out_rgba16f[64]) {
  bc_bits128_t b = bc_bits128_load(block);
  uint32_t m2 = bc_get_bits(b, 0u, 2u);
  uint32_t mode = (m2 < 2u) ? m2 : bc_get_bits(b, 0u, 5u);

  uint32_t r[4] = {0u, 0u, 0u, 0u};
  uint32_t g[4] = {0u, 0u, 0u, 0u};
  uint32_t bl[4] = {0u, 0u, 0u, 0u};
  uint32_t epb = 0u;
  uint32_t db[3] = {0u, 0u, 0u};
  uint32_t part = 0u;
  bool two_subset = true;
  bool transformed = true;

  /* Exact bit-field extraction per Khronos Data Format Specification v1.3 Tables 122-124. */
  switch (mode) {
  case 0u: /* 2-subset, ep=10, delta=(5,5,5) */
    epb = 10u; db[0] = 5u; db[1] = 5u; db[2] = 5u;
    r[0]  = bc_get_bits(b, 5u, 10u);
    g[0]  = bc_get_bits(b, 15u, 10u);
    bl[0] = bc_get_bits(b, 25u, 10u);
    r[1]  = bc_get_bits(b, 35u, 5u);
    g[1]  = bc_get_bits(b, 45u, 5u);
    bl[1] = bc_get_bits(b, 55u, 5u);
    r[2]  = bc_get_bits(b, 65u, 5u);
    g[2]  = bc_get_bits(b, 41u, 4u) | (bc_get_bits(b, 2u, 1u) << 4);
    bl[2] = bc_get_bits(b, 61u, 4u) | (bc_get_bits(b, 3u, 1u) << 4);
    r[3]  = bc_get_bits(b, 71u, 5u);
    g[3]  = bc_get_bits(b, 51u, 4u) | (bc_get_bits(b, 40u, 1u) << 4);
    bl[3] = bc_get_bits(b, 50u, 1u) | (bc_get_bits(b, 60u, 1u) << 1) |
            (bc_get_bits(b, 70u, 1u) << 2) | (bc_get_bits(b, 76u, 1u) << 3) |
            (bc_get_bits(b, 4u, 1u) << 4);
    part  = bc_get_bits(b, 77u, 5u);
    break;

  case 1u: /* 2-subset, ep=7, delta=(6,6,6) */
    epb = 7u; db[0] = 6u; db[1] = 6u; db[2] = 6u;
    r[0]  = bc_get_bits(b, 5u, 7u);
    g[0]  = bc_get_bits(b, 15u, 7u);
    bl[0] = bc_get_bits(b, 25u, 7u);
    r[1]  = bc_get_bits(b, 35u, 6u);
    g[1]  = bc_get_bits(b, 45u, 6u);
    bl[1] = bc_get_bits(b, 55u, 6u);
    r[2]  = bc_get_bits(b, 65u, 6u);
    g[2]  = bc_get_bits(b, 41u, 4u) | (bc_get_bits(b, 24u, 1u) << 4) |
            (bc_get_bits(b, 2u, 1u) << 5);
    bl[2] = bc_get_bits(b, 61u, 4u) | (bc_get_bits(b, 14u, 1u) << 4) |
            (bc_get_bits(b, 22u, 1u) << 5);
    r[3]  = bc_get_bits(b, 71u, 6u);
    g[3]  = bc_get_bits(b, 51u, 4u) | (bc_get_bits(b, 3u, 2u) << 4);
    bl[3] = bc_get_bits(b, 12u, 2u) | (bc_get_bits(b, 23u, 1u) << 2) |
            (bc_get_bits(b, 32u, 1u) << 3) | (bc_get_bits_rev(b, 33u, 2u) << 4);
    part  = bc_get_bits(b, 77u, 5u);
    break;

  case 2u: /* 2-subset, ep=11, delta=(5,4,4) */
    epb = 11u; db[0] = 5u; db[1] = 4u; db[2] = 4u;
    r[0]  = bc_get_bits(b, 5u, 10u) | (bc_get_bits(b, 40u, 1u) << 10);
    g[0]  = bc_get_bits(b, 15u, 10u) | (bc_get_bits(b, 49u, 1u) << 10);
    bl[0] = bc_get_bits(b, 25u, 10u) | (bc_get_bits(b, 59u, 1u) << 10);
    r[1]  = bc_get_bits(b, 35u, 5u);
    g[1]  = bc_get_bits(b, 45u, 4u);
    bl[1] = bc_get_bits(b, 55u, 4u);
    r[2]  = bc_get_bits(b, 65u, 5u);
    g[2]  = bc_get_bits(b, 41u, 4u);
    bl[2] = bc_get_bits(b, 61u, 4u);
    r[3]  = bc_get_bits(b, 71u, 5u);
    g[3]  = bc_get_bits(b, 51u, 4u);
    bl[3] = bc_get_bits(b, 50u, 1u) | (bc_get_bits(b, 60u, 1u) << 1) |
            (bc_get_bits(b, 70u, 1u) << 2) | (bc_get_bits(b, 76u, 1u) << 3);
    part  = bc_get_bits(b, 77u, 5u);
    break;

  case 6u: /* 2-subset, ep=11, delta=(4,5,4) */
    epb = 11u; db[0] = 4u; db[1] = 5u; db[2] = 4u;
    r[0]  = bc_get_bits(b, 5u, 10u) | (bc_get_bits(b, 39u, 1u) << 10);
    g[0]  = bc_get_bits(b, 15u, 10u) | (bc_get_bits(b, 50u, 1u) << 10);
    bl[0] = bc_get_bits(b, 25u, 10u) | (bc_get_bits(b, 59u, 1u) << 10);
    r[1]  = bc_get_bits(b, 35u, 4u);
    g[1]  = bc_get_bits(b, 45u, 5u);
    bl[1] = bc_get_bits(b, 55u, 4u);
    r[2]  = bc_get_bits(b, 65u, 4u);
    g[2]  = bc_get_bits(b, 41u, 4u) | (bc_get_bits(b, 75u, 1u) << 4);
    bl[2] = bc_get_bits(b, 61u, 4u);
    r[3]  = bc_get_bits(b, 71u, 4u);
    g[3]  = bc_get_bits(b, 51u, 4u) | (bc_get_bits(b, 40u, 1u) << 4);
    bl[3] = bc_get_bits(b, 69u, 1u) | (bc_get_bits(b, 60u, 1u) << 1) |
            (bc_get_bits(b, 70u, 1u) << 2) | (bc_get_bits(b, 76u, 1u) << 3);
    part  = bc_get_bits(b, 77u, 5u);
    break;

  case 10u: /* 2-subset, ep=11, delta=(4,4,5) */
    epb = 11u; db[0] = 4u; db[1] = 4u; db[2] = 5u;
    r[0]  = bc_get_bits(b, 5u, 10u) | (bc_get_bits(b, 39u, 1u) << 10);
    g[0]  = bc_get_bits(b, 15u, 10u) | (bc_get_bits(b, 49u, 1u) << 10);
    bl[0] = bc_get_bits(b, 25u, 10u) | (bc_get_bits(b, 60u, 1u) << 10);
    r[1]  = bc_get_bits(b, 35u, 4u);
    g[1]  = bc_get_bits(b, 45u, 4u);
    bl[1] = bc_get_bits(b, 55u, 5u);
    r[2]  = bc_get_bits(b, 65u, 4u);
    g[2]  = bc_get_bits(b, 41u, 4u);
    bl[2] = bc_get_bits(b, 61u, 4u) | (bc_get_bits(b, 40u, 1u) << 4);
    r[3]  = bc_get_bits(b, 71u, 4u);
    g[3]  = bc_get_bits(b, 51u, 4u);
    bl[3] = bc_get_bits(b, 50u, 1u) | (bc_get_bits(b, 69u, 2u) << 1) |
            (bc_get_bits_rev(b, 75u, 2u) << 3);
    part  = bc_get_bits(b, 77u, 5u);
    break;

  case 14u: /* 2-subset, ep=9, delta=(5,5,5) */
    epb = 9u; db[0] = 5u; db[1] = 5u; db[2] = 5u;
    r[0]  = bc_get_bits(b, 5u, 9u);
    g[0]  = bc_get_bits(b, 15u, 9u);
    bl[0] = bc_get_bits(b, 25u, 9u);
    r[1]  = bc_get_bits(b, 35u, 5u);
    g[1]  = bc_get_bits(b, 45u, 5u);
    bl[1] = bc_get_bits(b, 55u, 5u);
    r[2]  = bc_get_bits(b, 65u, 5u);
    g[2]  = bc_get_bits(b, 41u, 4u) | (bc_get_bits(b, 24u, 1u) << 4);
    bl[2] = bc_get_bits(b, 61u, 4u) | (bc_get_bits(b, 14u, 1u) << 4);
    r[3]  = bc_get_bits(b, 71u, 5u);
    g[3]  = bc_get_bits(b, 51u, 4u) | (bc_get_bits(b, 40u, 1u) << 4);
    bl[3] = bc_get_bits(b, 50u, 1u) | (bc_get_bits(b, 60u, 1u) << 1) |
            (bc_get_bits(b, 70u, 1u) << 2) | (bc_get_bits(b, 76u, 1u) << 3) |
            (bc_get_bits(b, 34u, 1u) << 4);
    part  = bc_get_bits(b, 77u, 5u);
    break;

  case 18u: /* 2-subset, ep=8, delta=(6,5,5) */
    epb = 8u; db[0] = 6u; db[1] = 5u; db[2] = 5u;
    r[0]  = bc_get_bits(b, 5u, 8u);
    g[0]  = bc_get_bits(b, 15u, 8u);
    bl[0] = bc_get_bits(b, 25u, 8u);
    r[1]  = bc_get_bits(b, 35u, 6u);
    g[1]  = bc_get_bits(b, 45u, 5u);
    bl[1] = bc_get_bits(b, 55u, 5u);
    r[2]  = bc_get_bits(b, 65u, 6u);
    g[2]  = bc_get_bits(b, 41u, 4u) | (bc_get_bits(b, 24u, 1u) << 4);
    bl[2] = bc_get_bits(b, 61u, 4u) | (bc_get_bits(b, 14u, 1u) << 4);
    r[3]  = bc_get_bits(b, 71u, 6u);
    g[3]  = bc_get_bits(b, 51u, 4u) | (bc_get_bits(b, 13u, 1u) << 4);
    bl[3] = bc_get_bits(b, 50u, 1u) | (bc_get_bits(b, 60u, 1u) << 1) |
            (bc_get_bits(b, 23u, 1u) << 2) | (bc_get_bits(b, 33u, 2u) << 3);
    part  = bc_get_bits(b, 77u, 5u);
    break;

  case 22u: /* 2-subset, ep=8, delta=(5,6,5) */
    epb = 8u; db[0] = 5u; db[1] = 6u; db[2] = 5u;
    r[0]  = bc_get_bits(b, 5u, 8u);
    g[0]  = bc_get_bits(b, 15u, 8u);
    bl[0] = bc_get_bits(b, 25u, 8u);
    r[1]  = bc_get_bits(b, 35u, 5u);
    g[1]  = bc_get_bits(b, 45u, 6u);
    bl[1] = bc_get_bits(b, 55u, 5u);
    r[2]  = bc_get_bits(b, 65u, 5u);
    g[2]  = bc_get_bits(b, 41u, 4u) | (bc_get_bits_rev(b, 23u, 2u) << 4);
    bl[2] = bc_get_bits(b, 61u, 4u) | (bc_get_bits(b, 14u, 1u) << 4);
    r[3]  = bc_get_bits(b, 71u, 5u);
    g[3]  = bc_get_bits(b, 51u, 4u) | (bc_get_bits(b, 40u, 1u) << 4) |
            (bc_get_bits(b, 33u, 1u) << 5);
    bl[3] = bc_get_bits(b, 13u, 1u) | (bc_get_bits(b, 60u, 1u) << 1) |
            (bc_get_bits(b, 70u, 1u) << 2) | (bc_get_bits(b, 76u, 1u) << 3) |
            (bc_get_bits(b, 34u, 1u) << 4);
    part  = bc_get_bits(b, 77u, 5u);
    break;

  case 26u: /* 2-subset, ep=8, delta=(5,5,6) */
    epb = 8u; db[0] = 5u; db[1] = 5u; db[2] = 6u;
    r[0]  = bc_get_bits(b, 5u, 8u);
    g[0]  = bc_get_bits(b, 15u, 8u);
    bl[0] = bc_get_bits(b, 25u, 8u);
    r[1]  = bc_get_bits(b, 35u, 5u);
    g[1]  = bc_get_bits(b, 45u, 5u);
    bl[1] = bc_get_bits(b, 55u, 6u);
    r[2]  = bc_get_bits(b, 65u, 5u);
    g[2]  = bc_get_bits(b, 41u, 4u) | (bc_get_bits(b, 24u, 1u) << 4);
    bl[2] = bc_get_bits(b, 61u, 4u) | (bc_get_bits(b, 14u, 1u) << 4) |
            (bc_get_bits(b, 23u, 1u) << 5);
    r[3]  = bc_get_bits(b, 71u, 5u);
    g[3]  = bc_get_bits(b, 51u, 4u) | (bc_get_bits(b, 40u, 1u) << 4);
    bl[3] = bc_get_bits(b, 50u, 1u) | (bc_get_bits(b, 13u, 1u) << 1) |
            (bc_get_bits(b, 70u, 1u) << 2) | (bc_get_bits(b, 76u, 1u) << 3) |
            (bc_get_bits_rev(b, 33u, 2u) << 4);
    part  = bc_get_bits(b, 77u, 5u);
    break;

  case 30u: /* 2-subset, direct (non-transformed), ep=6 */
    epb = 6u; transformed = false;
    r[0]  = bc_get_bits(b, 5u, 6u);
    g[0]  = bc_get_bits(b, 15u, 6u);
    bl[0] = bc_get_bits(b, 25u, 6u);
    r[1]  = bc_get_bits(b, 35u, 6u);
    g[1]  = bc_get_bits(b, 45u, 6u);
    bl[1] = bc_get_bits(b, 55u, 6u);
    r[2]  = bc_get_bits(b, 65u, 6u);
    g[2]  = bc_get_bits(b, 41u, 4u) | (bc_get_bits(b, 24u, 1u) << 4) |
            (bc_get_bits(b, 21u, 1u) << 5);
    bl[2] = bc_get_bits(b, 61u, 4u) | (bc_get_bits(b, 14u, 1u) << 4) |
            (bc_get_bits(b, 22u, 1u) << 5);
    r[3]  = bc_get_bits(b, 71u, 6u);
    g[3]  = bc_get_bits(b, 51u, 4u) | (bc_get_bits(b, 11u, 1u) << 4) |
            (bc_get_bits(b, 31u, 1u) << 5);
    bl[3] = bc_get_bits(b, 12u, 2u) | (bc_get_bits(b, 23u, 1u) << 2) |
            (bc_get_bits(b, 32u, 1u) << 3) | (bc_get_bits_rev(b, 33u, 2u) << 4);
    part  = bc_get_bits(b, 77u, 5u);
    break;

  case 3u: /* 1-subset, direct (non-transformed), ep=10 */
    epb = 10u; two_subset = false; transformed = false;
    r[0]  = bc_get_bits(b, 5u, 10u);
    g[0]  = bc_get_bits(b, 15u, 10u);
    bl[0] = bc_get_bits(b, 25u, 10u);
    r[1]  = bc_get_bits(b, 35u, 10u);
    g[1]  = bc_get_bits(b, 45u, 10u);
    bl[1] = bc_get_bits(b, 55u, 10u);
    break;

  case 7u: /* 1-subset, ep=11, delta=(9,9,9) */
    epb = 11u; db[0] = 9u; db[1] = 9u; db[2] = 9u; two_subset = false;
    r[0]  = bc_get_bits(b, 5u, 10u) | (bc_get_bits(b, 44u, 1u) << 10);
    g[0]  = bc_get_bits(b, 15u, 10u) | (bc_get_bits(b, 54u, 1u) << 10);
    bl[0] = bc_get_bits(b, 25u, 10u) | (bc_get_bits(b, 64u, 1u) << 10);
    r[1]  = bc_get_bits(b, 35u, 9u);
    g[1]  = bc_get_bits(b, 45u, 9u);
    bl[1] = bc_get_bits(b, 55u, 9u);
    break;

  case 11u: /* 1-subset, ep=12, delta=(8,8,8) */
    epb = 12u; db[0] = 8u; db[1] = 8u; db[2] = 8u; two_subset = false;
    r[0]  = bc_get_bits(b, 5u, 10u) | (bc_get_bits_rev(b, 43u, 2u) << 10);
    g[0]  = bc_get_bits(b, 15u, 10u) | (bc_get_bits_rev(b, 53u, 2u) << 10);
    bl[0] = bc_get_bits(b, 25u, 10u) | (bc_get_bits_rev(b, 63u, 2u) << 10);
    r[1]  = bc_get_bits(b, 35u, 8u);
    g[1]  = bc_get_bits(b, 45u, 8u);
    bl[1] = bc_get_bits(b, 55u, 8u);
    break;

  case 15u: /* 1-subset, ep=16, delta=(4,4,4) */
    epb = 16u; db[0] = 4u; db[1] = 4u; db[2] = 4u; two_subset = false;
    r[0]  = bc_get_bits(b, 5u, 10u) | (bc_get_bits_rev(b, 39u, 6u) << 10);
    g[0]  = bc_get_bits(b, 15u, 10u) | (bc_get_bits_rev(b, 49u, 6u) << 10);
    bl[0] = bc_get_bits(b, 25u, 10u) | (bc_get_bits_rev(b, 59u, 6u) << 10);
    r[1]  = bc_get_bits(b, 35u, 4u);
    g[1]  = bc_get_bits(b, 45u, 4u);
    bl[1] = bc_get_bits(b, 55u, 4u);
    break;

  default:
    /* Reserved mode (19, 23, 27, 31): output (0.0, 0.0, 0.0, 1.0) per Khronos spec. */
    for (int i = 0; i < 16; i++) {
      out_rgba16f[i * 4 + 0] = 0x0000u;
      out_rgba16f[i * 4 + 1] = 0x0000u;
      out_rgba16f[i * 4 + 2] = 0x0000u;
      out_rgba16f[i * 4 + 3] = 0x3C00u;
    }
    return;
  }

  int32_t ep[4][3];
  uint32_t num_ep = two_subset ? 4u : 2u;
  uint32_t ep_mask = (1u << epb) - 1u;

  for (uint32_t e = 0u; e < num_ep; e++) {
    ep[e][0] = (int32_t)r[e];
    ep[e][1] = (int32_t)g[e];
    ep[e][2] = (int32_t)bl[e];
  }

  if (is_signed) {
    for (uint32_t c = 0u; c < 3u; c++) {
      ep[0][c] = bc_sign_extend((uint32_t)ep[0][c], epb);
      for (uint32_t e = 1u; e < num_ep; e++) {
        ep[e][c] = bc_sign_extend((uint32_t)ep[e][c], transformed ? db[c] : epb);
      }
    }
  } else if (transformed) {
    for (uint32_t c = 0u; c < 3u; c++) {
      for (uint32_t e = 1u; e < num_ep; e++) {
        ep[e][c] = bc_sign_extend((uint32_t)ep[e][c], db[c]);
      }
    }
  }

  if (transformed) {
    for (uint32_t c = 0u; c < 3u; c++) {
      for (uint32_t e = 1u; e < num_ep; e++) {
        uint32_t sum = ((uint32_t)ep[0][c] + (uint32_t)ep[e][c]) & ep_mask;
        ep[e][c] = is_signed ? bc_sign_extend(sum, epb) : (int32_t)sum;
      }
    }
  }

  for (uint32_t e = 0u; e < num_ep; e++) {
    for (uint32_t c = 0u; c < 3u; c++) {
      ep[e][c] = bc6h_unquantize(ep[e][c], epb, is_signed);
    }
  }

  uint32_t pos = two_subset ? 82u : 65u;
  uint32_t anchor1 = two_subset ? (uint32_t)k_bptc_anchor2[part] : 0u;
  uint16_t pmask = two_subset ? k_bptc_part2[part] : 0u;

  for (uint32_t i = 0u; i < 16u; i++) {
    uint32_t subset = two_subset ? ((pmask >> i) & 1u) : 0u;
    bool is_anchor = (i == 0u) || (two_subset && i == anchor1);
    uint32_t ibits = two_subset ? (is_anchor ? 2u : 3u) : (is_anchor ? 3u : 4u);
    uint32_t idx = bc_read_seq(b, &pos, ibits);
    uint32_t w = two_subset ? (uint32_t)k_bptc_w3[idx] : (uint32_t)k_bptc_w4[idx];
    uint32_t e0_idx = subset * 2u;
    uint32_t e1_idx = subset * 2u + 1u;
    for (uint32_t c = 0u; c < 3u; c++) {
      int32_t val = bc6h_interp(ep[e0_idx][c], ep[e1_idx][c], w);
      out_rgba16f[i * 4u + c] = bc6h_finish_unquantize(val, is_signed);
    }
    out_rgba16f[i * 4u + 3u] = 0x3C00u; /* Alpha = 1.0 in FP16 */
  }
}

/* --- BC7 (BPTC UNORM / sRGB, Khronos Spec Section 20.1) --- */

typedef struct {
  uint8_t ns;   /* Number of subsets (1, 2, or 3) */
  uint8_t pb;   /* Partition bits (0, 4, or 6) */
  uint8_t rb;   /* Rotation bits (0 or 2) */
  uint8_t isb;  /* Index selection bit (0 or 1) */
  uint8_t cb;   /* Color channel bits per endpoint */
  uint8_t ab;   /* Alpha channel bits per endpoint (0 if none) */
  uint8_t epb;  /* Endpoint p-bit (0 or 1) */
  uint8_t spb;  /* Shared subset p-bit (0 or 1) */
  uint8_t ib;   /* Primary index bits (2, 3, or 4) */
  uint8_t ib2;  /* Secondary index bits (0, 2, or 3) */
} bc7_mode_info_t;

static const bc7_mode_info_t k_bc7_modes[8] = {
    /* M0 */ {3u, 4u, 0u, 0u, 4u, 0u, 1u, 0u, 3u, 0u},
    /* M1 */ {2u, 6u, 0u, 0u, 6u, 0u, 0u, 1u, 3u, 0u},
    /* M2 */ {3u, 6u, 0u, 0u, 5u, 0u, 0u, 0u, 2u, 0u},
    /* M3 */ {2u, 6u, 0u, 0u, 7u, 0u, 1u, 0u, 2u, 0u},
    /* M4 */ {1u, 0u, 2u, 1u, 5u, 6u, 0u, 0u, 2u, 3u},
    /* M5 */ {1u, 0u, 2u, 0u, 7u, 8u, 0u, 0u, 2u, 2u},
    /* M6 */ {1u, 0u, 0u, 0u, 7u, 7u, 1u, 0u, 4u, 0u},
    /* M7 */ {2u, 6u, 0u, 0u, 5u, 5u, 1u, 0u, 2u, 0u},
};

static inline uint8_t bc7_expand_bits(uint32_t v, uint32_t bits) {
  /* All BC7 effective channel widths are in [5..8], so 2*bits - 8 >= 2. */
  return (uint8_t)((v << (8u - bits)) | (v >> (2u * bits - 8u)));
}

static inline uint8_t bc7_interp(uint32_t e0, uint32_t e1, uint32_t w) {
  return (uint8_t)(((64u - w) * e0 + w * e1 + 32u) >> 6);
}

static inline uint32_t bc7_weight(uint32_t bits, uint32_t idx) {
  if (bits == 2u) return k_bptc_w2[idx];
  if (bits == 3u) return k_bptc_w3[idx];
  return k_bptc_w4[idx];
}

void kido_bc7_decode_block(const uint8_t block[16], uint8_t out_rgba[64]) {
  if (block[0] == 0u) {
    /* Reserved mode: all texels return (0, 0, 0, 0) per Khronos spec. */
    memset(out_rgba, 0, 64u);
    return;
  }

  uint32_t mode = 0u;
  while (((block[0] >> mode) & 1u) == 0u) mode++;

  const bc7_mode_info_t *mi = &k_bc7_modes[mode];
  bc_bits128_t b = bc_bits128_load(block);
  uint32_t pos = mode + 1u;

  uint32_t part = mi->pb ? bc_read_seq(b, &pos, mi->pb) : 0u;
  uint32_t rot = mi->rb ? bc_read_seq(b, &pos, mi->rb) : 0u;
  uint32_t isel = mi->isb ? bc_read_seq(b, &pos, mi->isb) : 0u;

  uint32_t num_ep = (uint32_t)mi->ns * 2u;
  uint32_t ep[6][4];
  for (uint32_t e = 0u; e < num_ep; e++) ep[e][0] = bc_read_seq(b, &pos, mi->cb);
  for (uint32_t e = 0u; e < num_ep; e++) ep[e][1] = bc_read_seq(b, &pos, mi->cb);
  for (uint32_t e = 0u; e < num_ep; e++) ep[e][2] = bc_read_seq(b, &pos, mi->cb);
  if (mi->ab > 0u) {
    for (uint32_t e = 0u; e < num_ep; e++) ep[e][3] = bc_read_seq(b, &pos, mi->ab);
  } else {
    for (uint32_t e = 0u; e < num_ep; e++) ep[e][3] = 255u;
  }

  uint32_t cb_eff = mi->cb;
  uint32_t ab_eff = mi->ab;
  if (mi->epb > 0u) {
    cb_eff++;
    if (mi->ab > 0u) ab_eff++;
    for (uint32_t e = 0u; e < num_ep; e++) {
      uint32_t pbit = bc_read_seq(b, &pos, 1u);
      ep[e][0] = (ep[e][0] << 1) | pbit;
      ep[e][1] = (ep[e][1] << 1) | pbit;
      ep[e][2] = (ep[e][2] << 1) | pbit;
      if (mi->ab > 0u) ep[e][3] = (ep[e][3] << 1) | pbit;
    }
  } else if (mi->spb > 0u) {
    cb_eff++;
    for (uint32_t s = 0u; s < mi->ns; s++) {
      uint32_t pbit = bc_read_seq(b, &pos, 1u);
      for (uint32_t k = 0u; k < 2u; k++) {
        uint32_t e = s * 2u + k;
        ep[e][0] = (ep[e][0] << 1) | pbit;
        ep[e][1] = (ep[e][1] << 1) | pbit;
        ep[e][2] = (ep[e][2] << 1) | pbit;
      }
    }
  }

  for (uint32_t e = 0u; e < num_ep; e++) {
    ep[e][0] = bc7_expand_bits(ep[e][0], cb_eff);
    ep[e][1] = bc7_expand_bits(ep[e][1], cb_eff);
    ep[e][2] = bc7_expand_bits(ep[e][2], cb_eff);
    if (mi->ab > 0u) {
      ep[e][3] = bc7_expand_bits(ep[e][3], ab_eff);
    }
  }

  uint32_t anchor1 = (mi->ns == 2u) ? (uint32_t)k_bptc_anchor2[part]
                   : (mi->ns == 3u) ? (uint32_t)k_bptc_anchor3_1[part]
                                    : 0u;
  uint32_t anchor2 = (mi->ns == 3u) ? (uint32_t)k_bptc_anchor3_2[part] : 0u;

  uint32_t idx1[16];
  uint32_t idx2[16];
  for (uint32_t i = 0u; i < 16u; i++) {
    bool is_anchor = (i == 0u) || (mi->ns >= 2u && i == anchor1) || (mi->ns == 3u && i == anchor2);
    idx1[i] = bc_read_seq(b, &pos, is_anchor ? (uint32_t)(mi->ib - 1u) : (uint32_t)mi->ib);
  }
  if (mi->ib2 > 0u) {
    for (uint32_t i = 0u; i < 16u; i++) {
      bool is_anchor = (i == 0u);
      idx2[i] = bc_read_seq(b, &pos, is_anchor ? (uint32_t)(mi->ib2 - 1u) : (uint32_t)mi->ib2);
    }
  }

  for (uint32_t i = 0u; i < 16u; i++) {
    uint32_t subset = 0u;
    if (mi->ns == 2u) {
      subset = (k_bptc_part2[part] >> i) & 1u;
    } else if (mi->ns == 3u) {
      subset = (k_bptc_part3[part] >> (2u * i)) & 3u;
    }
    uint32_t e0 = subset * 2u;
    uint32_t e1 = subset * 2u + 1u;

    uint32_t wc, wa;
    if (mi->ib2 == 0u) {
      wc = bc7_weight(mi->ib, idx1[i]);
      wa = wc;
    } else if (isel == 0u) {
      wc = bc7_weight(mi->ib, idx1[i]);
      wa = bc7_weight(mi->ib2, idx2[i]);
    } else {
      wc = bc7_weight(mi->ib2, idx2[i]);
      wa = bc7_weight(mi->ib, idx1[i]);
    }

    uint8_t rgba[4];
    rgba[0] = bc7_interp(ep[e0][0], ep[e1][0], wc);
    rgba[1] = bc7_interp(ep[e0][1], ep[e1][1], wc);
    rgba[2] = bc7_interp(ep[e0][2], ep[e1][2], wc);
    rgba[3] = (mi->ab > 0u) ? bc7_interp(ep[e0][3], ep[e1][3], wa) : 255u;

    if (rot != 0u) {
      uint8_t tmp = rgba[3];
      rgba[3] = rgba[rot - 1u];
      rgba[rot - 1u] = tmp;
    }

    out_rgba[i * 4u + 0u] = rgba[0];
    out_rgba[i * 4u + 1u] = rgba[1];
    out_rgba[i * 4u + 2u] = rgba[2];
    out_rgba[i * 4u + 3u] = rgba[3];
  }
}

/* --- Bounded 2D / 3D Region Decoder --- */

static void bc_decode_one_block(uint32_t bc_mtl_format, const uint8_t *blk, uint8_t out_blk[128]) {
  switch (bc_mtl_format) {
  case KIDO_MTL_FMT_BC1_RGBA:
  case KIDO_MTL_FMT_BC1_RGBA_SRGB:
    kido_bc1_decode_block(blk, out_blk);
    break;
  case KIDO_MTL_FMT_BC2_RGBA:
  case KIDO_MTL_FMT_BC2_RGBA_SRGB:
    kido_bc2_decode_block(blk, out_blk);
    break;
  case KIDO_MTL_FMT_BC3_RGBA:
  case KIDO_MTL_FMT_BC3_RGBA_SRGB:
    kido_bc3_decode_block(blk, out_blk);
    break;
  case KIDO_MTL_FMT_BC4_R_UNORM:
    kido_bc4_decode_block_unorm(blk, out_blk);
    break;
  case KIDO_MTL_FMT_BC4_R_SNORM:
    kido_bc4_decode_block_snorm(blk, (int8_t *)out_blk);
    break;
  case KIDO_MTL_FMT_BC5_RG_UNORM:
    kido_bc5_decode_block_unorm(blk, out_blk);
    break;
  case KIDO_MTL_FMT_BC5_RG_SNORM:
    kido_bc5_decode_block_snorm(blk, (int8_t *)out_blk);
    break;
  case KIDO_MTL_FMT_BC6H_RGB_FLOAT:
  case KIDO_MTL_FMT_BC6H_RGB_UFLOAT: {
    uint16_t tmp16[64];
    kido_bc6h_decode_block(blk, bc_mtl_format == KIDO_MTL_FMT_BC6H_RGB_FLOAT, tmp16);
    memcpy(out_blk, tmp16, sizeof(tmp16));
    break;
  }
  case KIDO_MTL_FMT_BC7_RGBA_UNORM:
  case KIDO_MTL_FMT_BC7_RGBA_SRGB:
    kido_bc7_decode_block(blk, out_blk);
    break;
  default:
    memset(out_blk, 0, 128u);
    break;
  }
}

bool kido_bc_decode_region(uint32_t bc_mtl_format,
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
  uint32_t blk_bytes = kido_bc_block_bytes(bc_mtl_format);
  uint32_t px_bytes = kido_bc_decoded_pixel_bytes(bc_mtl_format);
  if (blk_bytes == 0u || px_bytes == 0u || !src || !dst) return false;
  if (width == 0u || height == 0u || depth == 0u) return false;

  uint64_t blocks_w = ((uint64_t)width + 3ULL) / 4ULL;
  uint64_t blocks_h = ((uint64_t)height + 3ULL) / 4ULL;

  /* Overflow-checked source stride and total byte bounds. */
  if (blocks_w > UINT64_MAX / blk_bytes) return false;
  uint64_t min_src_row = blocks_w * blk_bytes;
  uint64_t eff_src_bpr = src_bytes_per_row ? src_bytes_per_row : min_src_row;
  if (eff_src_bpr < min_src_row) return false;
  uint64_t src_img_need = min_src_row;
  if (blocks_h > 1ULL) {
    if (eff_src_bpr > UINT64_MAX / (blocks_h - 1ULL)) return false;
    uint64_t span = (blocks_h - 1ULL) * eff_src_bpr;
    if (span > UINT64_MAX - src_img_need) return false;
    src_img_need += span;
  }
  uint64_t min_src_img = 0ULL;
  if (blocks_h > UINT64_MAX / eff_src_bpr) return false;
  min_src_img = blocks_h * eff_src_bpr;
  uint64_t eff_src_bpi = src_bytes_per_image ? src_bytes_per_image : min_src_img;
  uint64_t src_total = src_img_need;
  if (depth > 1u) {
    if (eff_src_bpi < src_img_need) return false;
    if (eff_src_bpi > UINT64_MAX / ((uint64_t)depth - 1ULL)) return false;
    uint64_t zspan = ((uint64_t)depth - 1ULL) * eff_src_bpi;
    if (zspan > UINT64_MAX - src_total) return false;
    src_total += zspan;
  }
  if (src_total > (uint64_t)src_bytes) return false;

  /* Overflow-checked destination stride and total byte bounds. */
  if ((uint64_t)width > UINT64_MAX / px_bytes) return false;
  uint64_t min_dst_row = (uint64_t)width * px_bytes;
  uint64_t eff_dst_bpr = dst_bytes_per_row ? dst_bytes_per_row : min_dst_row;
  if (eff_dst_bpr < min_dst_row) return false;
  uint64_t dst_img_need = min_dst_row;
  if (height > 1u) {
    if (eff_dst_bpr > UINT64_MAX / ((uint64_t)height - 1ULL)) return false;
    uint64_t span = ((uint64_t)height - 1ULL) * eff_dst_bpr;
    if (span > UINT64_MAX - dst_img_need) return false;
    dst_img_need += span;
  }
  if ((uint64_t)height > UINT64_MAX / eff_dst_bpr) return false;
  uint64_t min_dst_img = (uint64_t)height * eff_dst_bpr;
  uint64_t eff_dst_bpi = dst_bytes_per_image ? dst_bytes_per_image : min_dst_img;
  uint64_t dst_total = dst_img_need;
  if (depth > 1u) {
    if (eff_dst_bpi < dst_img_need) return false;
    if (eff_dst_bpi > UINT64_MAX / ((uint64_t)depth - 1ULL)) return false;
    uint64_t zspan = ((uint64_t)depth - 1ULL) * eff_dst_bpi;
    if (zspan > UINT64_MAX - dst_total) return false;
    dst_total += zspan;
  }
  if (dst_total > (uint64_t)dst_bytes) return false;

  uint8_t tmp_blk[128];
  size_t blk_row_bytes = (size_t)4u * (size_t)px_bytes;

  for (uint32_t z = 0u; z < depth; z++) {
    const uint8_t *src_slice = src + (size_t)((uint64_t)z * eff_src_bpi);
    uint8_t *dst_slice = dst + (size_t)((uint64_t)z * eff_dst_bpi);
    for (uint64_t by = 0ULL; by < blocks_h; by++) {
      const uint8_t *src_row = src_slice + (size_t)(by * eff_src_bpr);
      uint32_t py_base = (uint32_t)(by * 4ULL);
      uint32_t copy_h = height - py_base;
      if (copy_h > 4u) copy_h = 4u;
      for (uint64_t bx = 0ULL; bx < blocks_w; bx++) {
        const uint8_t *blk = src_row + (size_t)(bx * blk_bytes);
        uint32_t px_base = (uint32_t)(bx * 4ULL);
        uint32_t copy_w = width - px_base;
        if (copy_w > 4u) copy_w = 4u;
        bc_decode_one_block(bc_mtl_format, blk, tmp_blk);
        size_t copy_bytes = (size_t)copy_w * (size_t)px_bytes;
        for (uint32_t ry = 0u; ry < copy_h; ry++) {
          uint8_t *dst_px = dst_slice + (size_t)((uint64_t)(py_base + ry) * eff_dst_bpr) +
                            (size_t)((uint64_t)px_base * px_bytes);
          memcpy(dst_px, tmp_blk + (size_t)ry * blk_row_bytes, copy_bytes);
        }
      }
    }
  }
  return true;
}
