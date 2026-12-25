/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Exhaustive unit test suite for vk_bc_decode (Khronos Data Format Spec v1.3
 * BC1..BC7 block and region decoder).
 */
#include "vk_bc_decode.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Bit-writer helper for constructing exact BC6H/BC7 test blocks. */
typedef struct {
  uint8_t bytes[16];
  uint32_t pos;
} bit_writer_t;

static void bw_init(bit_writer_t *w) {
  memset(w, 0, sizeof(*w));
}

static void bw_put_at(bit_writer_t *w, uint32_t bit_pos, uint32_t val, uint32_t count) {
  for (uint32_t i = 0u; i < count; i++) {
    uint32_t bp = bit_pos + i;
    assert(bp < 128u);
    if ((val >> i) & 1u) {
      w->bytes[bp >> 3] |= (uint8_t)(1u << (bp & 7u));
    } else {
      w->bytes[bp >> 3] &= (uint8_t)~(1u << (bp & 7u));
    }
  }
}

static void bw_put_rev_at(bit_writer_t *w, uint32_t bit_pos, uint32_t val, uint32_t count) {
  uint32_t rev = 0u;
  for (uint32_t i = 0u; i < count; i++) {
    rev = (rev << 1) | ((val >> i) & 1u);
  }
  bw_put_at(w, bit_pos, rev, count);
}

static void bw_append(bit_writer_t *w, uint32_t val, uint32_t count) {
  bw_put_at(w, w->pos, val, count);
  w->pos += count;
}

static void test_format_metadata(void) {
  const uint32_t bc_fmts[14] = {
      KIDO_MTL_FMT_BC1_RGBA,       KIDO_MTL_FMT_BC1_RGBA_SRGB,
      KIDO_MTL_FMT_BC2_RGBA,       KIDO_MTL_FMT_BC2_RGBA_SRGB,
      KIDO_MTL_FMT_BC3_RGBA,       KIDO_MTL_FMT_BC3_RGBA_SRGB,
      KIDO_MTL_FMT_BC4_R_UNORM,    KIDO_MTL_FMT_BC4_R_SNORM,
      KIDO_MTL_FMT_BC5_RG_UNORM,   KIDO_MTL_FMT_BC5_RG_SNORM,
      KIDO_MTL_FMT_BC6H_RGB_FLOAT, KIDO_MTL_FMT_BC6H_RGB_UFLOAT,
      KIDO_MTL_FMT_BC7_RGBA_UNORM, KIDO_MTL_FMT_BC7_RGBA_SRGB,
  };
  const uint32_t exp_dec[14] = {
      KIDO_MTL_FMT_RGBA8_UNORM, KIDO_MTL_FMT_RGBA8_SRGB,
      KIDO_MTL_FMT_RGBA8_UNORM, KIDO_MTL_FMT_RGBA8_SRGB,
      KIDO_MTL_FMT_RGBA8_UNORM, KIDO_MTL_FMT_RGBA8_SRGB,
      KIDO_MTL_FMT_R8_UNORM,    KIDO_MTL_FMT_R8_SNORM,
      KIDO_MTL_FMT_RG8_UNORM,   KIDO_MTL_FMT_RG8_SNORM,
      KIDO_MTL_FMT_RGBA16_FLOAT, KIDO_MTL_FMT_RGBA16_FLOAT,
      KIDO_MTL_FMT_RGBA8_UNORM, KIDO_MTL_FMT_RGBA8_SRGB,
  };
  const uint32_t exp_blk[14] = {8, 8, 16, 16, 16, 16, 8, 8, 16, 16, 16, 16, 16, 16};
  const uint32_t exp_px[14]  = {4, 4, 4, 4, 4, 4, 1, 1, 2, 2, 8, 8, 4, 4};

  for (size_t i = 0; i < 14u; i++) {
    assert(kido_bc_is_format(bc_fmts[i]));
    assert(kido_bc_decoded_mtl_format(bc_fmts[i]) == exp_dec[i]);
    assert(kido_bc_block_bytes(bc_fmts[i]) == exp_blk[i]);
    assert(kido_bc_decoded_pixel_bytes(bc_fmts[i]) == exp_px[i]);
  }
  const uint32_t non_bc[] = {0u, 10u, 70u, 71u, 115u, 129u, 136u, 154u, 204u, 252u, 9999u};
  for (size_t i = 0; i < sizeof(non_bc) / sizeof(non_bc[0]); i++) {
    assert(!kido_bc_is_format(non_bc[i]));
    assert(kido_bc_decoded_mtl_format(non_bc[i]) == 0u);
    assert(kido_bc_block_bytes(non_bc[i]) == 0u);
    assert(kido_bc_decoded_pixel_bytes(non_bc[i]) == 0u);
  }
  printf("  [PASS] format metadata (14 BC formats + non-BC rejections)\n");
}

static void test_bc1(void) {
  /* 4-color mode: c0 = pure red (0xF800), c1 = pure blue (0x001F), c0 > c1. */
  uint8_t blk4[8] = {
      0x00u, 0xF8u, /* c0 = 0xF800 -> (255, 0, 0) */
      0x1Fu, 0x00u, /* c1 = 0x001F -> (0, 0, 255) */
      0xE4u, 0xE4u, 0xE4u, 0xE4u, /* pixels: 0, 1, 2, 3 repeated 4 times */
  };
  uint8_t rgba[64];
  kido_bc1_decode_block(blk4, rgba);
  for (int row = 0; row < 4; row++) {
    int b = row * 16;
    assert(rgba[b + 0] == 255u && rgba[b + 1] == 0u && rgba[b + 2] == 0u && rgba[b + 3] == 255u);
    assert(rgba[b + 4] == 0u && rgba[b + 5] == 0u && rgba[b + 6] == 255u && rgba[b + 7] == 255u);
    assert(rgba[b + 8] == 170u && rgba[b + 9] == 0u && rgba[b + 10] == 85u && rgba[b + 11] == 255u);
    assert(rgba[b + 12] == 85u && rgba[b + 13] == 0u && rgba[b + 14] == 170u && rgba[b + 15] == 255u);
  }

  /* 3-color + transparent black mode: c0 = blue (0x001F), c1 = red (0xF800), c0 <= c1. */
  uint8_t blk3[8] = {
      0x1Fu, 0x00u, /* c0 = (0, 0, 255) */
      0x00u, 0xF8u, /* c1 = (255, 0, 0) */
      0xE4u, 0x00u, 0x00u, 0x00u, /* row 0: 0, 1, 2, 3 */
  };
  kido_bc1_decode_block(blk3, rgba);
  assert(rgba[0] == 0u && rgba[1] == 0u && rgba[2] == 255u && rgba[3] == 255u);
  assert(rgba[4] == 255u && rgba[5] == 0u && rgba[6] == 0u && rgba[7] == 255u);
  assert(rgba[8] == 127u && rgba[9] == 0u && rgba[10] == 127u && rgba[11] == 255u);
  assert(rgba[12] == 0u && rgba[13] == 0u && rgba[14] == 0u && rgba[15] == 0u);

  /* Equal endpoints c0 == c1 = green (0x07E0): index 3 must still be transparent black. */
  uint8_t blkeq[8] = {0xE0u, 0x07u, 0xE0u, 0x07u, 0xFFu, 0xFFu, 0xFFu, 0xFFu};
  kido_bc1_decode_block(blkeq, rgba);
  for (int i = 0; i < 64; i++) assert(rgba[i] == 0u);

  printf("  [PASS] BC1 (4-color, 3-color + transparent black, c0==c1)\n");
}

static void test_bc2(void) {
  /* Explicit 4-bit alpha 0..15 across 16 pixels; color c0 < c1 MUST still use 4-color mode! */
  uint8_t blk[16] = {
      0x10u, 0x32u, 0x54u, 0x76u, 0x98u, 0xBAu, 0xDCu, 0xFEu, /* alpha 0,1,2,...,15 */
      0x1Fu, 0x00u, /* c0 = (0,0,255) < c1 */
      0x00u, 0xF8u, /* c1 = (255,0,0) */
      0xE4u, 0xE4u, 0xE4u, 0xE4u, /* indices 0,1,2,3 per row */
  };
  uint8_t rgba[64];
  kido_bc2_decode_block(blk, rgba);
  for (int i = 0; i < 16; i++) {
    assert(rgba[i * 4 + 3] == (uint8_t)(i * 17));
  }
  /* Index 2 -> (85, 0, 170), Index 3 -> (170, 0, 85), NOT transparent black! */
  assert(rgba[8] == 85u && rgba[9] == 0u && rgba[10] == 170u && rgba[11] == 34u);
  assert(rgba[12] == 170u && rgba[13] == 0u && rgba[14] == 85u && rgba[15] == 51u);

  printf("  [PASS] BC2 (explicit 4-bit alpha + 4-color RGB when c0 <= c1)\n");
}

static void test_bc3_bc4_bc5(void) {
  /* BC4 UNORM 8-value interpolation (e0=210 > e1=70 -> step = 20 exact). */
  uint8_t b4_8[8] = {210u, 70u, 0u, 0u, 0u, 0u, 0u, 0u};
  /* Pack indices 0..7 in pixels 0..7 and 7..0 in pixels 8..15. */
  uint64_t idx = 0ULL;
  for (int i = 0; i < 8; i++) idx |= ((uint64_t)i << (3 * i));
  for (int i = 0; i < 8; i++) idx |= ((uint64_t)(7 - i) << (3 * (8 + i)));
  for (int i = 0; i < 6; i++) b4_8[2 + i] = (uint8_t)((idx >> (8 * i)) & 0xFFu);

  uint8_t out_u[16];
  kido_bc4_decode_block_unorm(b4_8, out_u);
  const uint8_t exp8[8] = {210u, 70u, 190u, 170u, 150u, 130u, 110u, 90u};
  for (int i = 0; i < 8; i++) {
    assert(out_u[i] == exp8[i]);
    assert(out_u[8 + i] == exp8[7 - i]);
  }

  /* BC4 UNORM 6-value interpolation (e0=50 <= e1=200 -> step = 30 exact, lut[6]=0, lut[7]=255). */
  uint8_t b4_6[8] = {50u, 200u, b4_8[2], b4_8[3], b4_8[4], b4_8[5], b4_8[6], b4_8[7]};
  kido_bc4_decode_block_unorm(b4_6, out_u);
  const uint8_t exp6[8] = {50u, 200u, 80u, 110u, 140u, 170u, 0u, 255u};
  for (int i = 0; i < 8; i++) assert(out_u[i] == exp6[i]);

  /* BC4 SNORM 8-value interpolation (e0=70 > e1=-70 -> step = 20 exact). */
  uint8_t b4s_8[8] = {70u, (uint8_t)(int8_t)-70, b4_8[2], b4_8[3], b4_8[4], b4_8[5], b4_8[6], b4_8[7]};
  int8_t out_s[16];
  kido_bc4_decode_block_snorm(b4s_8, out_s);
  const int8_t exps8[8] = {70, -70, 50, 30, 10, -10, -30, -50};
  for (int i = 0; i < 8; i++) assert(out_s[i] == exps8[i]);

  /* BC4 SNORM 6-value interpolation with -128 clamp to -127! */
  uint8_t b4s_6[8] = {(uint8_t)(int8_t)-128, (uint8_t)(int8_t)127,
                      b4_8[2], b4_8[3], b4_8[4], b4_8[5], b4_8[6], b4_8[7]};
  kido_bc4_decode_block_snorm(b4s_6, out_s);
  assert(out_s[0] == -127); /* -128 clamped to -127 */
  assert(out_s[1] == 127);
  assert(out_s[6] == -127);
  assert(out_s[7] == 127);
  /* Symmetric rounding check: (4*(-127) + 127)/5 = -381/5 = -76.2 -> -76. */
  assert(out_s[2] == -76 && out_s[3] == -25 && out_s[4] == 25 && out_s[5] == 76);

  /* BC4 SNORM -127 > -128 corner case: all 8 entries must decode to -127. */
  uint8_t b4s_edge[8] = {(uint8_t)(int8_t)-127, (uint8_t)(int8_t)-128,
                         b4_8[2], b4_8[3], b4_8[4], b4_8[5], b4_8[6], b4_8[7]};
  kido_bc4_decode_block_snorm(b4s_edge, out_s);
  for (int i = 0; i < 16; i++) assert(out_s[i] == -127);

  /* BC3: combine b4_6 alpha + color c0 < c1 (must still use 4-color mode). */
  uint8_t bc3[16];
  memcpy(bc3, b4_6, 8);
  bc3[8] = 0x1Fu; bc3[9] = 0x00u;  /* c0 = blue */
  bc3[10] = 0x00u; bc3[11] = 0xF8u; /* c1 = red */
  bc3[12] = 0xE4u; bc3[13] = 0xE4u; bc3[14] = 0xE4u; bc3[15] = 0xE4u;
  uint8_t rgba[64];
  kido_bc3_decode_block(bc3, rgba);
  for (int i = 0; i < 8; i++) assert(rgba[i * 4 + 3] == exp6[i]);
  assert(rgba[12] == 170u && rgba[13] == 0u && rgba[14] == 85u);

  /* BC5 UNORM & SNORM dual channels. */
  uint8_t bc5u[16];
  memcpy(bc5u, b4_8, 8);
  memcpy(bc5u + 8, b4_6, 8);
  uint8_t rg_u[32];
  kido_bc5_decode_block_unorm(bc5u, rg_u);
  for (int i = 0; i < 8; i++) {
    assert(rg_u[i * 2 + 0] == exp8[i]);
    assert(rg_u[i * 2 + 1] == exp6[i]);
  }

  uint8_t bc5s[16];
  memcpy(bc5s, b4s_8, 8);
  memcpy(bc5s + 8, b4s_6, 8);
  int8_t rg_s[32];
  kido_bc5_decode_block_snorm(bc5s, rg_s);
  for (int i = 0; i < 8; i++) {
    assert(rg_s[i * 2 + 0] == exps8[i]);
  }
  assert(rg_s[0 * 2 + 1] == -127 && rg_s[1 * 2 + 1] == 127 &&
         rg_s[6 * 2 + 1] == -127 && rg_s[7 * 2 + 1] == 127);

  printf("  [PASS] BC3 / BC4 / BC5 (UNORM & SNORM, 6/8-interp, -128 clamp)\n");
}

/* Helper to verify no NaN or Inf appears in any BC6H decoded FP16 pixel. */
static void assert_bc6h_finite_and_alpha1(const uint16_t px[64]) {
  for (int i = 0; i < 16; i++) {
    for (int c = 0; c < 3; c++) {
      uint16_t h = px[i * 4 + c];
      assert((h & 0x7C00u) != 0x7C00u); /* exponent != 31 -> finite! */
    }
    assert(px[i * 4 + 3] == 0x3C00u); /* alpha == 1.0 */
  }
}

static uint16_t ref_bc6h_finish_u(uint32_t x, uint32_t epb) {
  uint32_t unq;
  if (epb >= 15u) unq = x;
  else if (x == 0u) unq = 0u;
  else if (x == ((1u << epb) - 1u)) unq = 0xFFFFu;
  else unq = ((x << 15) + 0x4000u) >> (epb - 1u);
  return (uint16_t)((unq * 31u) >> 6);
}

static uint16_t ref_bc6h_finish_s(int32_t x, uint32_t epb) {
  int32_t unq;
  if (epb >= 16u) {
    unq = x;
  } else {
    bool neg = x < 0;
    uint32_t ax = (uint32_t)(neg ? -x : x);
    uint32_t mag;
    if (ax == 0u) mag = 0u;
    else if (ax >= ((1u << (epb - 1u)) - 1u)) mag = 0x7FFFu;
    else mag = ((ax << 15) + 0x4000u) >> (epb - 1u);
    unq = neg ? -(int32_t)mag : (int32_t)mag;
  }
  if (unq < 0) {
    uint32_t h = ((uint32_t)(-unq) * 31u) >> 5;
    if (h > 0x7BFFu) h = 0x7BFFu;
    return (uint16_t)(0x8000u | h);
  }
  uint32_t h = ((uint32_t)unq * 31u) >> 5;
  if (h > 0x7BFFu) h = 0x7BFFu;
  return (uint16_t)h;
}

static void test_bc6h(void) {
  uint16_t px[64];

  /* 1. All 4 reserved modes (19, 23, 27, 31) must output (0, 0, 0, 1.0). */
  const uint8_t res_modes[4] = {19u, 23u, 27u, 31u};
  for (int m = 0; m < 4; m++) {
    uint8_t blk[16];
    memset(blk, 0xFF, sizeof(blk));
    blk[0] = (uint8_t)((blk[0] & ~0x1Fu) | res_modes[m]);
    for (int s = 0; s < 2; s++) {
      kido_bc6h_decode_block(blk, s != 0, px);
      for (int i = 0; i < 16; i++) {
        assert(px[i * 4 + 0] == 0x0000u);
        assert(px[i * 4 + 1] == 0x0000u);
        assert(px[i * 4 + 2] == 0x0000u);
        assert(px[i * 4 + 3] == 0x3C00u);
      }
    }
  }

  /* 2. Mode 3 (1-subset, direct 10-bit endpoints): verify endpoints + midpoints (unsigned & signed). */
  {
    bit_writer_t bw;
    bw_init(&bw);
    bw_put_at(&bw, 0u, 3u, 5u);     /* mode 3 */
    bw_put_at(&bw, 5u, 0u, 10u);    /* r0 = 0 */
    bw_put_at(&bw, 15u, 512u, 10u); /* g0 = 512 (unsigned) / -512 (signed) */
    bw_put_at(&bw, 25u, 1023u, 10u);/* b0 = 1023 (unsigned) / -1 (signed) */
    bw_put_at(&bw, 35u, 1023u, 10u);/* r1 = 1023 */
    bw_put_at(&bw, 45u, 511u, 10u); /* g1 = 511 */
    bw_put_at(&bw, 55u, 0u, 10u);   /* b1 = 0 */
    /* Pixel 0 (anchor, 3 bits): idx=0; Pixel 1 (4 bits): idx=15 (endpoint 1). */
    bw_put_at(&bw, 65u, 0u, 3u);
    bw_put_at(&bw, 68u, 15u, 4u);

    kido_bc6h_decode_block(bw.bytes, false, px);
    assert_bc6h_finite_and_alpha1(px);
    assert(px[0] == 0x0000u);
    assert(px[1] == ref_bc6h_finish_u(512u, 10u));
    assert(px[2] == 0x7BFFu); /* max finite FP16 = 65504.0 */
    assert(px[4] == 0x7BFFu);
    assert(px[5] == ref_bc6h_finish_u(511u, 10u));
    assert(px[6] == 0x0000u);

    kido_bc6h_decode_block(bw.bytes, true, px);
    assert_bc6h_finite_and_alpha1(px);
    assert(px[0] == 0x0000u);
    assert(px[1] == 0xFBFFu); /* -512 in signed 10-bit -> -65504.0 */
    assert(px[2] == ref_bc6h_finish_s(-1, 10u));
    assert(px[4] == ref_bc6h_finish_s(-1, 10u));
    assert(px[5] == 0x7BFFu); /* +511 in signed 10-bit -> +65504.0 */
    assert(px[6] == 0x0000u);
  }

  /* 3. Mode 15 (1-subset, ep=16 with REVERSED upper 6 bits + 4-bit signed delta):
     test -32768 signed clamping -> 0xFBFF (never -Inf 0xFC00) and positive delta wrap! */
  {
    bit_writer_t bw;
    bw_init(&bw);
    bw_put_at(&bw, 0u, 15u, 5u);
    uint32_t r0 = 0x8000u; /* -32768 signed / 32768 unsigned */
    uint32_t g0 = 0x3C00u; /* +15360 */
    uint32_t b0 = 0x7FFFu; /* +32767 */
    bw_put_at(&bw, 5u, r0 & 0x3FFu, 10u);
    bw_put_rev_at(&bw, 39u, (r0 >> 10) & 0x3Fu, 6u);
    bw_put_at(&bw, 15u, g0 & 0x3FFu, 10u);
    bw_put_rev_at(&bw, 49u, (g0 >> 10) & 0x3Fu, 6u);
    bw_put_at(&bw, 25u, b0 & 0x3FFu, 10u);
    bw_put_rev_at(&bw, 59u, (b0 >> 10) & 0x3Fu, 6u);
    /* Deltas: dr = +2, dg = -4 (0xC in 4-bit two's comp), db = +0. */
    bw_put_at(&bw, 35u, 2u, 4u);
    bw_put_at(&bw, 45u, 0xCu, 4u);
    bw_put_at(&bw, 55u, 0u, 4u);
    bw_put_at(&bw, 65u, 0u, 3u);  /* px 0 -> e0 */
    bw_put_at(&bw, 68u, 15u, 4u); /* px 1 -> e1 */

    kido_bc6h_decode_block(bw.bytes, true, px);
    assert_bc6h_finite_and_alpha1(px);
    assert(px[0] == 0xFBFFu); /* -32768 clamped to -65504.0 (0xFBFF), NOT -Inf! */
    assert(px[1] == ref_bc6h_finish_s(0x3C00, 16u));
    assert(px[2] == 0x7BFFu);
    assert(px[4] == ref_bc6h_finish_s(-32766, 16u));
    assert(px[5] == ref_bc6h_finish_s(0x3C00 - 4, 16u));
    assert(px[6] == 0x7BFFu);

    kido_bc6h_decode_block(bw.bytes, false, px);
    assert_bc6h_finite_and_alpha1(px);
    assert(px[0] == ref_bc6h_finish_u(0x8000u, 16u));
    assert(px[4] == ref_bc6h_finish_u(0x8002u, 16u));
    assert(px[5] == ref_bc6h_finish_u(0x3C00u - 4u, 16u));
  }

  /* 4. Mode 11 (1-subset, ep=12, reversed upper 2 bits) and Mode 7 (1-subset, ep=11). */
  {
    bit_writer_t bw;
    bw_init(&bw);
    bw_put_at(&bw, 0u, 11u, 5u);
    uint32_t r0 = 0xB23u; /* bits 11..10 = 10b */
    uint32_t g0 = 0x511u; /* bits 11..10 = 01b */
    uint32_t b0 = 0xC05u; /* bits 11..10 = 11b */
    bw_put_at(&bw, 5u, r0 & 0x3FFu, 10u);
    bw_put_rev_at(&bw, 43u, (r0 >> 10) & 3u, 2u);
    bw_put_at(&bw, 15u, g0 & 0x3FFu, 10u);
    bw_put_rev_at(&bw, 53u, (g0 >> 10) & 3u, 2u);
    bw_put_at(&bw, 25u, b0 & 0x3FFu, 10u);
    bw_put_rev_at(&bw, 63u, (b0 >> 10) & 3u, 2u);
    bw_put_at(&bw, 35u, 10u, 8u);   /* dr = +10 */
    bw_put_at(&bw, 45u, 0xF6u, 8u); /* dg = -10 */
    bw_put_at(&bw, 55u, 5u, 8u);    /* db = +5 */
    bw_put_at(&bw, 65u, 0u, 3u);
    bw_put_at(&bw, 68u, 15u, 4u);
    kido_bc6h_decode_block(bw.bytes, false, px);
    assert_bc6h_finite_and_alpha1(px);
    assert(px[0] == ref_bc6h_finish_u(r0, 12u));
    assert(px[1] == ref_bc6h_finish_u(g0, 12u));
    assert(px[2] == ref_bc6h_finish_u(b0, 12u));
    assert(px[4] == ref_bc6h_finish_u(r0 + 10u, 12u));
    assert(px[5] == ref_bc6h_finish_u(g0 - 10u, 12u));
    assert(px[6] == ref_bc6h_finish_u(b0 + 5u, 12u));
  }

  /* 5. Mode 0 (2-subset, ep=10, delta=(5,5,5), partition 0: left half=0, right half=1, anchor1=15). */
  {
    bit_writer_t bw;
    bw_init(&bw);
    bw_put_at(&bw, 0u, 0u, 2u);     /* mode 0 */
    bw_put_at(&bw, 5u, 100u, 10u);  /* r0 = 100 */
    bw_put_at(&bw, 15u, 200u, 10u); /* g0 = 200 */
    bw_put_at(&bw, 25u, 300u, 10u); /* b0 = 300 */
    bw_put_at(&bw, 35u, 10u, 5u);   /* r1 delta = +10 -> 110 */
    bw_put_at(&bw, 45u, 28u, 5u);   /* g1 delta = -4 -> 196 */
    bw_put_at(&bw, 55u, 5u, 5u);    /* b1 delta = +5 -> 305 */
    /* Subset 1: r2 delta = +7, g2 delta = -16 (bit4=1 at pos 2, bits3:0=0 at pos 41), b2 delta = +12 (0x0C) */
    bw_put_at(&bw, 65u, 7u, 5u);
    bw_put_at(&bw, 2u, 1u, 1u);
    bw_put_at(&bw, 41u, 0u, 4u);
    bw_put_at(&bw, 3u, 0u, 1u);
    bw_put_at(&bw, 61u, 12u, 4u);
    /* Subset 1 ep3: r3 delta = +3, g3 delta = +1 (bit4=0@40, bits3:0=1@51), b3 delta = -1 (0x1F scattered) */
    bw_put_at(&bw, 71u, 3u, 5u);
    bw_put_at(&bw, 40u, 0u, 1u);
    bw_put_at(&bw, 51u, 1u, 4u);
    bw_put_at(&bw, 50u, 1u, 1u); /* B3[0] */
    bw_put_at(&bw, 60u, 1u, 1u); /* B3[1] */
    bw_put_at(&bw, 70u, 1u, 1u); /* B3[2] */
    bw_put_at(&bw, 76u, 1u, 1u); /* B3[3] */
    bw_put_at(&bw, 4u, 1u, 1u);  /* B3[4] */
    bw_put_at(&bw, 77u, 0u, 5u); /* partition 0: pixels 0,1 in subset 0; pixels 2,3 in subset 1 */
    /* Indices start at bit 82: px0(2b)=0, px1(3b)=7, px2(3b)=0, px3(3b)=7 */
    bw_put_at(&bw, 82u, 0u, 2u);
    bw_put_at(&bw, 84u, 7u, 3u);
    bw_put_at(&bw, 87u, 0u, 3u);
    bw_put_at(&bw, 90u, 7u, 3u);

    kido_bc6h_decode_block(bw.bytes, false, px);
    assert_bc6h_finite_and_alpha1(px);
    /* px0 -> (100, 200, 300), px1 -> (110, 196, 305) */
    assert(px[0] == ref_bc6h_finish_u(100u, 10u));
    assert(px[1] == ref_bc6h_finish_u(200u, 10u));
    assert(px[2] == ref_bc6h_finish_u(300u, 10u));
    assert(px[4] == ref_bc6h_finish_u(110u, 10u));
    assert(px[5] == ref_bc6h_finish_u(196u, 10u));
    assert(px[6] == ref_bc6h_finish_u(305u, 10u));
    /* px2 -> (107, 184, 312), px3 -> (103, 201, 299) */
    assert(px[8] == ref_bc6h_finish_u(107u, 10u));
    assert(px[9] == ref_bc6h_finish_u(184u, 10u));
    assert(px[10] == ref_bc6h_finish_u(312u, 10u));
    assert(px[12] == ref_bc6h_finish_u(103u, 10u));
    assert(px[13] == ref_bc6h_finish_u(201u, 10u));
    assert(px[14] == ref_bc6h_finish_u(299u, 10u));
  }

  /* 6. Smoke-fuzz all 14 valid modes with deterministic patterns in both signed & unsigned:
     verify finite FP16 outputs, alpha == 1.0, and zero UB/ASan violations. */
  const uint8_t valid_modes[14] = {0, 1, 2, 6, 10, 14, 18, 22, 26, 30, 3, 7, 11, 15};
  uint32_t rng = 0x12345678u;
  for (int mi = 0; mi < 14; mi++) {
    uint8_t m = valid_modes[mi];
    for (int trial = 0; trial < 32; trial++) {
      uint8_t blk[16];
      for (int k = 0; k < 16; k++) {
        rng = rng * 1664525u + 1013904223u;
        blk[k] = (uint8_t)(rng >> 24);
      }
      if (m < 2u) {
        blk[0] = (uint8_t)((blk[0] & ~0x03u) | m);
      } else {
        blk[0] = (uint8_t)((blk[0] & ~0x1Fu) | m);
      }
      kido_bc6h_decode_block(blk, false, px);
      assert_bc6h_finite_and_alpha1(px);
      kido_bc6h_decode_block(blk, true, px);
      assert_bc6h_finite_and_alpha1(px);
    }
  }

  printf("  [PASS] BC6H (all 14 modes, reserved modes, reversed bits, signed -32768 clamp, fuzz)\n");
}

static void test_bc7(void) {
  uint8_t rgba[64];

  /* 1. Reserved mode (block[0] == 0) -> all zeros. */
  {
    uint8_t blk[16];
    memset(blk, 0xFF, sizeof(blk));
    blk[0] = 0x00u;
    kido_bc7_decode_block(blk, rgba);
    for (int i = 0; i < 64; i++) assert(rgba[i] == 0u);
  }

  /* 2. Mode 6 (1-subset, 7b RGBA + endpoint p-bits = exact 8-bit endpoints, 4-bit indices). */
  {
    bit_writer_t bw;
    bw_init(&bw);
    bw_append(&bw, 1u << 6, 7u); /* mode 6 = 0b1000000 */
    /* Endpoint 0: (20, 40, 60, 80) -> top 7 bits + p0=0 */
    /* Endpoint 1: (221, 201, 181, 161) -> top 7 bits + p1=1 */
    bw_append(&bw, 20u >> 1, 7u);  bw_append(&bw, 221u >> 1, 7u);
    bw_append(&bw, 40u >> 1, 7u);  bw_append(&bw, 201u >> 1, 7u);
    bw_append(&bw, 60u >> 1, 7u);  bw_append(&bw, 181u >> 1, 7u);
    bw_append(&bw, 80u >> 1, 7u);  bw_append(&bw, 161u >> 1, 7u);
    bw_append(&bw, 0u, 1u);        bw_append(&bw, 1u, 1u);
    /* Pixel 0 (anchor, 3 bits): idx=0; Pixel 1..15 (4 bits): idx=i. */
    bw_append(&bw, 0u, 3u);
    for (uint32_t i = 1u; i < 16u; i++) bw_append(&bw, i, 4u);
    assert(bw.pos == 128u);

    kido_bc7_decode_block(bw.bytes, rgba);
    assert(rgba[0] == 20u && rgba[1] == 40u && rgba[2] == 60u && rgba[3] == 80u);
    assert(rgba[15 * 4 + 0] == 221u && rgba[15 * 4 + 1] == 201u &&
           rgba[15 * 4 + 2] == 181u && rgba[15 * 4 + 3] == 161u);
    /* Check pixel 8 (w4[8] = 34): ((30*20 + 34*221 + 32) >> 6) = (600+7514+32)/64 = 127. */
    assert(rgba[8 * 4 + 0] == 127u);
  }

  /* 3. Mode 4 (1-subset, rotations 0..3, index_selection 0 and 1). */
  for (uint32_t rot = 0u; rot < 4u; rot++) {
    for (uint32_t isel = 0u; isel < 2u; isel++) {
      bit_writer_t bw;
      bw_init(&bw);
      bw_append(&bw, 1u << 4, 5u); /* mode 4 */
      bw_append(&bw, rot, 2u);
      bw_append(&bw, isel, 1u);
      /* 5-bit RGB endpoints: e0=(0,0,0), e1=(31,16,8) -> expanded (255, 132, 66) */
      bw_append(&bw, 0u, 5u); bw_append(&bw, 31u, 5u);
      bw_append(&bw, 0u, 5u); bw_append(&bw, 16u, 5u);
      bw_append(&bw, 0u, 5u); bw_append(&bw, 8u, 5u);
      /* 6-bit A endpoints: e0=0, e1=63 -> expanded 255 */
      bw_append(&bw, 0u, 6u); bw_append(&bw, 63u, 6u);
      /* 2-bit index stream (31 bits): px0(1b)=0, px1(2b)=3 (max), rest 0 */
      bw_append(&bw, 0u, 1u);
      bw_append(&bw, 3u, 2u);
      for (int i = 2; i < 16; i++) bw_append(&bw, 0u, 2u);
      /* 3-bit index stream (47 bits): px0(2b)=0, px1(3b)=0, px2(3b)=7 (max), rest 0 */
      bw_append(&bw, 0u, 2u);
      bw_append(&bw, 0u, 3u);
      bw_append(&bw, 7u, 3u);
      for (int i = 3; i < 16; i++) bw_append(&bw, 0u, 3u);
      assert(bw.pos == 128u);

      kido_bc7_decode_block(bw.bytes, rgba);
      /* At px1: idx1=3 (w=64), idx2=0 (w=0).
         If isel==0: color=(255,132,66), alpha=0.
         If isel==1: color=(0,0,0), alpha=255. */
      uint8_t exp[4];
      if (isel == 0u) {
        exp[0] = 255u; exp[1] = 132u; exp[2] = 66u; exp[3] = 0u;
      } else {
        exp[0] = 0u; exp[1] = 0u; exp[2] = 0u; exp[3] = 255u;
      }
      if (rot != 0u) {
        uint8_t t = exp[3];
        exp[3] = exp[rot - 1u];
        exp[rot - 1u] = t;
      }
      assert(rgba[4] == exp[0] && rgba[5] == exp[1] && rgba[6] == exp[2] && rgba[7] == exp[3]);
    }
  }

  /* 4. Mode 5 (1-subset, rotations 0..3, 7b RGB + 8b A, two 2-bit index streams). */
  for (uint32_t rot = 0u; rot < 4u; rot++) {
    bit_writer_t bw;
    bw_init(&bw);
    bw_append(&bw, 1u << 5, 6u); /* mode 5 */
    bw_append(&bw, rot, 2u);
    /* RGB 7b: e0=(10,20,30), e1=(100,110,120); A 8b: e0=17, e1=233 */
    bw_append(&bw, 10u, 7u); bw_append(&bw, 100u, 7u);
    bw_append(&bw, 20u, 7u); bw_append(&bw, 110u, 7u);
    bw_append(&bw, 30u, 7u); bw_append(&bw, 120u, 7u);
    bw_append(&bw, 17u, 8u); bw_append(&bw, 233u, 8u);
    /* Color idx: px0(1b)=0, px1(2b)=3, rest 0 */
    bw_append(&bw, 0u, 1u); bw_append(&bw, 3u, 2u);
    for (int i = 2; i < 16; i++) bw_append(&bw, 0u, 2u);
    /* Alpha idx: px0(1b)=0, px1(2b)=0, rest 0 */
    bw_append(&bw, 0u, 1u);
    for (int i = 1; i < 16; i++) bw_append(&bw, 0u, 2u);
    assert(bw.pos == 128u);

    kido_bc7_decode_block(bw.bytes, rgba);
    uint8_t exp[4] = {
        (uint8_t)((100u << 1) | (100u >> 6)),
        (uint8_t)((110u << 1) | (110u >> 6)),
        (uint8_t)((120u << 1) | (120u >> 6)),
        17u,
    };
    if (rot != 0u) {
      uint8_t t = exp[3];
      exp[3] = exp[rot - 1u];
      exp[rot - 1u] = t;
    }
    assert(rgba[4] == exp[0] && rgba[5] == exp[1] && rgba[6] == exp[2] && rgba[7] == exp[3]);
  }

  /* 5. Mode 0 (3-subset, 4b part=0: px0 in s0, px3 in s1, px15 in s2), p-bits, alpha=255. */
  {
    bit_writer_t bw;
    bw_init(&bw);
    bw_append(&bw, 1u, 1u);  /* mode 0 */
    bw_append(&bw, 0u, 4u);  /* partition 0: 0,0,1,1 / 0,0,1,1 / 0,2,2,1 / 2,2,2,2 */
    /* R endpoints (6 x 4b): s0=(15,15), s1=(0,0), s2=(0,0) */
    bw_append(&bw, 15u, 4u); bw_append(&bw, 15u, 4u);
    bw_append(&bw, 0u, 4u);  bw_append(&bw, 0u, 4u);
    bw_append(&bw, 0u, 4u);  bw_append(&bw, 0u, 4u);
    /* G endpoints (6 x 4b): s0=(0,0), s1=(15,15), s2=(0,0) */
    bw_append(&bw, 0u, 4u);  bw_append(&bw, 0u, 4u);
    bw_append(&bw, 15u, 4u); bw_append(&bw, 15u, 4u);
    bw_append(&bw, 0u, 4u);  bw_append(&bw, 0u, 4u);
    /* B endpoints (6 x 4b): s0=(0,0), s1=(0,0), s2=(15,15) */
    bw_append(&bw, 0u, 4u);  bw_append(&bw, 0u, 4u);
    bw_append(&bw, 0u, 4u);  bw_append(&bw, 0u, 4u);
    bw_append(&bw, 15u, 4u); bw_append(&bw, 15u, 4u);
    /* 6 endpoint p-bits: all 1 -> 15<<1|1 = 31 -> 255; 0<<1|1 = 1 -> 8 */
    for (int i = 0; i < 6; i++) bw_append(&bw, 1u, 1u);
    /* 45 index bits (all 0) */
    for (int i = 0; i < 45; i++) bw_append(&bw, 0u, 1u);
    assert(bw.pos == 128u);

    kido_bc7_decode_block(bw.bytes, rgba);
    /* px0 (subset 0): (255, 8, 8, 255) */
    assert(rgba[0] == 255u && rgba[1] == 8u && rgba[2] == 8u && rgba[3] == 255u);
    /* px2 (subset 1): (8, 255, 8, 255) */
    assert(rgba[2 * 4 + 0] == 8u && rgba[2 * 4 + 1] == 255u && rgba[2 * 4 + 2] == 8u && rgba[2 * 4 + 3] == 255u);
    /* px15 (subset 2): (8, 8, 255, 255) */
    assert(rgba[15 * 4 + 0] == 8u && rgba[15 * 4 + 1] == 8u && rgba[15 * 4 + 2] == 255u && rgba[15 * 4 + 3] == 255u);
  }

  /* 6. Mode 1 (2-subset, shared p-bit), Mode 2 (3-subset), Mode 3 (2-subset), Mode 7 (2-subset RGBA):
     exercise ALL 64 partitions in every partitioned mode! */
  uint32_t rng = 0xCAFEBABEu;
  for (uint32_t mode = 0u; mode < 8u; mode++) {
    for (uint32_t part = 0u; part < 64u; part++) {
      uint8_t blk[16];
      for (int k = 0; k < 16; k++) {
        rng = rng * 1664525u + 1013904223u;
        blk[k] = (uint8_t)(rng >> 24);
      }
      bit_writer_t bw;
      memcpy(bw.bytes, blk, 16u);
      bw_put_at(&bw, 0u, 1u << mode, mode + 1u);
      if (mode == 0u) bw_put_at(&bw, 1u, part & 0xFu, 4u);
      else if (mode == 1u || mode == 2u || mode == 3u || mode == 7u) {
        bw_put_at(&bw, mode + 1u, part, 6u);
      }
      kido_bc7_decode_block(bw.bytes, rgba);
      if (mode <= 3u) {
        for (int i = 0; i < 16; i++) assert(rgba[i * 4 + 3] == 255u);
      }
    }
  }

  /* 7. Mode 7 exact endpoint + alpha check (2-subset, part 0, 5b RGBA + ep p-bits). */
  {
    bit_writer_t bw;
    bw_init(&bw);
    bw_append(&bw, 1u << 7, 8u); /* mode 7 */
    bw_append(&bw, 0u, 6u);      /* partition 0: cols 0..1 = s0, cols 2..3 = s1 */
    /* R: s0=(31,31), s1=(0,0) */
    bw_append(&bw, 31u, 5u); bw_append(&bw, 31u, 5u); bw_append(&bw, 0u, 5u); bw_append(&bw, 0u, 5u);
    /* G: s0=(0,0), s1=(31,31) */
    bw_append(&bw, 0u, 5u);  bw_append(&bw, 0u, 5u);  bw_append(&bw, 31u, 5u); bw_append(&bw, 31u, 5u);
    /* B: all 0 */
    bw_append(&bw, 0u, 5u);  bw_append(&bw, 0u, 5u);  bw_append(&bw, 0u, 5u);  bw_append(&bw, 0u, 5u);
    /* A: s0=(31,31), s1=(16,16) */
    bw_append(&bw, 31u, 5u); bw_append(&bw, 31u, 5u); bw_append(&bw, 16u, 5u); bw_append(&bw, 16u, 5u);
    /* 4 p-bits: s0=(1,1), s1=(0,0) */
    bw_append(&bw, 1u, 1u); bw_append(&bw, 1u, 1u); bw_append(&bw, 0u, 1u); bw_append(&bw, 0u, 1u);
    /* 30 index bits (all 0) */
    for (int i = 0; i < 30; i++) bw_append(&bw, 0u, 1u);
    assert(bw.pos == 128u);

    kido_bc7_decode_block(bw.bytes, rgba);
    /* s0 (px0): (255, 4, 4, 255); s1 (px2): (0, 251, 0, 130) */
    assert(rgba[0] == 255u && rgba[1] == 4u && rgba[2] == 4u && rgba[3] == 255u);
    assert(rgba[2 * 4 + 0] == 0u && rgba[2 * 4 + 1] == 251u &&
           rgba[2 * 4 + 2] == 0u && rgba[2 * 4 + 3] == 130u);
  }

  printf("  [PASS] BC7 (all 8 modes 0..7, rotations, isel, p-bits, all 64 2/3-subset partitions, reserved)\n");
}

static void test_region_edges_and_security(void) {
  /* Test non-multiple-of-4 edge dimensions (1x1, 2x2, 3x5, 7x9) with canary guards. */
  const uint32_t dims[][2] = {{1u, 1u}, {2u, 2u}, {3u, 5u}, {5u, 3u}, {7u, 9u}};
  const uint32_t fmts[] = {
      KIDO_MTL_FMT_BC1_RGBA, KIDO_MTL_FMT_BC2_RGBA, KIDO_MTL_FMT_BC3_RGBA,
      KIDO_MTL_FMT_BC4_R_UNORM, KIDO_MTL_FMT_BC4_R_SNORM,
      KIDO_MTL_FMT_BC5_RG_UNORM, KIDO_MTL_FMT_BC5_RG_SNORM,
      KIDO_MTL_FMT_BC6H_RGB_FLOAT, KIDO_MTL_FMT_BC6H_RGB_UFLOAT,
      KIDO_MTL_FMT_BC7_RGBA_UNORM,
  };

  for (size_t fi = 0; fi < sizeof(fmts) / sizeof(fmts[0]); fi++) {
    uint32_t fmt = fmts[fi];
    uint32_t blk_b = kido_bc_block_bytes(fmt);
    uint32_t px_b = kido_bc_decoded_pixel_bytes(fmt);
    for (size_t di = 0; di < sizeof(dims) / sizeof(dims[0]); di++) {
      uint32_t w = dims[di][0], h = dims[di][1];
      uint32_t bw = (w + 3u) / 4u, bh = (h + 3u) / 4u;
      /* Use padded strides + depth = 2 to verify stride arithmetic and canary preservation. */
      uint64_t src_bpr = (uint64_t)bw * blk_b + 16u;
      uint64_t src_bpi = src_bpr * bh + 32u;
      size_t src_sz = (size_t)(src_bpi * 2u);
      uint8_t *src = calloc(1u, src_sz);
      assert(src != NULL);
      /* Fill BC1 solid red / BC4 solid 200 / BC7 mode 6 etc. */
      for (size_t i = 0; i < src_sz; i++) src[i] = (uint8_t)((i * 37u + 13u) & 0xFFu);

      uint64_t dst_bpr = (uint64_t)w * px_b + 11u;
      uint64_t dst_bpi = dst_bpr * h + 19u;
      size_t dst_sz = (size_t)(dst_bpi * 2u);
      const size_t pad = 64u;
      uint8_t *raw_dst = malloc(dst_sz + pad * 2u);
      assert(raw_dst != NULL);
      memset(raw_dst, 0xA5, dst_sz + pad * 2u);
      uint8_t *dst = raw_dst + pad;

      assert(kido_bc_decode_region(fmt, src, src_sz, src_bpr, src_bpi,
                                   dst, dst_sz, dst_bpr, dst_bpi, w, h, 2u));

      /* Verify leading and trailing canaries and inter-row padding bytes were untouched. */
      for (size_t i = 0; i < pad; i++) {
        assert(raw_dst[i] == 0xA5u);
        assert(raw_dst[pad + dst_sz + i] == 0xA5u);
      }
      for (uint32_t z = 0; z < 2u; z++) {
        for (uint32_t y = 0; y < h; y++) {
          const uint8_t *row_pad = dst + z * dst_bpi + y * dst_bpr + w * px_b;
          for (size_t p = 0; p < 11u; p++) assert(row_pad[p] == 0xA5u);
        }
      }
      free(src);
      free(raw_dst);
    }
  }

  /* Verify exact pixel cropping on 3x5 BC1_RGBA with distinct per-block colors. */
  {
    /* 1x2 blocks: top block = solid red (0xF800), bottom block = solid green (0x07E0). */
    uint8_t src[16] = {
        0x00u, 0xF8u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
        0xE0u, 0x07u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    };
    uint8_t dst[3 * 5 * 4];
    memset(dst, 0xCC, sizeof(dst));
    assert(kido_bc_decode_region(KIDO_MTL_FMT_BC1_RGBA, src, sizeof(src), 0u, 0u,
                                 dst, sizeof(dst), 0u, 0u, 3u, 5u, 1u));
    for (uint32_t y = 0; y < 5u; y++) {
      for (uint32_t x = 0; x < 3u; x++) {
        const uint8_t *p = dst + (y * 3u + x) * 4u;
        if (y < 4u) {
          assert(p[0] == 255u && p[1] == 0u && p[2] == 0u && p[3] == 255u);
        } else {
          assert(p[0] == 0u && p[1] == 255u && p[2] == 0u && p[3] == 255u);
        }
      }
    }
  }

  /* Malformed / overflow rejection tests. */
  uint8_t dummy_src[64] = {0};
  uint8_t dummy_dst[256] = {0};
  assert(!kido_bc_decode_region(70u, dummy_src, sizeof(dummy_src), 0, 0, dummy_dst, sizeof(dummy_dst), 0, 0, 4, 4, 1));
  assert(!kido_bc_decode_region(KIDO_MTL_FMT_BC1_RGBA, NULL, 64, 0, 0, dummy_dst, 256, 0, 0, 4, 4, 1));
  assert(!kido_bc_decode_region(KIDO_MTL_FMT_BC1_RGBA, dummy_src, 64, 0, 0, NULL, 256, 0, 0, 4, 4, 1));
  assert(!kido_bc_decode_region(KIDO_MTL_FMT_BC1_RGBA, dummy_src, 64, 0, 0, dummy_dst, 256, 0, 0, 0, 4, 1));
  assert(!kido_bc_decode_region(KIDO_MTL_FMT_BC1_RGBA, dummy_src, 64, 0, 0, dummy_dst, 256, 0, 0, 4, 0, 1));
  assert(!kido_bc_decode_region(KIDO_MTL_FMT_BC1_RGBA, dummy_src, 64, 0, 0, dummy_dst, 256, 0, 0, 4, 4, 0));
  /* Truncated src / dst */
  assert(!kido_bc_decode_region(KIDO_MTL_FMT_BC1_RGBA, dummy_src, 7, 0, 0, dummy_dst, 64, 0, 0, 4, 4, 1));
  assert(!kido_bc_decode_region(KIDO_MTL_FMT_BC1_RGBA, dummy_src, 8, 0, 0, dummy_dst, 63, 0, 0, 4, 4, 1));
  /* Under-sized explicit strides */
  assert(!kido_bc_decode_region(KIDO_MTL_FMT_BC1_RGBA, dummy_src, 64, 4, 0, dummy_dst, 256, 0, 0, 4, 4, 1));
  assert(!kido_bc_decode_region(KIDO_MTL_FMT_BC1_RGBA, dummy_src, 64, 0, 0, dummy_dst, 256, 12, 0, 4, 4, 1));
  assert(!kido_bc_decode_region(KIDO_MTL_FMT_BC1_RGBA, dummy_src, 64, 8, 4, dummy_dst, 256, 16, 64, 4, 4, 2));
  assert(!kido_bc_decode_region(KIDO_MTL_FMT_BC1_RGBA, dummy_src, 64, 8, 8, dummy_dst, 256, 16, 32, 4, 4, 2));
  /* Huge overflow dimensions / strides */
  assert(!kido_bc_decode_region(KIDO_MTL_FMT_BC6H_RGB_FLOAT, dummy_src, SIZE_MAX, UINT64_MAX, 0,
                                dummy_dst, SIZE_MAX, 0, 0, 8, 8, 1));
  assert(!kido_bc_decode_region(KIDO_MTL_FMT_BC6H_RGB_FLOAT, dummy_src, 64, 0, 0,
                                dummy_dst, 256, 0, 0, UINT32_MAX, UINT32_MAX, 2));
  assert(!kido_bc_decode_region(KIDO_MTL_FMT_BC7_RGBA_UNORM, dummy_src, SIZE_MAX, 16, UINT64_MAX,
                                dummy_dst, SIZE_MAX, 16, 64, 4, 4, 2));

  printf("  [PASS] region edges (1x1, 2x2, 3x5, 5x3, 7x9), 3D strides, canaries, overflow rejections\n");
}

int main(void) {
  printf("vk_bc_decode_test: running...\n");
  test_format_metadata();
  test_bc1();
  test_bc2();
  test_bc3_bc4_bc5();
  test_bc6h();
  test_bc7();
  test_region_edges_and_security();
  printf("vk_bc_decode_test: ALL TESTS PASSED\n");
  return 0;
}
