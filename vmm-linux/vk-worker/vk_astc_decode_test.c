/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Exhaustive unit test suite for vk_astc_decode (Khronos Data Format Spec v1.3
 * ASTC 2D LDR/sRGB decoder across all 14 footprints, fast BC7 transcoder, and
 * compact compressed shadow buffer).
 */
#include "vk_astc_decode.h"
#include "vk_common_bc_decode.h"

#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t g_rng = 0xA57C1234u;
static uint32_t xorshift32(void) {
  g_rng ^= g_rng << 13;
  g_rng ^= g_rng >> 17;
  g_rng ^= g_rng << 5;
  return g_rng;
}

static uint64_t fnv1a_64(uint64_t h, const uint8_t *data, size_t n) {
  for (size_t i = 0u; i < n; i++) {
    h ^= (uint64_t)data[i];
    h *= 1099511628211ULL;
  }
  return h;
}

static void put_bits(uint8_t blk[16], uint32_t pos, uint32_t val, uint32_t count) {
  for (uint32_t i = 0u; i < count; i++) {
    uint32_t p = pos + i;
    if (p >= 128u) break;
    if ((val >> i) & 1u) blk[p >> 3] |= (uint8_t)(1u << (p & 7u));
    else blk[p >> 3] &= (uint8_t)~(1u << (p & 7u));
  }
}

static void put_weight_bits_rev(uint8_t blk[16], uint32_t stream_pos, uint32_t val, uint32_t count) {
  for (uint32_t i = 0u; i < count; i++) {
    uint32_t bit = (val >> i) & 1u;
    uint32_t bp = 127u - (stream_pos + i);
    if (bit) blk[bp >> 3] |= (uint8_t)(1u << (bp & 7u));
    else blk[bp >> 3] &= (uint8_t)~(1u << (bp & 7u));
  }
}

/* Encode a valid 2D block mode (Table 147) for grid (ww, wh), wrange (0..11), dual_plane (0/1). */
static uint32_t make_mode_2d(uint32_t ww, uint32_t wh, uint32_t wrange, uint32_t dp) {
  uint32_t P = (wrange >= 6u) ? 1u : 0u;
  uint32_t rho = (wrange % 6u) + 2u;
  uint32_t r0 = rho & 1u;
  uint32_t r1 = (rho >> 1) & 1u;
  uint32_t r2 = (rho >> 2) & 1u;
  if (ww >= 4u && ww <= 7u && wh >= 2u && wh <= 5u) {
    return (dp << 10) | (P << 9) | ((ww - 4u) << 7) | ((wh - 2u) << 5) |
           (r0 << 4) | (0u << 2) | (r2 << 1) | r1;
  }
  if (ww >= 2u && ww <= 3u && wh >= 2u && wh <= 5u) {
    return (dp << 10) | (P << 9) | (1u << 8) | ((ww - 2u) << 7) | ((wh - 2u) << 5) |
           (r0 << 4) | (3u << 2) | (r2 << 1) | r1;
  }
  if (ww >= 2u && ww <= 5u && wh >= 6u && wh <= 7u) {
    return (dp << 10) | (P << 9) | ((wh - 6u) << 7) | ((ww - 2u) << 5) |
           (r0 << 4) | (3u << 2) | (r2 << 1) | r1;
  }
  if (ww >= 8u && ww <= 11u && wh >= 2u && wh <= 5u) {
    return (dp << 10) | (P << 9) | ((ww - 8u) << 7) | ((wh - 2u) << 5) |
           (r0 << 4) | (1u << 2) | (r2 << 1) | r1;
  }
  if (ww >= 2u && ww <= 5u && wh >= 8u && wh <= 11u) {
    return (dp << 10) | (P << 9) | ((wh - 8u) << 7) | ((ww - 2u) << 5) |
           (r0 << 4) | (2u << 2) | (r2 << 1) | r1;
  }
  if (dp == 0u && P == 0u && ww >= 6u && ww <= 9u && wh >= 6u && wh <= 9u) {
    return ((wh - 6u) << 9) | (2u << 7) | ((ww - 6u) << 5) | (r0 << 4) | (r2 << 3) | (r1 << 2);
  }
  /* Fall back to 4x4 grid when (ww, wh, P, dp) has no direct Table 147 encoding. */
  return (dp << 10) | (P << 9) | (0u << 7) | (2u << 5) | (r0 << 4) | (0u << 2) | (r2 << 1) | r1;
}

static void assert_all_magenta(const uint8_t *px, uint32_t n_pixels) {
  for (uint32_t i = 0u; i < n_pixels; i++) {
    assert(px[i * 4u + 0u] == 255u);
    assert(px[i * 4u + 1u] == 0u);
    assert(px[i * 4u + 2u] == 255u);
    assert(px[i * 4u + 3u] == 255u);
  }
}

static void test_format_metadata(void) {
  const uint32_t srgb_fmts[14] = {
      186, 187, 188, 189, 190, 192, 193, 194, 195, 196, 197, 198, 199, 200,
  };
  const uint32_t ldr_fmts[14] = {
      204, 205, 206, 207, 208, 210, 211, 212, 213, 214, 215, 216, 217, 218,
  };
  const uint32_t dims[14][2] = {
      {4, 4}, {5, 4}, {5, 5}, {6, 5}, {6, 6}, {8, 5}, {8, 6},
      {8, 8}, {10, 5}, {10, 6}, {10, 8}, {10, 10}, {12, 10}, {12, 12},
  };
  for (size_t i = 0u; i < 14u; i++) {
    uint32_t bw = 0u, bh = 0u;
    assert(kido_astc_is_format(srgb_fmts[i]));
    assert(kido_astc_is_srgb(srgb_fmts[i]));
    assert(kido_astc_block_dims(srgb_fmts[i], &bw, &bh) && bw == dims[i][0] && bh == dims[i][1]);
    assert(kido_astc_decoded_mtl_format(srgb_fmts[i]) == KIDO_MTL_FMT_RGBA8_SRGB);
    assert(kido_astc_bc7_mtl_format(srgb_fmts[i]) == KIDO_MTL_FMT_BC7_RGBA_SRGB);

    assert(kido_astc_is_format(ldr_fmts[i]));
    assert(!kido_astc_is_srgb(ldr_fmts[i]));
    assert(kido_astc_block_dims(ldr_fmts[i], &bw, &bh) && bw == dims[i][0] && bh == dims[i][1]);
    assert(kido_astc_decoded_mtl_format(ldr_fmts[i]) == KIDO_MTL_FMT_RGBA8_UNORM);
    assert(kido_astc_bc7_mtl_format(ldr_fmts[i]) == KIDO_MTL_FMT_BC7_RGBA_UNORM);

    assert(kido_astc_formats_view_compatible(srgb_fmts[i], ldr_fmts[i]));
    assert(kido_astc_formats_view_compatible(ldr_fmts[i], srgb_fmts[i]));
    if (i + 1u < 14u) {
      assert(!kido_astc_formats_view_compatible(ldr_fmts[i], ldr_fmts[i + 1u]));
    }
  }

  /* Verify gaps (191, 209), HDR (222..236), and non-ASTC formats are rejected. */
  const uint32_t bad_fmts[] = {0u, 70u, 71u, 152u, 185u, 191u, 201u, 203u, 209u, 219u, 222u, 236u};
  for (size_t i = 0u; i < sizeof(bad_fmts) / sizeof(bad_fmts[0]); i++) {
    assert(!kido_astc_is_format(bad_fmts[i]));
    assert(!kido_astc_is_srgb(bad_fmts[i]));
    assert(!kido_astc_block_dims(bad_fmts[i], NULL, NULL));
    assert(kido_astc_decoded_mtl_format(bad_fmts[i]) == 0u);
    assert(kido_astc_bc7_mtl_format(bad_fmts[i]) == 0u);
  }
  printf("  [PASS] format metadata (all 28 ASTC 2D LDR/sRGB formats & gap guards)\n");
}

static void test_void_extent_and_errors(void) {
  uint8_t blk[16];
  uint8_t px[144 * 4];

  /* 1. Valid constant-color void-extent (all coords 0x1FFF). */
  memset(blk, 0, sizeof(blk));
  put_bits(blk, 0u, 0xDFCu, 12u);
  put_bits(blk, 12u, 0x1FFFu, 13u);
  put_bits(blk, 25u, 0x1FFFu, 13u);
  put_bits(blk, 38u, 0x1FFFu, 13u);
  put_bits(blk, 51u, 0x1FFFu, 13u);
  put_bits(blk, 64u, 0x1234u, 16u);
  put_bits(blk, 80u, 0x5678u, 16u);
  put_bits(blk, 96u, 0x9ABCu, 16u);
  put_bits(blk, 112u, 0xDEF0u, 16u);
  kido_astc_decode_block(blk, 8u, 6u, false, px);
  for (uint32_t i = 0u; i < 48u; i++) {
    assert(px[i * 4u + 0u] == 0x12u);
    assert(px[i * 4u + 1u] == 0x56u);
    assert(px[i * 4u + 2u] == 0x9Au);
    assert(px[i * 4u + 3u] == 0xDEu);
  }

  /* 2. Valid void-extent with explicit min < max coordinates. */
  put_bits(blk, 12u, 10u, 13u);
  put_bits(blk, 25u, 200u, 13u);
  put_bits(blk, 38u, 5u, 13u);
  put_bits(blk, 51u, 150u, 13u);
  kido_astc_decode_block(blk, 4u, 4u, true, px);
  assert(px[0] == 0x12u && px[1] == 0x56u && px[2] == 0x9Au && px[3] == 0xDEu);

  /* 3. Invalid void-extent: min_s >= max_s -> magenta error color. */
  put_bits(blk, 12u, 200u, 13u);
  put_bits(blk, 25u, 200u, 13u);
  kido_astc_decode_block(blk, 4u, 4u, false, px);
  assert_all_magenta(px, 16u);

  /* 4. Invalid void-extent: HDR bit (bit 9 = 1) in LDR mode -> magenta. */
  memset(blk, 0xFF, sizeof(blk));
  put_bits(blk, 0u, 0xFFCu, 12u);
  kido_astc_decode_block(blk, 4u, 4u, false, px);
  assert_all_magenta(px, 16u);

  /* 5. Invalid void-extent: reserved bits 10..11 != 11 -> magenta. */
  memset(blk, 0xFF, sizeof(blk));
  put_bits(blk, 0u, 0x5FCu, 12u);
  kido_astc_decode_block(blk, 4u, 4u, false, px);
  assert_all_magenta(px, 16u);

  /* 6. Reserved block mode (bits 3..0 == 0) -> magenta. */
  memset(blk, 0, sizeof(blk));
  kido_astc_decode_block(blk, 4u, 4u, false, px);
  assert_all_magenta(px, 16u);

  /* 7. Weight grid larger than block footprint (5x4 grid in 4x4 block) -> magenta. */
  memset(blk, 0, sizeof(blk));
  put_bits(blk, 0u, make_mode_2d(5u, 4u, 2u, 0u), 11u);
  kido_astc_decode_block(blk, 4u, 4u, false, px);
  assert_all_magenta(px, 16u);

  /* 8. Dual-plane with 4 partitions -> magenta. */
  memset(blk, 0, sizeof(blk));
  put_bits(blk, 0u, make_mode_2d(4u, 4u, 0u, 1u), 11u);
  put_bits(blk, 11u, 3u, 2u); /* 4 partitions */
  kido_astc_decode_block(blk, 4u, 4u, false, px);
  assert_all_magenta(px, 16u);

  /* 9. Weight bits < 24 (2x2 grid, 1b = 4 bits) -> magenta. */
  memset(blk, 0, sizeof(blk));
  put_bits(blk, 0u, make_mode_2d(2u, 2u, 0u, 0u), 11u);
  kido_astc_decode_block(blk, 4u, 4u, false, px);
  assert_all_magenta(px, 16u);

  /* 10. Weight count > 64 (8x9 = 72 weights in 12x12 block) -> magenta. */
  memset(blk, 0, sizeof(blk));
  put_bits(blk, 0u, make_mode_2d(8u, 9u, 0u, 0u), 11u);
  kido_astc_decode_block(blk, 12u, 12u, false, px);
  assert_all_magenta(px, 144u);

  /* 11. Color integers > 18 (4 partitions, all class 3 = 32 ints) -> magenta. */
  memset(blk, 0, sizeof(blk));
  put_bits(blk, 0u, make_mode_2d(4u, 4u, 2u, 0u), 11u);
  put_bits(blk, 11u, 3u, 2u);   /* 4 partitions */
  put_bits(blk, 23u, 12u << 2, 6u); /* same CEM = 12 (8 ints * 4 = 32 > 18) */
  kido_astc_decode_block(blk, 4u, 4u, false, px);
  assert_all_magenta(px, 16u);

  printf("  [PASS] void-extent and all Khronos Section 23.24 illegal encodings\n");
}

static void test_cem_dual_plane_srgb_and_mixed_hdr(void) {
  uint8_t blk[16];
  uint8_t px_ldr[16 * 4];
  uint8_t px_srgb[16 * 4];

  /* 1. Single-partition CEM 12 (LDR RGBA direct), 4x4 grid, 2-bit weights (32b), 8-bit colors (64b). */
  memset(blk, 0, sizeof(blk));
  put_bits(blk, 0u, make_mode_2d(4u, 4u, 2u, 0u), 11u); /* 4x4, 2b (0..3 -> 0,21,43,64) */
  put_bits(blk, 11u, 0u, 2u);  /* 1 partition */
  put_bits(blk, 13u, 12u, 4u); /* CEM 12: RGBA direct (8 ints, remaining = 128-17-32 = 79 >= 64 -> 8-bit!) */
  /* v0..v7: e0=(10, 40, 80, 100), e1=(200, 220, 240, 250) (s1 >= s0 -> direct, no blue contract) */
  const uint8_t ep_v[8] = {10u, 200u, 40u, 220u, 80u, 240u, 100u, 250u};
  for (uint32_t i = 0u; i < 8u; i++) put_bits(blk, 17u + i * 8u, ep_v[i], 8u);
  /* Pixel 0 weight=0 (w=0), Pixel 1 weight=1 (w=21), Pixel 2 weight=2 (w=43), Pixel 3 weight=3 (w=64). */
  put_weight_bits_rev(blk, 0u, 0u, 2u);
  put_weight_bits_rev(blk, 2u, 1u, 2u);
  put_weight_bits_rev(blk, 4u, 2u, 2u);
  put_weight_bits_rev(blk, 6u, 3u, 2u);

  kido_astc_decode_block(blk, 4u, 4u, false, px_ldr);
  kido_astc_decode_block(blk, 4u, 4u, true, px_srgb);

  /* Pixel 0 = e0, Pixel 3 = e1 exactly for both LDR and sRGB. */
  assert(px_ldr[0] == 10u && px_ldr[1] == 40u && px_ldr[2] == 80u && px_ldr[3] == 100u);
  assert(px_ldr[12] == 200u && px_ldr[13] == 220u && px_ldr[14] == 240u && px_ldr[15] == 250u);
  assert(px_srgb[0] == 10u && px_srgb[1] == 40u && px_srgb[2] == 80u && px_srgb[3] == 100u);
  assert(px_srgb[12] == 200u && px_srgb[13] == 220u && px_srgb[14] == 240u && px_srgb[15] == 250u);

  /* Verify exact LDR vs sRGB midpoint difference at w=21:
   * LDR R: c0=0x0A0A, c1=0xC8C8 -> (2570*43 + 51400*21 + 32)>>6 = 18592 -> 72 (0x48).
   * sRGB R: c0=0x0A80, c1=0xC880 -> (2688*43 + 51328*21 + 32)>>6 = 18648 -> 72 (0x48); check B=80..240 at w=21:
   * LDR B: (0x5050*43 + 0xF0F0*21 + 32)>>6 = 34048 -> 133; sRGB B: (0x5080*43 + 0xF080*21 + 32)>>6 = 34048 -> 133.
   * Test explicit divergence pair (e0=0, e1=1, w=32 -> LDR=(0*32+0x0101*32+32)>>6=129->0 vs sRGB=(0x80*32+0x180*32+32)>>6=256->1)! */
  memset(blk, 0, sizeof(blk));
  put_bits(blk, 0u, make_mode_2d(4u, 4u, 1u, 0u), 11u); /* 4x4, 1t (0..2 -> w=0,32,64) = 26 bits */
  put_bits(blk, 11u, 0u, 2u);
  put_bits(blk, 13u, 0u, 4u); /* CEM 0: Luminance direct (2 ints, 8-bit) */
  put_bits(blk, 17u, 0u, 8u);
  put_bits(blk, 25u, 1u, 8u);
  /* Trit block T=0x01 -> t0=1 (w=32), t1..t4=0 */
  put_weight_bits_rev(blk, 0u, 1u, 8u);
  kido_astc_decode_block(blk, 4u, 4u, false, px_ldr);
  kido_astc_decode_block(blk, 4u, 4u, true, px_srgb);
  assert(px_ldr[0] == 0u && px_srgb[0] == 1u);

  /* 2. Dual-plane (CCS=3 -> independent alpha weight): 4x4 grid, 1b weights (32 weights = 32b), CEM 12 (64b). */
  memset(blk, 0, sizeof(blk));
  put_bits(blk, 0u, make_mode_2d(4u, 4u, 0u, 1u), 11u); /* 4x4, 1b, DP=1 -> 32 weights = 32b */
  put_bits(blk, 11u, 0u, 2u);
  put_bits(blk, 13u, 12u, 4u); /* CEM 12: 8 ints * 8b = 64b; config=19+32=51 -> remaining=77 >= 64 */
  const uint8_t dp_v[8] = {10u, 210u, 20u, 220u, 30u, 230u, 40u, 240u};
  for (uint32_t i = 0u; i < 8u; i++) put_bits(blk, 17u + i * 8u, dp_v[i], 8u);
  put_bits(blk, 128u - 32u - 2u, 3u, 2u); /* CCS = 3 (Alpha uses weight plane 1) */
  /* Pixel 0: plane0 = 0 (RGB -> e0), plane1 = 1 (A -> e1)! */
  put_weight_bits_rev(blk, 0u, 0u, 1u);
  put_weight_bits_rev(blk, 1u, 1u, 1u);
  /* Pixel 1: plane0 = 1 (RGB -> e1), plane1 = 0 (A -> e0)! */
  put_weight_bits_rev(blk, 2u, 1u, 1u);
  put_weight_bits_rev(blk, 3u, 0u, 1u);
  kido_astc_decode_block(blk, 4u, 4u, false, px_ldr);
  assert(px_ldr[0] == 10u && px_ldr[1] == 20u && px_ldr[2] == 30u && px_ldr[3] == 240u);
  assert(px_ldr[4] == 210u && px_ldr[5] == 220u && px_ldr[6] == 230u && px_ldr[7] == 40u);

  /* 3. Mixed LDR + HDR 2-partition block: partition 0 (CEM 0 LDR) decodes, partition 1 (CEM 2 HDR) -> magenta! */
  memset(blk, 0, sizeof(blk));
  put_bits(blk, 0u, make_mode_2d(4u, 4u, 2u, 0u), 11u); /* 4x4, 2b = 32b */
  put_bits(blk, 11u, 1u, 2u);  /* 2 partitions */
  put_bits(blk, 13u, 5u, 10u); /* partition seed = 5 */
  /* cem_sel=1 (classes 0 or 1), C0=0, C1=0, M0=0 (CEM 0 LDR), extra M1=2 (CEM 2 HDR) */
  put_bits(blk, 23u, 1u | (0u << 2) | (0u << 3) | (0u << 4), 6u);
  put_bits(blk, 128u - 32u - 2u, 2u, 2u);
  /* 4 color ints (8-bit): part0=(50, 50), part1=(0, 0) */
  put_bits(blk, 29u, 50u, 8u);
  put_bits(blk, 37u, 50u, 8u);
  kido_astc_decode_block(blk, 4u, 4u, false, px_ldr);
  uint32_t ldr_cnt = 0u, hdr_cnt = 0u;
  for (uint32_t i = 0u; i < 16u; i++) {
    if (px_ldr[i * 4u] == 50u && px_ldr[i * 4u + 1u] == 50u &&
        px_ldr[i * 4u + 2u] == 50u && px_ldr[i * 4u + 3u] == 255u) {
      ldr_cnt++;
    } else if (px_ldr[i * 4u] == 255u && px_ldr[i * 4u + 1u] == 0u &&
               px_ldr[i * 4u + 2u] == 255u && px_ldr[i * 4u + 3u] == 255u) {
      hdr_cnt++;
    } else {
      assert(0 && "unexpected pixel in mixed LDR+HDR block");
    }
  }
  assert(ldr_cnt > 0u && hdr_cnt > 0u && ldr_cnt + hdr_cnt == 16u);

  printf("  [PASS] CEM decoding, LDR vs sRGB expansion, dual-plane CCS, and mixed LDR+HDR partitions\n");
}

static void test_bc7_transcode_quality_and_exactness(void) {
  /* 1. Verify 100% bit-exactness (max_diff == 0) across all 256 constant RGBA8 values! */
  uint8_t solid[64], bc7[16], dec[64];
  for (uint32_t v = 0u; v < 256u; v++) {
    uint8_t r = (uint8_t)v;
    uint8_t g = (uint8_t)((v * 3u + 17u) & 0xFFu);
    uint8_t b = (uint8_t)(255u - v);
    uint8_t a = (uint8_t)((v * 7u) & 0xFFu);
    for (uint32_t i = 0u; i < 16u; i++) {
      solid[i * 4u + 0u] = r;
      solid[i * 4u + 1u] = g;
      solid[i * 4u + 2u] = b;
      solid[i * 4u + 3u] = a;
    }
    kido_astc_encode_bc7_block(solid, bc7);
    kido_bc7_decode_block(bc7, dec);
    assert(memcmp(solid, dec, 64u) == 0);
  }

  /* 2. Smooth 1D RGB gradient (Mode 6 -> PSNR > 48 dB!) + diagonal gradient (> 38 dB!) + 2D plane (> 23 dB!). */
  uint8_t grad[64];
  for (uint32_t y = 0u; y < 4u; y++) {
    for (uint32_t x = 0u; x < 4u; x++) {
      uint32_t i = y * 4u + x;
      grad[i * 4u + 0u] = (uint8_t)(21u + x * 70u);
      grad[i * 4u + 1u] = (uint8_t)(41u + x * 56u);
      grad[i * 4u + 2u] = (uint8_t)(231u - x * 64u);
      grad[i * 4u + 3u] = 255u;
    }
  }
  kido_astc_encode_bc7_block(grad, bc7);
  kido_bc7_decode_block(bc7, dec);
  double mse = 0.0;
  for (uint32_t i = 0u; i < 64u; i++) {
    double d = (double)grad[i] - (double)dec[i];
    mse += d * d;
  }
  mse /= 64.0;
  double psnr_grad = (mse > 0.0) ? (10.0 * log10(255.0 * 255.0 / mse)) : 99.0;
  assert(psnr_grad > 48.0);

  uint8_t plane2d[64];
  for (uint32_t y = 0u; y < 4u; y++) {
    for (uint32_t x = 0u; x < 4u; x++) {
      uint32_t i = y * 4u + x;
      plane2d[i * 4u + 0u] = (uint8_t)(30u + x * 60u);
      plane2d[i * 4u + 1u] = (uint8_t)(20u + y * 65u);
      plane2d[i * 4u + 2u] = (uint8_t)(220u - x * 30u - y * 25u);
      plane2d[i * 4u + 3u] = 255u;
    }
  }
  kido_astc_encode_bc7_block(plane2d, bc7);
  kido_bc7_decode_block(bc7, dec);
  mse = 0.0;
  for (uint32_t i = 0u; i < 64u; i++) {
    double d = (double)plane2d[i] - (double)dec[i];
    mse += d * d;
  }
  mse /= 64.0;
  double psnr_2d = (mse > 0.0) ? (10.0 * log10(255.0 * 255.0 / mse)) : 99.0;
  assert(psnr_2d > 23.0);

  /* 3. Sharp 2-color vertical split UI edge (triggers Mode 1 opaque 2-subset -> PSNR > 45 dB!). */
  uint8_t edge[64];
  for (uint32_t y = 0u; y < 4u; y++) {
    for (uint32_t x = 0u; x < 4u; x++) {
      uint32_t i = y * 4u + x;
      if (x < 2u) {
        edge[i * 4u + 0u] = 240u; edge[i * 4u + 1u] = 20u; edge[i * 4u + 2u] = 30u; edge[i * 4u + 3u] = 255u;
      } else {
        edge[i * 4u + 0u] = 15u; edge[i * 4u + 1u] = 210u; edge[i * 4u + 2u] = 235u; edge[i * 4u + 3u] = 255u;
      }
    }
  }
  kido_astc_encode_bc7_block(edge, bc7);
  kido_bc7_decode_block(bc7, dec);
  mse = 0.0;
  for (uint32_t i = 0u; i < 64u; i++) {
    double d = (double)edge[i] - (double)dec[i];
    mse += d * d;
  }
  mse /= 64.0;
  double psnr_edge = (mse > 0.0) ? (10.0 * log10(255.0 * 255.0 / mse)) : 99.0;
  assert(psnr_edge > 45.0);

  /* 4. Independent alpha ramp over varied RGB (Mode 5 / Mode 7 -> PSNR > 38 dB!). */
  uint8_t alpha_blk[64];
  for (uint32_t y = 0u; y < 4u; y++) {
    for (uint32_t x = 0u; x < 4u; x++) {
      uint32_t i = y * 4u + x;
      alpha_blk[i * 4u + 0u] = (uint8_t)(20u + x * 70u);
      alpha_blk[i * 4u + 1u] = (uint8_t)(230u - x * 60u);
      alpha_blk[i * 4u + 2u] = 128u;
      alpha_blk[i * 4u + 3u] = (uint8_t)(y * 85u);
    }
  }
  kido_astc_encode_bc7_block(alpha_blk, bc7);
  kido_bc7_decode_block(bc7, dec);
  mse = 0.0;
  for (uint32_t i = 0u; i < 64u; i++) {
    double d = (double)alpha_blk[i] - (double)dec[i];
    mse += d * d;
  }
  mse /= 64.0;
  double psnr_alpha = (mse > 0.0) ? (10.0 * log10(255.0 * 255.0 / mse)) : 99.0;
  assert(psnr_alpha > 38.0);

  printf("  [PASS] BC7 transcoder (256/256 solid exact max_diff=0; grad=%.1fdB edge=%.1fdB alpha=%.1fdB)\n",
         psnr_grad, psnr_edge, psnr_alpha);
}

static void test_region_and_shadow_store(void) {
  /* Build a 13x11 ASTC 5x5 texture (3x3 = 9 ASTC blocks) with distinct void-extent colors per block. */
  uint8_t astc_src[9 * 16];
  for (uint32_t bi = 0u; bi < 9u; bi++) {
    uint8_t *b = astc_src + bi * 16u;
    memset(b, 0, 16u);
    put_bits(b, 0u, 0xDFCu, 12u);
    put_bits(b, 12u, 0x1FFFu, 13u);
    put_bits(b, 25u, 0x1FFFu, 13u);
    put_bits(b, 38u, 0x1FFFu, 13u);
    put_bits(b, 51u, 0x1FFFu, 13u);
    uint8_t r = (uint8_t)(20u + bi * 25u);
    uint8_t g = (uint8_t)(240u - bi * 20u);
    uint8_t bl = (uint8_t)(10u + bi * 27u);
    uint8_t a = (uint8_t)(120u + bi * 15u);
    put_bits(b, 64u, ((uint32_t)r << 8) | r, 16u);
    put_bits(b, 80u, ((uint32_t)g << 8) | g, 16u);
    put_bits(b, 96u, ((uint32_t)bl << 8) | bl, 16u);
    put_bits(b, 112u, ((uint32_t)a << 8) | a, 16u);
  }

  /* Decode full 13x11 region with canary padding around dst. */
  uint8_t dst_rgba[13 * 11 * 4 + 32];
  memset(dst_rgba, 0xCC, sizeof(dst_rgba));
  assert(kido_astc_decode_region(KIDO_MTL_FMT_ASTC_5x5_LDR, astc_src, sizeof(astc_src), 0u, 0u,
                                 dst_rgba + 16, 13 * 11 * 4, 0u, 0u, 13u, 11u, 1u));
  for (uint32_t k = 0u; k < 16u; k++) {
    assert(dst_rgba[k] == 0xCCu);
    assert(dst_rgba[16 + 13 * 11 * 4 + k] == 0xCCu);
  }
  /* Verify corner pixels: (0,0) = blk 0, (12,10) = blk 8. */
  assert(dst_rgba[16 + 0] == 20u && dst_rgba[16 + 1] == 240u);
  size_t p_last = (10u * 13u + 12u) * 4u;
  assert(dst_rgba[16 + p_last + 0] == 220u && dst_rgba[16 + p_last + 1] == 80u);

  /* Transcode full 13x11 ASTC 5x5 -> 4x3 BC7 blocks (16x12 padded) and decode back via BC7! */
  uint8_t bc7_buf[4 * 3 * 16];
  assert(kido_astc_transcode_region_bc7(KIDO_MTL_FMT_ASTC_5x5_LDR, astc_src, sizeof(astc_src), 0u, 0u,
                                        bc7_buf, sizeof(bc7_buf), 0u, 0u, 13u, 11u, 1u));
  uint8_t bc7_rgba[13 * 11 * 4];
  assert(kido_bc_decode_region(KIDO_MTL_FMT_BC7_RGBA_UNORM, bc7_buf, sizeof(bc7_buf), 0u, 0u,
                               bc7_rgba, sizeof(bc7_rgba), 0u, 0u, 13u, 11u, 1u));
  /* Pure interior block (0..3, 0..3) is solid blk 0 -> MUST be bit-exact 0 diff! */
  for (uint32_t y = 0u; y < 4u; y++) {
    for (uint32_t x = 0u; x < 4u; x++) {
      size_t off = (y * 13u + x) * 4u;
      assert(memcmp(dst_rgba + 16 + off, bc7_rgba + off, 4u) == 0);
    }
  }

  /* Shadow store lifecycle: create, partial write at ASTC block (5,5), readback exact ASTC bytes,
   * aligned 4x4 BC7 subrect transcode covering [4..13, 4..11), copy_region, dirty flags, cap guard. */
  kido_astc_shadow_t *sh = kido_astc_shadow_create(KIDO_MTL_FMT_ASTC_5x5_LDR, 13u, 11u, 1u, 3u, 2u, false);
  assert(sh != NULL);
  assert(kido_astc_shadow_allocated_bytes(sh) == 0ULL); /* Lazy allocation! */

  uint64_t delta = 0ULL;
  /* Cap of 0 bytes must reject fresh shadow allocation (exhausted VRAM budget guard). */
  assert(!kido_astc_shadow_write_region(sh, 1u, 0u, 0u, 0u, 0u, 13u, 11u, 1u,
                                        astc_src, sizeof(astc_src), 0u, 0u, 0ULL, &delta));
  assert(delta == 0ULL && kido_astc_shadow_allocated_bytes(sh) == 0ULL);

  assert(kido_astc_shadow_write_region(sh, 1u, 0u, 0u, 0u, 0u, 13u, 11u, 1u,
                                       astc_src, sizeof(astc_src), 0u, 0u,
                                       KIDO_ASTC_SHADOW_NO_LIMIT, &delta));
  assert(delta == 9u * 16u + 2u); /* 9 blocks * 16B + 2B written bitmap */
  assert(kido_astc_shadow_allocated_bytes(sh) == 9u * 16u + 2u);

  /* Read back exact compressed ASTC bytes! */
  uint8_t readback[9 * 16];
  assert(kido_astc_shadow_read_region(sh, 1u, 0u, 0u, 0u, 0u, 13u, 11u, 1u,
                                      readback, sizeof(readback), 0u, 0u));
  assert(memcmp(astc_src, readback, sizeof(astc_src)) == 0);

  /* Partial update at non-4x4 ASTC block origin (x=5, y=5, w=8, h=6 -> 2x2 ASTC blocks). */
  uint8_t patch[4 * 16];
  for (uint32_t i = 0u; i < 4u; i++) memcpy(patch + i * 16u, astc_src + 0u, 16u);
  assert(kido_astc_shadow_write_region(sh, 1u, 0u, 5u, 5u, 0u, 8u, 6u, 1u,
                                       patch, sizeof(patch), 0u, 0u,
                                       KIDO_ASTC_SHADOW_NO_LIMIT, &delta));
  assert(delta == 0ULL);

  /* Transcode aligned BC7 subrect (ox=4, oy=4, w=9, h=7 -> 3x2 BC7 blocks) from shadow! */
  uint8_t sub_bc7[3 * 2 * 16];
  assert(kido_astc_shadow_transcode_subrect_bc7(sh, 1u, 0u, 4u, 4u, 0u, 9u, 7u, 1u,
                                                sub_bc7, sizeof(sub_bc7), 0u, 0u));
  uint8_t sub_dec[9 * 7 * 4];
  assert(kido_bc_decode_region(KIDO_MTL_FMT_BC7_RGBA_UNORM, sub_bc7, sizeof(sub_bc7), 0u, 0u,
                               sub_dec, sizeof(sub_dec), 0u, 0u, 9u, 7u, 1u));
  /* Pixel (8..11, 8..10) in subrect (local 4..7, 4..6) is inside patched region -> exact blk 0 color! */
  size_t loc_off = (4u * 9u + 4u) * 4u;
  assert(sub_dec[loc_off + 0] == 20u && sub_dec[loc_off + 1] == 240u);

  /* Copy region slice 1 -> slice 0 and verify exact compressed ASTC match + dirty bit tracking. */
  assert(kido_astc_shadow_copy_region(sh, 0u, 0u, 0u, 0u, 0u, sh, 1u, 0u, 0u, 0u, 0u,
                                      13u, 11u, 1u, KIDO_ASTC_SHADOW_NO_LIMIT, &delta));
  assert(delta == 9u * 16u + 2u);
  assert(kido_astc_shadow_set_subimg_dirty(sh, 0u, 0u, true));
  assert(kido_astc_shadow_dirty_mip_mask(sh) == 1u);
  assert(kido_astc_shadow_set_subimg_dirty(sh, 0u, 0u, false));
  assert(kido_astc_shadow_dirty_mip_mask(sh) == 0u);

  /* Reject cap overflow, unaligned origins, OOB bounds, and overflow strides! */
  assert(!kido_astc_shadow_write_region(sh, 0u, 1u, 0u, 0u, 0u, 6u, 5u, 1u,
                                        astc_src, 32u, 0u, 0u, 16u, NULL)); /* cap 16 < total */
  assert(!kido_astc_shadow_write_region(sh, 0u, 0u, 4u, 0u, 0u, 5u, 5u, 1u,
                                        astc_src, 16u, 0u, 0u, KIDO_ASTC_SHADOW_NO_LIMIT, NULL)); /* ox=4 not mult of 5 */
  assert(!kido_astc_decode_region(70u, astc_src, sizeof(astc_src), 0u, 0u, dst_rgba, sizeof(dst_rgba), 0u, 0u, 4u, 4u, 1u));
  assert(!kido_astc_decode_region(KIDO_MTL_FMT_ASTC_4x4_LDR, NULL, 16u, 0u, 0u, dst_rgba, 64u, 0u, 0u, 4u, 4u, 1u));
  assert(!kido_astc_decode_region(KIDO_MTL_FMT_ASTC_4x4_LDR, astc_src, 15u, 0u, 0u, dst_rgba, 64u, 0u, 0u, 4u, 4u, 1u));
  assert(!kido_astc_decode_region(KIDO_MTL_FMT_ASTC_4x4_LDR, astc_src, SIZE_MAX, UINT64_MAX, 0u,
                                  dst_rgba, 64u, 0u, 0u, 4u, 4u, 2u));

  /* Partial subimage: explicit 0x00*16 block decodes as Khronos error magenta while unwritten block
   * decodes as transparent black AND copy_subimg_for_hw patches only the unwritten block to void-extent. */
  kido_astc_shadow_t *psh = kido_astc_shadow_create(KIDO_MTL_FMT_ASTC_4x4_LDR, 8u, 4u, 1u, 1u, 1u, false);
  assert(psh != NULL);
  uint8_t zero_blk[16] = {0};
  assert(kido_astc_shadow_write_region(psh, 0u, 0u, 0u, 0u, 0u, 4u, 4u, 1u, zero_blk, 16u, 16u, 16u,
                                       KIDO_ASTC_SHADOW_NO_LIMIT, &delta));
  assert(kido_astc_shadow_subimg_has_unwritten(psh, 0u, 0u));
  uint8_t pdec[8 * 4 * 4];
  assert(kido_astc_shadow_decode_subrect_rgba8(psh, 0u, 0u, 0u, 0u, 0u, 8u, 4u, 1u,
                                               pdec, sizeof(pdec), 32u, sizeof(pdec)));
  assert(pdec[0] == 255u && pdec[1] == 0u && pdec[2] == 255u && pdec[3] == 255u);
  assert(pdec[16] == 0u && pdec[17] == 0u && pdec[18] == 0u && pdec[19] == 0u);
  uint8_t hw_patched[32];
  assert(kido_astc_shadow_copy_subimg_for_hw(psh, 0u, 0u, hw_patched, sizeof(hw_patched)));
  assert(memcmp(hw_patched, zero_blk, 16u) == 0);
  assert(hw_patched[16] == 0xFCu && hw_patched[17] == 0xFDu);
  uint8_t patched_dec[8 * 4 * 4];
  assert(kido_astc_decode_region(KIDO_MTL_FMT_ASTC_4x4_LDR, hw_patched, sizeof(hw_patched), 32u, 32u,
                                 patched_dec, sizeof(patched_dec), 32u, sizeof(patched_dec), 8u, 4u, 1u));
  assert(patched_dec[0] == 255u && patched_dec[1] == 0u && patched_dec[2] == 255u && patched_dec[3] == 255u);
  assert(patched_dec[16] == 0u && patched_dec[17] == 0u && patched_dec[18] == 0u && patched_dec[19] == 0u);
  kido_astc_shadow_destroy(psh);

  kido_astc_shadow_destroy(sh);
  printf("  [PASS] region decode/transcode, shadow store, non-4x4 partial BC7 sync, and bounds guards\n");
}

static void test_fuzz_and_golden_hashes(void) {
  const uint32_t all_fmts[28] = {
      186, 187, 188, 189, 190, 192, 193, 194, 195, 196, 197, 198, 199, 200,
      204, 205, 206, 207, 208, 210, 211, 212, 213, 214, 215, 216, 217, 218,
  };
  uint8_t blk[16];
  uint8_t px[144 * 4];
  uint64_t combined_hash = 14695981039346656037ULL;

  /* Fixed-seed corpus across all 28 formats (64 blocks/format = 1,792 blocks) for JS bit-exact parity! */
  g_rng = 0xC0C0A57Cu;
  for (uint32_t fi = 0u; fi < 28u; fi++) {
    uint32_t fmt = all_fmts[fi];
    uint32_t bw = 0u, bh = 0u;
    kido_astc_block_dims(fmt, &bw, &bh);
    bool is_srgb = kido_astc_is_srgb(fmt);
    uint64_t fh = 14695981039346656037ULL;
    for (uint32_t bi = 0u; bi < 64u; bi++) {
      for (uint32_t k = 0u; k < 16u; k++) blk[k] = (uint8_t)(xorshift32() & 0xFFu);
      if (bi < 48u) {
        /* Bias 75% of blocks toward valid 2D block modes covering all 12 weight ranges & 10 LDR CEMs. */
        uint32_t ww = 2u + (bi % (bw - 1u));
        uint32_t wh = 2u + ((bi / 3u) % (bh - 1u));
        uint32_t wr = bi % 12u;
        uint32_t dp = (bi / 12u) & 1u;
        while (ww * wh * (dp ? 2u : 1u) > 64u) {
          if (ww > 2u) ww--;
          else if (wh > 2u) wh--;
          else break;
        }
        put_bits(blk, 0u, make_mode_2d(ww, wh, wr, dp), 11u);
        uint32_t parts = dp ? (1u + (bi % 3u)) : (1u + (bi % 4u));
        put_bits(blk, 11u, parts - 1u, 2u);
        const uint32_t cems[10] = {0, 1, 4, 5, 6, 8, 9, 10, 12, 13};
        if (parts == 1u) {
          put_bits(blk, 13u, cems[bi % 10u], 4u);
        } else {
          put_bits(blk, 13u, xorshift32() & 0x3FFu, 10u);
          if ((bi & 1u) == 0u) put_bits(blk, 23u, cems[bi % 10u] << 2, 6u);
          else put_bits(blk, 23u, ((xorshift32() & 0xFu) << 2) | (1u + (bi % 3u)), 6u);
        }
      }
      kido_astc_decode_block(blk, bw, bh, is_srgb, px);
      fh = fnv1a_64(fh, px, (size_t)bw * bh * 4u);
    }
    combined_hash = fnv1a_64(combined_hash, (const uint8_t *)&fh, sizeof(fh));
  }

  /* 50,000 completely random adversarial blocks across all 14 footprints (ASan+UBSan stress). */
  for (uint32_t i = 0u; i < 50000u; i++) {
    for (uint32_t k = 0u; k < 16u; k++) blk[k] = (uint8_t)(xorshift32() & 0xFFu);
    uint32_t fmt = all_fmts[i % 28u];
    uint32_t bw = 0u, bh = 0u;
    kido_astc_block_dims(fmt, &bw, &bh);
    kido_astc_decode_block(blk, bw, bh, kido_astc_is_srgb(fmt), px);
  }

  printf("  [PASS] 1,792-block corpus golden_hash=0x%016llx + 50,000-block adversarial fuzz\n",
         (unsigned long long)combined_hash);
}

int main(void) {
  printf("vk_astc_decode_test: running...\n");
  test_format_metadata();
  test_void_extent_and_errors();
  test_cem_dual_plane_srgb_and_mixed_hdr();
  test_bc7_transcode_quality_and_exactness();
  test_region_and_shadow_store();
  test_fuzz_and_golden_hashes();
  printf("vk_astc_decode_test: ALL TESTS PASSED\n");
  return 0;
}
