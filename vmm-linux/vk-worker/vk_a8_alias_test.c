/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests for A8Unorm RGBA8-backing pixel conversion, color write-mask
 * filtering, clear-color normalization, and aliased attachment pass-split
 * planning.
 */
#include "vk_a8_alias.h"

#include <assert.h>
#include <float.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_a8_pixel_pack_unpack(void) {
  /* Zero pixels must be a no-op. */
  uint8_t dummy_in[4] = {0xAAu, 0xBBu, 0xCCu, 0xDDu};
  uint8_t dummy_out[4] = {0x11u, 0x22u, 0x33u, 0x44u};
  kido_vk_a8_to_rgba8(dummy_in, dummy_out, 0u);
  assert(dummy_out[0] == 0x11u && dummy_out[3] == 0x44u);
  kido_vk_rgba8_to_a8(dummy_in, dummy_out, 0u);
  assert(dummy_out[0] == 0x11u);

  /* Exhaustive 0..255 out-of-place round-trip. */
  uint8_t a8_in[256];
  uint8_t rgba[256 * 4];
  uint8_t a8_out[256];
  for (uint32_t i = 0u; i < 256u; i++) a8_in[i] = (uint8_t)i;
  memset(rgba, 0xEEu, sizeof(rgba));
  kido_vk_a8_to_rgba8(a8_in, rgba, 256u);
  for (uint32_t i = 0u; i < 256u; i++) {
    assert(rgba[i * 4u + 0u] == 0u);
    assert(rgba[i * 4u + 1u] == 0u);
    assert(rgba[i * 4u + 2u] == 0u);
    assert(rgba[i * 4u + 3u] == (uint8_t)i);
  }
  /* Pollute RGB channels and verify pack reads only channel 3 (.a). */
  for (uint32_t i = 0u; i < 256u; i++) {
    rgba[i * 4u + 0u] = (uint8_t)(i ^ 0xFFu);
    rgba[i * 4u + 1u] = 0xFEu;
    rgba[i * 4u + 2u] = 0x7Fu;
  }
  memset(a8_out, 0u, sizeof(a8_out));
  kido_vk_rgba8_to_a8(rgba, a8_out, 256u);
  assert(memcmp(a8_in, a8_out, 256u) == 0);

  /* In-place expand and in-place pack inside a shared staging buffer. */
  uint8_t slab[257 * 4];
  memset(slab, 0xCCu, sizeof(slab));
  for (uint32_t i = 0u; i < 257u; i++) slab[i] = (uint8_t)((i * 37u + 13u) & 0xFFu);
  kido_vk_a8_to_rgba8(slab, slab, 257u);
  for (uint32_t i = 0u; i < 257u; i++) {
    uint8_t exp = (uint8_t)((i * 37u + 13u) & 0xFFu);
    assert(slab[i * 4u + 0u] == 0u);
    assert(slab[i * 4u + 1u] == 0u);
    assert(slab[i * 4u + 2u] == 0u);
    assert(slab[i * 4u + 3u] == exp);
    slab[i * 4u + 0u] = 0xFEu;
  }
  kido_vk_rgba8_to_a8(slab, slab, 257u);
  for (uint32_t i = 0u; i < 257u; i++) {
    uint8_t exp = (uint8_t)((i * 37u + 13u) & 0xFFu);
    assert(slab[i] == exp);
  }
}

static void test_a8_region_strides_and_bounds(void) {
  /* 3D partial region with padded bytesPerRow and padded bytesPerImage + canary guards. */
  const uint32_t w = 7u, h = 5u, d = 3u;
  const uint64_t src_bpr = 16u; /* padded > 7 */
  const uint64_t src_bpi = 96u; /* padded > 16 * 5 = 80 */
  const uint64_t dst_bpr = 36u; /* padded > 7 * 4 = 28 */
  const uint64_t dst_bpi = 200u; /* padded > 36 * 5 = 180 */

  uint8_t src[3u * 96u];
  uint8_t dst[3u * 200u];
  uint8_t rt[3u * 96u];
  memset(src, 0xA5u, sizeof(src));
  memset(dst, 0x5Au, sizeof(dst));
  memset(rt, 0x3Cu, sizeof(rt));

  for (uint32_t z = 0u; z < d; z++) {
    for (uint32_t y = 0u; y < h; y++) {
      for (uint32_t x = 0u; x < w; x++) {
        src[z * src_bpi + y * src_bpr + x] = (uint8_t)(z * 61u + y * 13u + x * 3u + 1u);
      }
    }
  }

  assert(kido_vk_a8_expand_region(src, sizeof(src), src_bpr, src_bpi,
                                  dst, sizeof(dst), dst_bpr, dst_bpi, w, h, d));
  for (uint32_t z = 0u; z < d; z++) {
    for (uint32_t y = 0u; y < h; y++) {
      for (uint32_t x = 0u; x < w; x++) {
        uint8_t exp = (uint8_t)(z * 61u + y * 13u + x * 3u + 1u);
        size_t off = (size_t)(z * dst_bpi + y * dst_bpr + x * 4u);
        assert(dst[off + 0u] == 0u);
        assert(dst[off + 1u] == 0u);
        assert(dst[off + 2u] == 0u);
        assert(dst[off + 3u] == exp);
      }
      /* Verify row padding sentinel bytes untouched. */
      for (uint64_t px = (uint64_t)w * 4u; px < dst_bpr; px++) {
        assert(dst[z * dst_bpi + y * dst_bpr + px] == 0x5Au);
      }
    }
    /* Verify slice padding sentinel bytes untouched. */
    for (uint64_t po = (uint64_t)h * dst_bpr; po < dst_bpi; po++) {
      assert(dst[z * dst_bpi + po] == 0x5Au);
    }
  }

  /* Pack back with padded strides and verify exact alpha recovery + untouched padding. */
  assert(kido_vk_a8_pack_region(dst, sizeof(dst), dst_bpr, dst_bpi,
                                rt, sizeof(rt), src_bpr, src_bpi, w, h, d));
  for (uint32_t z = 0u; z < d; z++) {
    for (uint32_t y = 0u; y < h; y++) {
      for (uint32_t x = 0u; x < w; x++) {
        assert(rt[z * src_bpi + y * src_bpr + x] == src[z * src_bpi + y * src_bpr + x]);
      }
      for (uint64_t px = w; px < src_bpr; px++) {
        assert(rt[z * src_bpi + y * src_bpr + px] == 0x3Cu);
      }
    }
  }

  /* Tightly packed 1x1 mip level with bpr=0, bpi=0 defaults. */
  uint8_t one_a8[1] = {0x7Eu};
  uint8_t one_rgba[4] = {0xFFu, 0xFFu, 0xFFu, 0xFFu};
  uint8_t one_back[1] = {0u};
  assert(kido_vk_a8_expand_region(one_a8, 1u, 0u, 0u, one_rgba, 4u, 0u, 0u, 1u, 1u, 1u));
  assert(one_rgba[0] == 0u && one_rgba[1] == 0u && one_rgba[2] == 0u && one_rgba[3] == 0x7Eu);
  assert(kido_vk_a8_pack_region(one_rgba, 4u, 0u, 0u, one_back, 1u, 0u, 0u, 1u, 1u, 1u));
  assert(one_back[0] == 0x7Eu);

  /* Overflow and truncated-buffer rejection. */
  assert(!kido_vk_a8_expand_region(src, 0u, 0u, 0u, dst, sizeof(dst), 0u, 0u, 4u, 4u, 1u));
  assert(!kido_vk_a8_expand_region(src, sizeof(src), 3u, 0u, dst, sizeof(dst), 0u, 0u, 4u, 4u, 1u));
  assert(!kido_vk_a8_expand_region(src, sizeof(src), 0u, 0u, dst, 15u, 0u, 0u, 4u, 1u, 1u));
  assert(!kido_vk_a8_expand_region(src, sizeof(src), UINT64_MAX, 0u, dst, sizeof(dst), 0u, 0u, 4u, 4u, 1u));
  assert(!kido_vk_a8_expand_region(src, sizeof(src), 4u, UINT64_MAX, dst, sizeof(dst), 16u, 64u, 4u, 4u, 2u));
  assert(!kido_vk_a8_pack_region(dst, 15u, 0u, 0u, rt, sizeof(rt), 0u, 0u, 4u, 1u, 1u));
  assert(!kido_vk_a8_pack_region(dst, sizeof(dst), 12u, 0u, rt, sizeof(rt), 0u, 0u, 4u, 1u, 1u));
  assert(!kido_vk_a8_pack_region(dst, sizeof(dst), 0u, 0u, rt, 3u, 0u, 0u, 4u, 1u, 1u));
  assert(!kido_vk_a8_pack_region(NULL, sizeof(dst), 0u, 0u, rt, sizeof(rt), 0u, 0u, 1u, 1u, 1u));
  assert(!kido_vk_a8_expand_region(src, sizeof(src), 0u, 0u, dst, sizeof(dst), 0u, 0u, 0u, 1u, 1u));
}

static void test_a8_write_mask_and_clear(void) {
  /* Metal MTLColorWriteMask: Red=0x8, Green=0x4, Blue=0x2, Alpha=0x1.
   * Vulkan VkColorComponentFlagBits: R=0x1, G=0x2, B=0x4, A=0x8. */
  assert(kido_vk_a8_map_write_mask(0x0u, false) == 0x0u);
  assert(kido_vk_a8_map_write_mask(0x8u, false) == 0x1u);
  assert(kido_vk_a8_map_write_mask(0x4u, false) == 0x2u);
  assert(kido_vk_a8_map_write_mask(0x2u, false) == 0x4u);
  assert(kido_vk_a8_map_write_mask(0x1u, false) == 0x8u);
  assert(kido_vk_a8_map_write_mask(0xFu, false) == 0xFu);

  /* For A8Unorm backed by RGBA8, only Alpha (0x8) may be written so RGB stays 0. */
  for (uint32_t m = 0u; m <= 0xFu; m++) {
    uint32_t got = kido_vk_a8_map_write_mask(m, true);
    uint32_t exp = (m & 0x1u) ? 0x8u : 0x0u;
    assert(got == exp);
  }

  /* Clear RGBA normalization: A8 zeros RGB and preserves alpha. */
  float rgba[4] = {1.0f, 1.0f, 1.0f, 1.0f};
  kido_vk_a8_clear_rgba(1.0, 0.5, 0.25, 0.2, true, rgba);
  assert(rgba[0] == 0.0f && rgba[1] == 0.0f && rgba[2] == 0.0f);
  assert(fabsf(rgba[3] - 0.2f) < 1e-6f);

  kido_vk_a8_clear_rgba(1.0, 0.5, 0.25, 0.2, false, rgba);
  assert(rgba[0] == 1.0f && rgba[1] == 0.5f && rgba[2] == 0.25f);
  assert(fabsf(rgba[3] - 0.2f) < 1e-6f);

  /* NaN / Inf clamping. */
  kido_vk_a8_clear_rgba(NAN, INFINITY, -INFINITY, NAN, true, rgba);
  assert(rgba[0] == 0.0f && rgba[1] == 0.0f && rgba[2] == 0.0f && rgba[3] == 0.0f);
  kido_vk_a8_clear_rgba(1e300, -1e300, NAN, 0.75, false, rgba);
  assert(rgba[0] == FLT_MAX && rgba[1] == -FLT_MAX && rgba[2] == 0.0f && rgba[3] == 0.75f);
}

static void test_aliased_attachment_pass_split(void) {
  int bk_color0 = 0, bk_color1 = 0, bk_other = 0;
  int tex_c0_m0 = 0, tex_c0_m1 = 0, tex_c0_all = 0, tex_c1_m0 = 0, tex_other = 0;

  kido_vk_att_ref_t atts[2] = {
      {.backing = &bk_color0, .mip = 0u},
      {.backing = &bk_color1, .mip = 1u},
  };

  /* Range overlap checks. */
  assert(kido_vk_tex_range_aliases_atts(&bk_color0, 0u, 1u, atts, 2u));
  assert(!kido_vk_tex_range_aliases_atts(&bk_color0, 1u, 3u, atts, 2u));
  assert(!kido_vk_tex_range_aliases_atts(&bk_color1, 0u, 1u, atts, 2u));
  assert(kido_vk_tex_range_aliases_atts(&bk_color1, 0u, 2u, atts, 2u));
  assert(kido_vk_tex_range_aliases_atts(&bk_color1, 1u, 1u, atts, 2u));
  assert(!kido_vk_tex_range_aliases_atts(&bk_other, 0u, 4u, atts, 2u));

  kido_vk_alias_tex_desc_t bound[2][KIDO_VK_ALIAS_MAX_TEX_SLOTS];
  memset(bound, 0, sizeof(bound));

  /* 1. Fast path when may_split=false produces zero splits even if bound. */
  kido_vk_alias_pass_state_t st;
  kido_vk_alias_pass_init(&st, false);
  bound[1][0] = (kido_vk_alias_tex_desc_t){
      .tex_id = &tex_c0_m0, .backing = &bk_color0, .base_level = 0u, .mip_levels = 1u, .sample_count = 1u,
  };
  uint32_t smask[2] = {0u, 1u << 0};
  kido_vk_alias_draw_plan_t plan;
  kido_vk_alias_plan_draw(&st, smask, bound, atts, 2u, &plan);
  assert(!plan.need_split && !plan.need_clear_stale && plan.unique_count == 0u);

  /* 2. Pass with may_split=true: shader does not read aliased slot -> no split. */
  kido_vk_alias_pass_init(&st, true);
  uint32_t unused_mask[2] = {0u, 1u << 2};
  kido_vk_alias_plan_draw(&st, unused_mask, bound, atts, 2u, &plan);
  assert(!plan.need_split && !plan.need_clear_stale && st.split_count == 0u);

  /* 3. Fragment shader samples aliased color0 in slot 0 AND vertex shader also samples it in slot 3
   *    -> deduplicated to 1 unique copy, both slots map to unique index 0. */
  bound[0][3] = bound[1][0];
  uint32_t both_mask[2] = {1u << 3, 1u << 0};
  kido_vk_alias_plan_draw(&st, both_mask, bound, atts, 2u, &plan);
  assert(plan.need_split && !plan.need_clear_stale);
  assert(plan.unique_count == 1u);
  assert(plan.unique_tex_ids[0] == &tex_c0_m0);
  assert(plan.slot_to_unique[0][3] == 0);
  assert(plan.slot_to_unique[1][0] == 0);
  assert(plan.slot_to_unique[1][1] == -1);
  assert(st.split_count == 1u && st.had_aliased_views);

  /* 4. Consecutive draw sampling TWO distinct aliased attachments (color0 mip0 + color1 mip0..2)
   *    plus a non-overlapping mip view (color0 mip1) and a regular texture -> 2 unique copies. */
  bound[1][1] = (kido_vk_alias_tex_desc_t){
      .tex_id = &tex_c1_m0, .backing = &bk_color1, .base_level = 0u, .mip_levels = 3u, .sample_count = 1u,
  };
  bound[1][2] = (kido_vk_alias_tex_desc_t){
      .tex_id = &tex_c0_m1, .backing = &bk_color0, .base_level = 1u, .mip_levels = 2u, .sample_count = 1u,
  };
  bound[1][4] = (kido_vk_alias_tex_desc_t){
      .tex_id = &tex_other, .backing = &bk_other, .base_level = 0u, .mip_levels = 1u, .sample_count = 1u,
  };
  uint32_t multi_mask[2] = {0u, (1u << 0) | (1u << 1) | (1u << 2) | (1u << 4)};
  kido_vk_alias_plan_draw(&st, multi_mask, bound, atts, 2u, &plan);
  assert(plan.need_split && plan.unique_count == 2u);
  assert(plan.unique_tex_ids[0] == &tex_c0_m0);
  assert(plan.unique_tex_ids[1] == &tex_c1_m0);
  assert(plan.slot_to_unique[1][0] == 0);
  assert(plan.slot_to_unique[1][1] == 1);
  assert(plan.slot_to_unique[1][2] == -1);
  assert(plan.slot_to_unique[1][4] == -1);
  assert(st.split_count == 2u);

  /* 5. Subsequent draw with NO aliased textures -> clears stale alias views, no split. */
  uint32_t clean_mask[2] = {0u, 1u << 4};
  kido_vk_alias_plan_draw(&st, clean_mask, bound, atts, 2u, &plan);
  assert(!plan.need_split && plan.need_clear_stale && plan.unique_count == 0u);
  assert(!st.had_aliased_views && st.split_count == 2u);

  /* 6. Next non-aliased draw -> neither split nor clear_stale. */
  kido_vk_alias_plan_draw(&st, clean_mask, bound, atts, 2u, &plan);
  assert(!plan.need_split && !plan.need_clear_stale);

  /* 7. Transient, MSAA, and YCbCr textures never trigger a split. */
  bound[1][5] = (kido_vk_alias_tex_desc_t){
      .tex_id = &tex_c0_all, .backing = &bk_color0, .base_level = 0u, .mip_levels = 1u,
      .sample_count = 4u, .is_transient = false, .is_ycbcr_2p = false,
  };
  bound[1][6] = (kido_vk_alias_tex_desc_t){
      .tex_id = &tex_c0_all, .backing = &bk_color0, .base_level = 0u, .mip_levels = 1u,
      .sample_count = 1u, .is_transient = true, .is_ycbcr_2p = false,
  };
  bound[1][7] = (kido_vk_alias_tex_desc_t){
      .tex_id = &tex_c0_all, .backing = &bk_color0, .base_level = 0u, .mip_levels = 1u,
      .sample_count = 1u, .is_transient = false, .is_ycbcr_2p = true,
  };
  uint32_t skip_mask[2] = {0u, (1u << 5) | (1u << 6) | (1u << 7)};
  kido_vk_alias_plan_draw(&st, skip_mask, bound, atts, 2u, &plan);
  assert(!plan.need_split && plan.unique_count == 0u);
}

static void test_aliased_32_unique_slots_and_mip_mask(void) {
  int bk_atts[4] = {0};
  int tex_ids[32] = {0};
  kido_vk_att_ref_t atts[4] = {
      {.backing = &bk_atts[0], .mip = 0u},
      {.backing = &bk_atts[1], .mip = 2u},
      {.backing = &bk_atts[2], .mip = 1u},
      {.backing = &bk_atts[3], .mip = 3u},
  };

  /* Verify aliased mip-mask identifies only the overlapping mip(s) in a multi-mip view. */
  assert(kido_vk_alias_tex_mip_mask(&bk_atts[1], 0u, 4u, atts, 4u) == (1u << 2));
  assert(kido_vk_alias_tex_mip_mask(&bk_atts[1], 1u, 3u, atts, 4u) == (1u << 1));
  assert(kido_vk_alias_tex_mip_mask(&bk_atts[1], 0u, 2u, atts, 4u) == 0u);
  kido_vk_att_ref_t multi_mip_atts[2] = {
      {.backing = &bk_atts[0], .mip = 1u},
      {.backing = &bk_atts[0], .mip = 3u},
  };
  assert(kido_vk_alias_tex_mip_mask(&bk_atts[0], 0u, 5u, multi_mip_atts, 2u) ==
         ((1u << 1) | (1u << 3)));

  /* Bind 32 distinct aliased textures across vertex (16) + fragment (16) stages and verify
   * all 32 are planned with zero silent skips. */
  kido_vk_alias_tex_desc_t bound[2][KIDO_VK_ALIAS_MAX_TEX_SLOTS];
  memset(bound, 0, sizeof(bound));
  for (uint32_t st = 0u; st < 2u; st++) {
    for (uint32_t s = 0u; s < KIDO_VK_ALIAS_MAX_TEX_SLOTS; s++) {
      uint32_t id = st * KIDO_VK_ALIAS_MAX_TEX_SLOTS + s;
      bound[st][s] = (kido_vk_alias_tex_desc_t){
          .tex_id = &tex_ids[id],
          .backing = &bk_atts[id % 4u],
          .base_level = 0u,
          .mip_levels = 4u,
          .sample_count = 1u,
      };
    }
  }
  kido_vk_alias_pass_state_t ps;
  kido_vk_alias_pass_init(&ps, true);
  uint32_t all_mask[2] = {0xFFFFu, 0xFFFFu};
  kido_vk_alias_draw_plan_t plan;
  kido_vk_alias_plan_draw(&ps, all_mask, bound, atts, 4u, &plan);
  assert(plan.need_split);
  assert(plan.unique_count == 32u);
  assert(ps.active_alias_mask[0] == 0xFFFFu);
  assert(ps.active_alias_mask[1] == 0xFFFFu);
  for (uint32_t st = 0u; st < 2u; st++) {
    for (uint32_t s = 0u; s < KIDO_VK_ALIAS_MAX_TEX_SLOTS; s++) {
      uint32_t exp_u = st * KIDO_VK_ALIAS_MAX_TEX_SLOTS + s;
      assert(plan.slot_to_unique[st][s] == (int8_t)exp_u);
      assert(plan.unique_tex_ids[exp_u] == &tex_ids[exp_u]);
    }
  }
}

static void test_occ_query_split_accumulation(void) {
  /* Counting mode across 3 split segments + boolean mode across 2 segments + overflow clamp. */
  const uint32_t mode_bool = 1u;
  const uint32_t mode_count = 2u;
  kido_vk_occ_seg_t segs[7] = {
      {.qidx = 0u, .buf_idx = 3, .buf_off = 0u, .mode = mode_count, .is_continuation = false},
      {.qidx = 1u, .buf_idx = 3, .buf_off = 0u, .mode = mode_count, .is_continuation = true},
      {.qidx = 2u, .buf_idx = 3, .buf_off = 0u, .mode = mode_count, .is_continuation = true},
      {.qidx = 3u, .buf_idx = 3, .buf_off = 8u, .mode = mode_bool, .is_continuation = false},
      {.qidx = 4u, .buf_idx = 3, .buf_off = 8u, .mode = mode_bool, .is_continuation = true},
      {.qidx = 5u, .buf_idx = 4, .buf_off = 16u, .mode = mode_count, .is_continuation = false},
      {.qidx = 6u, .buf_idx = 4, .buf_off = 16u, .mode = mode_count, .is_continuation = true},
  };
  uint64_t qvals[7] = {10ULL, 25ULL, 7ULL, 0ULL, 99ULL, UINT64_MAX - 5ULL, 100ULL};
  kido_vk_occ_slot_result_t out[8];
  uint32_t n = kido_vk_occ_accumulate_segments(segs, 7u, qvals, 7u, mode_bool, out, 8u);
  assert(n == 3u);
  assert(out[0].buf_idx == 3 && out[0].buf_off == 0u && out[0].value == 42ULL);
  assert(out[1].buf_idx == 3 && out[1].buf_off == 8u && out[1].value == 1ULL);
  assert(out[2].buf_idx == 4 && out[2].buf_off == 16u && out[2].value == UINT64_MAX);
}

int main(void) {
  test_a8_pixel_pack_unpack();
  test_a8_region_strides_and_bounds();
  test_a8_write_mask_and_clear();
  test_aliased_attachment_pass_split();
  test_aliased_32_unique_slots_and_mip_mask();
  test_occ_query_split_accumulation();
  printf("vk_a8_alias_test: ALL PASS\n");
  return 0;
}
