/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Platform-independent A8Unorm RGBA8-backing pixel conversion, color write-mask
 * filtering, clear-color normalization, and aliased render-attachment pass-split
 * planning for kido-vk-worker.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KIDO_VK_ALIAS_MAX_TEX_SLOTS 16u
#define KIDO_VK_ALIAS_MAX_ATTS 20u
#define KIDO_VK_ALIAS_MAX_UNIQUE 32u

/* Expand 1 Bpp Metal A8Unorm pixels into 4 Bpp RGBA8 (0, 0, 0, a) pixels.
 * Safe both out-of-place and in-place when dst_rgba8 == src_a8. */
void kido_vk_a8_to_rgba8(const uint8_t *src_a8, uint8_t *dst_rgba8, uint32_t pixel_count);

/* Pack 4 Bpp RGBA8 pixels into 1 Bpp Metal A8Unorm pixels by extracting channel 3 (.a).
 * Safe both out-of-place and in-place when dst_a8 == src_rgba8. */
void kido_vk_rgba8_to_a8(const uint8_t *src_rgba8, uint8_t *dst_a8, uint32_t pixel_count);

/* Bounds-checked 2D/3D region expand: 1 Bpp A8 -> 4 Bpp RGBA8 (0, 0, 0, a). */
bool kido_vk_a8_expand_region(const uint8_t *src,
                              size_t src_len,
                              uint64_t src_bpr,
                              uint64_t src_bpi,
                              uint8_t *dst,
                              size_t dst_len,
                              uint64_t dst_bpr,
                              uint64_t dst_bpi,
                              uint32_t width,
                              uint32_t height,
                              uint32_t depth);

/* Bounds-checked 2D/3D region pack: 4 Bpp RGBA8 (.a) -> 1 Bpp A8. */
bool kido_vk_a8_pack_region(const uint8_t *src,
                            size_t src_len,
                            uint64_t src_bpr,
                            uint64_t src_bpi,
                            uint8_t *dst,
                            size_t dst_len,
                            uint64_t dst_bpr,
                            uint64_t dst_bpi,
                            uint32_t width,
                            uint32_t height,
                            uint32_t depth);

/* Map Metal MTLColorWriteMask (Red=8, Green=4, Blue=2, Alpha=1) to Vulkan
 * VkColorComponentFlags (R=1, G=2, B=4, A=8), restricting A8Unorm targets
 * to alpha-only writes so backing RGB remains zeroed. */
uint32_t kido_vk_a8_map_write_mask(uint32_t mtl_mask, bool is_a8);

/* Normalize floating-point clear RGBA for a color attachment.
 * For A8Unorm targets, RGB channels are forced to 0.0f while alpha is preserved. */
void kido_vk_a8_clear_rgba(double clear_r,
                           double clear_g,
                           double clear_b,
                           double clear_a,
                           bool is_a8,
                           float out_rgba[4]);

typedef struct {
  const void *backing;
  uint32_t mip;
} kido_vk_att_ref_t;

typedef struct {
  const void *tex_id;
  const void *backing;
  uint32_t base_level;
  uint32_t mip_levels;
  uint32_t sample_count;
  bool is_transient;
  bool is_ycbcr_2p;
} kido_vk_alias_tex_desc_t;

typedef struct {
  bool may_split;
  bool had_aliased_views;
  uint32_t split_count;
  uint32_t active_alias_mask[2];
} kido_vk_alias_pass_state_t;

typedef struct {
  bool need_split;
  bool need_clear_stale;
  uint32_t unique_count;
  const void *unique_tex_ids[KIDO_VK_ALIAS_MAX_UNIQUE];
  /* Per-stage, per-slot index into unique_tex_ids[], or -1 if not aliased. */
  int8_t slot_to_unique[2][KIDO_VK_ALIAS_MAX_TEX_SLOTS];
} kido_vk_alias_draw_plan_t;

/* Return true when any mip in [base_level, base_level + mip_levels) of tex_backing
 * matches an active render-pass attachment (backing, mip). */
bool kido_vk_tex_range_aliases_atts(const void *tex_backing,
                                    uint32_t base_level,
                                    uint32_t mip_levels,
                                    const kido_vk_att_ref_t *atts,
                                    uint32_t att_count);

/* Return a bitmask (bit m = relative mip m in [0, min(mip_levels, 32))) of mips
 * in [base_level, base_level + mip_levels) that overlap an active render-pass
 * attachment (backing, mip). */
uint32_t kido_vk_alias_tex_mip_mask(const void *tex_backing,
                                    uint32_t base_level,
                                    uint32_t mip_levels,
                                    const kido_vk_att_ref_t *atts,
                                    uint32_t att_count);

typedef struct {
  uint32_t qidx;
  intptr_t buf_idx;
  uint64_t buf_off;
  uint32_t mode;
  bool is_continuation;
} kido_vk_occ_seg_t;

typedef struct {
  intptr_t buf_idx;
  uint64_t buf_off;
  uint64_t value;
} kido_vk_occ_slot_result_t;

/* Accumulate occlusion query segments (including pass-split continuations) into
 * final per-guest-slot 64-bit visibility values. Returns number of output slots. */
uint32_t kido_vk_occ_accumulate_segments(const kido_vk_occ_seg_t *segs,
                                         uint32_t seg_count,
                                         const uint64_t *qvals,
                                         uint32_t qvals_count,
                                         uint32_t boolean_mode_value,
                                         kido_vk_occ_slot_result_t *out_slots,
                                         uint32_t out_cap);

void kido_vk_alias_pass_init(kido_vk_alias_pass_state_t *state, bool may_split);

/* Plan whether the upcoming draw call samples an active render-pass attachment
 * and therefore requires splitting the pass and copying to scratch images. */
void kido_vk_alias_plan_draw(kido_vk_alias_pass_state_t *state,
                             const uint32_t sampled_mask[2],
                             const kido_vk_alias_tex_desc_t bound_tex[2][KIDO_VK_ALIAS_MAX_TEX_SLOTS],
                             const kido_vk_att_ref_t *atts,
                             uint32_t att_count,
                             kido_vk_alias_draw_plan_t *out_plan);
