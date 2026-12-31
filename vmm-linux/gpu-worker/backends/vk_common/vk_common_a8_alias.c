/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "vk_common_a8_alias.h"

#include <float.h>
#include <math.h>
#include <string.h>

void kido_vk_a8_to_rgba8(const uint8_t *src_a8, uint8_t *dst_rgba8, uint32_t pixel_count) {
  if (!src_a8 || !dst_rgba8 || pixel_count == 0u) return;
  if (dst_rgba8 == src_a8) {
    /* Overlap-safe backward pass for in-place expansion inside a shared staging slab. */
    for (uint32_t i = pixel_count; i-- > 0u; ) {
      uint8_t a = src_a8[i];
      size_t off = (size_t)i * 4u;
      dst_rgba8[off + 0u] = 0u;
      dst_rgba8[off + 1u] = 0u;
      dst_rgba8[off + 2u] = 0u;
      dst_rgba8[off + 3u] = a;
    }
    return;
  }
  for (uint32_t i = 0u; i < pixel_count; i++) {
    size_t off = (size_t)i * 4u;
    dst_rgba8[off + 0u] = 0u;
    dst_rgba8[off + 1u] = 0u;
    dst_rgba8[off + 2u] = 0u;
    dst_rgba8[off + 3u] = src_a8[i];
  }
}

void kido_vk_rgba8_to_a8(const uint8_t *src_rgba8, uint8_t *dst_a8, uint32_t pixel_count) {
  if (!src_rgba8 || !dst_a8 || pixel_count == 0u) return;
  /* Forward loop is safe both out-of-place and in-place because i <= i * 4 + 3. */
  for (uint32_t i = 0u; i < pixel_count; i++) {
    dst_a8[i] = src_rgba8[(size_t)i * 4u + 3u];
  }
}

static bool region_span_valid(uint64_t row_bytes,
                              uint64_t bpr,
                              uint64_t bpi,
                              uint32_t height,
                              uint32_t depth,
                              size_t buf_len) {
  if (row_bytes == 0ULL || height == 0u || depth == 0u) return false;
  if (bpr < row_bytes) return false;
  if ((uint64_t)height > UINT64_MAX / bpr) return false;
  uint64_t min_img = bpr * (uint64_t)height;
  if (depth > 1u && bpi < min_img) return false;

  uint64_t need = row_bytes;
  if (height > 1u) {
    uint64_t row_span = (uint64_t)(height - 1u) * bpr;
    if (row_span > UINT64_MAX - need) return false;
    need += row_span;
  }
  if (depth > 1u) {
    if ((uint64_t)(depth - 1u) > UINT64_MAX / bpi) return false;
    uint64_t img_span = (uint64_t)(depth - 1u) * bpi;
    if (img_span > UINT64_MAX - need) return false;
    need += img_span;
  }
  return need <= (uint64_t)buf_len;
}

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
                              uint32_t depth) {
  if (!src || !dst || width == 0u || height == 0u || depth == 0u) return false;
  uint64_t s_min_row = (uint64_t)width;
  uint64_t d_min_row = (uint64_t)width * 4ULL;
  uint64_t eff_sbpr = src_bpr ? src_bpr : s_min_row;
  uint64_t eff_dbpr = dst_bpr ? dst_bpr : d_min_row;
  if ((uint64_t)height > UINT64_MAX / eff_sbpr || (uint64_t)height > UINT64_MAX / eff_dbpr) {
    return false;
  }
  uint64_t eff_sbpi = src_bpi ? src_bpi : (eff_sbpr * (uint64_t)height);
  uint64_t eff_dbpi = dst_bpi ? dst_bpi : (eff_dbpr * (uint64_t)height);
  if (!region_span_valid(s_min_row, eff_sbpr, eff_sbpi, height, depth, src_len) ||
      !region_span_valid(d_min_row, eff_dbpr, eff_dbpi, height, depth, dst_len)) {
    return false;
  }
  for (uint32_t z = 0u; z < depth; z++) {
    const uint8_t *s_slice = src + (size_t)((uint64_t)z * eff_sbpi);
    uint8_t *d_slice = dst + (size_t)((uint64_t)z * eff_dbpi);
    for (uint32_t y = 0u; y < height; y++) {
      kido_vk_a8_to_rgba8(s_slice + (size_t)((uint64_t)y * eff_sbpr),
                          d_slice + (size_t)((uint64_t)y * eff_dbpr),
                          width);
    }
  }
  return true;
}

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
                            uint32_t depth) {
  if (!src || !dst || width == 0u || height == 0u || depth == 0u) return false;
  uint64_t s_min_row = (uint64_t)width * 4ULL;
  uint64_t d_min_row = (uint64_t)width;
  uint64_t eff_sbpr = src_bpr ? src_bpr : s_min_row;
  uint64_t eff_dbpr = dst_bpr ? dst_bpr : d_min_row;
  if ((uint64_t)height > UINT64_MAX / eff_sbpr || (uint64_t)height > UINT64_MAX / eff_dbpr) {
    return false;
  }
  uint64_t eff_sbpi = src_bpi ? src_bpi : (eff_sbpr * (uint64_t)height);
  uint64_t eff_dbpi = dst_bpi ? dst_bpi : (eff_dbpr * (uint64_t)height);
  if (!region_span_valid(s_min_row, eff_sbpr, eff_sbpi, height, depth, src_len) ||
      !region_span_valid(d_min_row, eff_dbpr, eff_dbpi, height, depth, dst_len)) {
    return false;
  }
  for (uint32_t z = 0u; z < depth; z++) {
    const uint8_t *s_slice = src + (size_t)((uint64_t)z * eff_sbpi);
    uint8_t *d_slice = dst + (size_t)((uint64_t)z * eff_dbpi);
    for (uint32_t y = 0u; y < height; y++) {
      kido_vk_rgba8_to_a8(s_slice + (size_t)((uint64_t)y * eff_sbpr),
                          d_slice + (size_t)((uint64_t)y * eff_dbpr),
                          width);
    }
  }
  return true;
}

uint32_t kido_vk_a8_map_write_mask(uint32_t mtl_mask, bool is_a8) {
  /* Metal MTLColorWriteMask: Red=0x8, Green=0x4, Blue=0x2, Alpha=0x1.
   * Vulkan VkColorComponentFlagBits: R=0x1, G=0x2, B=0x4, A=0x8. */
  uint32_t out = 0u;
  if (mtl_mask & (1u << 3)) out |= 0x1u;
  if (mtl_mask & (1u << 2)) out |= 0x2u;
  if (mtl_mask & (1u << 1)) out |= 0x4u;
  if (mtl_mask & (1u << 0)) out |= 0x8u;
  if (is_a8) {
    out &= 0x8u;
  }
  return out;
}

static float clamp_f32_clear(double v) {
  if (!isfinite(v)) return 0.0f;
  if (v < -(double)FLT_MAX) return -FLT_MAX;
  if (v > (double)FLT_MAX) return FLT_MAX;
  return (float)v;
}

void kido_vk_a8_clear_rgba(double clear_r,
                           double clear_g,
                           double clear_b,
                           double clear_a,
                           bool is_a8,
                           float out_rgba[4]) {
  if (!out_rgba) return;
  if (is_a8) {
    out_rgba[0] = 0.0f;
    out_rgba[1] = 0.0f;
    out_rgba[2] = 0.0f;
    out_rgba[3] = clamp_f32_clear(clear_a);
    return;
  }
  out_rgba[0] = clamp_f32_clear(clear_r);
  out_rgba[1] = clamp_f32_clear(clear_g);
  out_rgba[2] = clamp_f32_clear(clear_b);
  out_rgba[3] = clamp_f32_clear(clear_a);
}

bool kido_vk_tex_range_aliases_atts(const void *tex_backing,
                                    uint32_t base_level,
                                    uint32_t mip_levels,
                                    const kido_vk_att_ref_t *atts,
                                    uint32_t att_count) {
  if (!tex_backing || !atts || att_count == 0u || mip_levels == 0u) return false;
  for (uint32_t a = 0u; a < att_count; a++) {
    if (atts[a].backing != tex_backing) continue;
    uint32_t amip = atts[a].mip;
    if (amip >= base_level && (uint64_t)(amip - base_level) < (uint64_t)mip_levels) {
      return true;
    }
  }
  return false;
}

uint32_t kido_vk_alias_tex_mip_mask(const void *tex_backing,
                                    uint32_t base_level,
                                    uint32_t mip_levels,
                                    const kido_vk_att_ref_t *atts,
                                    uint32_t att_count) {
  if (!tex_backing || !atts || att_count == 0u || mip_levels == 0u) return 0u;
  uint32_t mask = 0u;
  for (uint32_t a = 0u; a < att_count; a++) {
    if (atts[a].backing != tex_backing) continue;
    uint32_t amip = atts[a].mip;
    if (amip >= base_level && (uint64_t)(amip - base_level) < (uint64_t)mip_levels) {
      uint32_t rel = amip - base_level;
      if (rel < 32u) mask |= (1u << rel);
    }
  }
  return mask;
}

uint32_t kido_vk_occ_accumulate_segments(const kido_vk_occ_seg_t *segs,
                                         uint32_t seg_count,
                                         const uint64_t *qvals,
                                         uint32_t qvals_count,
                                         uint32_t boolean_mode_value,
                                         kido_vk_occ_slot_result_t *out_slots,
                                         uint32_t out_cap) {
  if (!segs || !qvals || !out_slots || seg_count == 0u || out_cap == 0u) return 0u;
  uint32_t n_out = 0u;
  for (uint32_t i = 0u; i < seg_count; i++) {
    uint64_t val = (segs[i].qidx < qvals_count) ? qvals[segs[i].qidx] : 0ULL;
    if (segs[i].is_continuation && n_out > 0u &&
        out_slots[n_out - 1u].buf_idx == segs[i].buf_idx &&
        out_slots[n_out - 1u].buf_off == segs[i].buf_off) {
      uint64_t prev = out_slots[n_out - 1u].value;
      uint64_t sum = (val > UINT64_MAX - prev) ? UINT64_MAX : (prev + val);
      out_slots[n_out - 1u].value = (segs[i].mode == boolean_mode_value) ? (sum ? 1ULL : 0ULL) : sum;
    } else {
      if (n_out >= out_cap) break;
      out_slots[n_out++] = (kido_vk_occ_slot_result_t){
          .buf_idx = segs[i].buf_idx,
          .buf_off = segs[i].buf_off,
          .value = (segs[i].mode == boolean_mode_value) ? (val ? 1ULL : 0ULL) : val,
      };
    }
  }
  return n_out;
}

void kido_vk_alias_pass_init(kido_vk_alias_pass_state_t *state, bool may_split) {
  if (!state) return;
  memset(state, 0, sizeof(*state));
  state->may_split = may_split;
}

void kido_vk_alias_plan_draw(kido_vk_alias_pass_state_t *state,
                             const uint32_t sampled_mask[2],
                             const kido_vk_alias_tex_desc_t bound_tex[2][KIDO_VK_ALIAS_MAX_TEX_SLOTS],
                             const kido_vk_att_ref_t *atts,
                             uint32_t att_count,
                             kido_vk_alias_draw_plan_t *out_plan) {
  if (!out_plan) return;
  memset(out_plan, 0, sizeof(*out_plan));
  for (uint32_t st = 0u; st < 2u; st++) {
    for (uint32_t s = 0u; s < KIDO_VK_ALIAS_MAX_TEX_SLOTS; s++) {
      out_plan->slot_to_unique[st][s] = -1;
    }
  }
  if (!state || !state->may_split || !sampled_mask || !bound_tex || !atts || att_count == 0u) {
    return;
  }

  uint32_t new_alias_mask[2] = {0u, 0u};
  for (uint32_t st = 0u; st < 2u; st++) {
    uint32_t mask = sampled_mask[st];
    for (uint32_t s = 0u; s < KIDO_VK_ALIAS_MAX_TEX_SLOTS; s++) {
      if ((mask & (1u << s)) == 0u) continue;
      const kido_vk_alias_tex_desc_t *td = &bound_tex[st][s];
      if (!td->tex_id || !td->backing || td->is_transient || td->is_ycbcr_2p || td->sample_count > 1u) {
        continue;
      }
      if (!kido_vk_tex_range_aliases_atts(td->backing, td->base_level, td->mip_levels, atts, att_count)) {
        continue;
      }
      int32_t uidx = -1;
      for (uint32_t u = 0u; u < out_plan->unique_count; u++) {
        if (out_plan->unique_tex_ids[u] == td->tex_id) {
          uidx = (int32_t)u;
          break;
        }
      }
      if (uidx < 0) {
        if (out_plan->unique_count >= KIDO_VK_ALIAS_MAX_UNIQUE) continue;
        uidx = (int32_t)out_plan->unique_count;
        out_plan->unique_tex_ids[out_plan->unique_count++] = td->tex_id;
      }
      out_plan->slot_to_unique[st][s] = (int8_t)uidx;
      new_alias_mask[st] |= (1u << s);
    }
  }

  if (out_plan->unique_count > 0u) {
    out_plan->need_split = true;
    state->had_aliased_views = true;
    state->split_count++;
    state->active_alias_mask[0] = new_alias_mask[0];
    state->active_alias_mask[1] = new_alias_mask[1];
  } else if (state->had_aliased_views) {
    out_plan->need_clear_stale = true;
    state->had_aliased_views = false;
    state->active_alias_mask[0] = 0u;
    state->active_alias_mask[1] = 0u;
  }
}
