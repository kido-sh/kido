/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "vk_common_gfx_align.h"

#include <string.h>

static bool is_pow2_u64(uint64_t v) {
  return v != 0ULL && (v & (v - 1ULL)) == 0ULL;
}

bool kido_vk_uses_ptr_pc_subalign(bool is_binary,
                                  bool has_push_constants,
                                  bool has_immediate,
                                  VkDescriptorType desc_type,
                                  uint32_t slot,
                                  uint64_t staging_align) {
  return is_binary && has_push_constants && !has_immediate &&
         desc_type == VK_DESCRIPTOR_TYPE_STORAGE_BUFFER &&
         slot < 16u && staging_align > 1ULL;
}

bool kido_vk_topology_uses_prim_restart(VkPrimitiveTopology topo) {
  return topo == VK_PRIMITIVE_TOPOLOGY_LINE_STRIP ||
         topo == VK_PRIMITIVE_TOPOLOGY_TRIANGLE_STRIP;
}

void kido_vk_align_cache_reset(kido_vk_align_cache_t *cache) {
  if (!cache) return;
  cache->count = 0u;
}

void kido_vk_align_cache_invalidate_handle(kido_vk_align_cache_t *cache, uint64_t buf_handle) {
  if (!cache || buf_handle == 0ULL) return;
  uint32_t dst = 0u;
  for (uint32_t i = 0u; i < cache->count; i++) {
    if (cache->entries[i].buf_handle != buf_handle) {
      if (dst != i) cache->entries[dst] = cache->entries[i];
      dst++;
    }
  }
  cache->count = dst;
}

bool kido_vk_align_cache_resolve(kido_vk_align_cache_t *cache,
                                 uint64_t buf_handle,
                                 uint64_t buf_len,
                                 uint64_t buf_off,
                                 uint64_t req_align,
                                 uint64_t stage_align,
                                 uint64_t *io_staging_cursor,
                                 uint64_t slot_staging_bytes,
                                 kido_vk_align_result_t *out) {
  if (!cache || !io_staging_cursor || !out || buf_handle == 0ULL || buf_off >= buf_len) {
    return false;
  }
  if (req_align < 2ULL || !is_pow2_u64(req_align) || req_align > KIDO_VK_ALIGN_WIN_STEP) {
    return false;
  }
  uint64_t eff_align = (stage_align > req_align) ? stage_align : req_align;
  if (!is_pow2_u64(eff_align)) {
    return false;
  }

  uint64_t rem = buf_off & (req_align - 1ULL);
  if (rem == 0ULL) {
    return false;
  }

  uint64_t aligned_base = buf_off - rem;
  uint64_t block_base = (aligned_base / KIDO_VK_ALIGN_WIN_STEP) * KIDO_VK_ALIGN_WIN_STEP;
  uint64_t win_start = block_base + rem;
  if (win_start >= buf_len || buf_off < win_start) {
    return false;
  }
  uint64_t avail = buf_len - win_start;
  uint64_t win_len = (avail < KIDO_VK_ALIGN_WIN_MAX) ? avail : KIDO_VK_ALIGN_WIN_MAX;
  uint64_t delta = buf_off - win_start;
  if (delta >= win_len) {
    return false;
  }

  for (uint32_t i = 0u; i < cache->count; i++) {
    const kido_vk_align_entry_t *e = &cache->entries[i];
    if (e->buf_handle == buf_handle && e->req_align == req_align &&
        e->win_start == win_start && e->win_len == win_len) {
      memset(out, 0, sizeof(*out));
      out->stage_off = e->stage_off + delta;
      out->range = e->win_len - delta;
      out->need_copy = false;
      return true;
    }
  }

  if (cache->count >= KIDO_VK_ALIGN_CACHE_CAP) {
    return false;
  }

  uint64_t cur = *io_staging_cursor;
  if (cur > UINT64_MAX - (eff_align - 1ULL)) {
    return false;
  }
  uint64_t dst_off = (cur + (eff_align - 1ULL)) & ~(eff_align - 1ULL);
  if (win_len > slot_staging_bytes || dst_off > slot_staging_bytes - win_len) {
    return false;
  }

  kido_vk_align_entry_t *e = &cache->entries[cache->count++];
  e->buf_handle = buf_handle;
  e->req_align = req_align;
  e->win_start = win_start;
  e->win_len = win_len;
  e->stage_off = dst_off;

  *io_staging_cursor = dst_off + win_len;

  memset(out, 0, sizeof(*out));
  out->stage_off = dst_off + delta;
  out->range = win_len - delta;
  out->need_copy = true;
  out->copy_src_off = win_start;
  out->copy_dst_off = dst_off;
  out->copy_len = win_len;
  return true;
}
