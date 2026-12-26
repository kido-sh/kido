/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Shifted-window staging realignment for unaligned Metal buffer offsets and
 * dynamic primitive-restart helpers for Vulkan 1.3 graphics pipelines.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <vulkan/vulkan.h>

#define KIDO_VK_ALIGN_CACHE_CAP 32u
#define KIDO_VK_ALIGN_WIN_STEP (64u * 1024u)
#define KIDO_VK_ALIGN_WIN_OVERLAP (64u * 1024u)
#define KIDO_VK_ALIGN_WIN_MAX (KIDO_VK_ALIGN_WIN_STEP + KIDO_VK_ALIGN_WIN_OVERLAP)

typedef struct {
  uint64_t buf_handle;
  uint64_t req_align;
  uint64_t win_start;
  uint64_t win_len;
  uint64_t stage_off;
} kido_vk_align_entry_t;

typedef struct {
  uint32_t count;
  kido_vk_align_entry_t entries[KIDO_VK_ALIGN_CACHE_CAP];
} kido_vk_align_cache_t;

typedef struct {
  uint64_t stage_off;
  uint64_t range;
  bool need_copy;
  uint64_t copy_src_off;
  uint64_t copy_dst_off;
  uint64_t copy_len;
} kido_vk_align_result_t;

/* Return true only when a binary shader actively consumes the 128-byte ptr_pc
 * push-constant table to recover sub-alignment byte offsets inside SSBO slots. */
bool kido_vk_uses_ptr_pc_subalign(bool is_binary,
                                  bool has_push_constants,
                                  bool has_immediate,
                                  VkDescriptorType desc_type,
                                  uint32_t slot,
                                  uint64_t staging_align);

/* Return true when Metal strip topologies require Vulkan primitive restart
 * (0xFFFF for uint16, 0xFFFFFFFF for uint32 index buffers). */
bool kido_vk_topology_uses_prim_restart(VkPrimitiveTopology topo);

/* Clear all cached shifted-window staging entries (call on staging reset/flush). */
void kido_vk_align_cache_reset(kido_vk_align_cache_t *cache);

/* Invalidate cached shifted-window entries for a specific buffer handle after GPU writes. */
void kido_vk_align_cache_invalidate_handle(kido_vk_align_cache_t *cache, uint64_t buf_handle);

/* Resolve an unaligned buffer binding (buf_off % req_align != 0) to a cached or
 * newly reserved aligned slice inside the command slot staging buffer. */
bool kido_vk_align_cache_resolve(kido_vk_align_cache_t *cache,
                                 uint64_t buf_handle,
                                 uint64_t buf_len,
                                 uint64_t buf_off,
                                 uint64_t req_align,
                                 uint64_t stage_align,
                                 uint64_t *io_staging_cursor,
                                 uint64_t slot_staging_bytes,
                                 kido_vk_align_result_t *out);
