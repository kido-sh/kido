/*
 * Copyright (c) 2026 The kido authors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "vk_gfx_align.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_ptr_pc_subalign_predicate(void) {
  /* Binary compute shaders with ptr_pc push constants use sub-alignment offsets. */
  assert(kido_vk_uses_ptr_pc_subalign(true, true, false, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 0u, 64u));
  assert(kido_vk_uses_ptr_pc_subalign(true, true, false, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 15u, 64u));

  /* Graphics shaders compiled without ptr_pc (has_push_constants == false) MUST NOT truncate. */
  assert(!kido_vk_uses_ptr_pc_subalign(true, false, false, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 0u, 64u));
  /* Shaders using immediate push constants instead of ptr_pc MUST NOT truncate. */
  assert(!kido_vk_uses_ptr_pc_subalign(true, true, true, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 0u, 64u));
  /* Slots >= 16, UBOs, non-binary shaders, and 1-byte align never use ptr_pc sub-alignment. */
  assert(!kido_vk_uses_ptr_pc_subalign(true, true, false, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 16u, 64u));
  assert(!kido_vk_uses_ptr_pc_subalign(true, true, false, VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER, 0u, 64u));
  assert(!kido_vk_uses_ptr_pc_subalign(false, true, false, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 0u, 64u));
  assert(!kido_vk_uses_ptr_pc_subalign(true, true, false, VK_DESCRIPTOR_TYPE_STORAGE_BUFFER, 0u, 1u));
}

static void test_prim_restart_topology(void) {
  assert(!kido_vk_topology_uses_prim_restart(VK_PRIMITIVE_TOPOLOGY_POINT_LIST));
  assert(!kido_vk_topology_uses_prim_restart(VK_PRIMITIVE_TOPOLOGY_LINE_LIST));
  assert(!kido_vk_topology_uses_prim_restart(VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST));
  assert(kido_vk_topology_uses_prim_restart(VK_PRIMITIVE_TOPOLOGY_LINE_STRIP));
  assert(kido_vk_topology_uses_prim_restart(VK_PRIMITIVE_TOPOLOGY_TRIANGLE_STRIP));
}

static void test_align_cache_window_dedup_and_bytes(void) {
  const uint64_t buf_len = 256u * 1024u;
  uint8_t *src = (uint8_t *)malloc(buf_len);
  uint8_t *stg = (uint8_t *)calloc(1u, 1024u * 1024u);
  assert(src && stg);
  for (uint64_t i = 0; i < buf_len; i++) {
    src[i] = (uint8_t)((i * 31u + 7u) & 0xFFu);
  }

  kido_vk_align_cache_t cache;
  kido_vk_align_cache_reset(&cache);
  uint64_t cursor = 64u;
  const uint64_t cap = 1024u * 1024u;

  /* First offset at mod64 == 16 allocates one 128 KiB window starting at byte 16. */
  kido_vk_align_result_t r1;
  assert(kido_vk_align_cache_resolve(&cache, 0xFu, buf_len, 272u, 64u, 64u, &cursor, cap, &r1));
  assert(r1.need_copy);
  assert(r1.copy_src_off == 16u);
  assert(r1.copy_len == KIDO_VK_ALIGN_WIN_MAX);
  assert((r1.stage_off % 64u) == 0u);
  assert(r1.stage_off == r1.copy_dst_off + 256u);
  memcpy(stg + r1.copy_dst_off, src + r1.copy_src_off, (size_t)r1.copy_len);
  assert(memcmp(stg + r1.stage_off, src + 272u, 4096u) == 0);

  /* Subsequent offsets in [16, 65536 + 16) with mod64 == 16 hit the same cached window. */
  uint64_t cursor_after_r1 = cursor;
  kido_vk_align_result_t r2;
  assert(kido_vk_align_cache_resolve(&cache, 0xFu, buf_len, 3088u, 64u, 64u, &cursor, cap, &r2));
  assert(!r2.need_copy);
  assert(cursor == cursor_after_r1);
  assert((r2.stage_off % 64u) == 0u);
  assert(memcmp(stg + r2.stage_off, src + 3088u, 4096u) == 0);

  /* Offset near 64 KiB boundary still has >= 64 KiB valid overlap. */
  kido_vk_align_result_t r3;
  assert(kido_vk_align_cache_resolve(&cache, 0xFu, buf_len, 65488u, 64u, 64u, &cursor, cap, &r3));
  assert(!r3.need_copy);
  assert((r3.stage_off % 64u) == 0u);
  assert(r3.range >= KIDO_VK_ALIGN_WIN_OVERLAP);
  assert(memcmp(stg + r3.stage_off, src + 65488u, 8192u) == 0);

  /* Distinct remainder mod64 == 48 allocates a second window cleanly. */
  kido_vk_align_result_t r4;
  assert(kido_vk_align_cache_resolve(&cache, 0xFu, buf_len, 816u, 64u, 64u, &cursor, cap, &r4));
  assert(r4.need_copy);
  assert(r4.copy_src_off == 48u);
  assert((r4.stage_off % 64u) == 0u);
  memcpy(stg + r4.copy_dst_off, src + r4.copy_src_off, (size_t)r4.copy_len);
  assert(memcmp(stg + r4.stage_off, src + 816u, 4096u) == 0);

  /* Handle invalidation drops only that handle. */
  kido_vk_align_result_t r5;
  assert(kido_vk_align_cache_resolve(&cache, 0x10u, 4096u, 32u, 64u, 64u, &cursor, cap, &r5));
  assert(r5.need_copy && r5.copy_src_off == 32u && r5.copy_len == 4096u - 32u);
  assert(cache.count == 3u);
  kido_vk_align_cache_invalidate_handle(&cache, 0xFu);
  assert(cache.count == 1u && cache.entries[0].buf_handle == 0x10u);

  /* Reject aligned offsets, OOB offsets, and staging overflow. */
  assert(!kido_vk_align_cache_resolve(&cache, 0xFu, buf_len, 64u, 64u, 64u, &cursor, cap, &r1));
  assert(!kido_vk_align_cache_resolve(&cache, 0xFu, buf_len, buf_len, 64u, 64u, &cursor, cap, &r1));
  uint64_t tight_cursor = cap - 64u;
  assert(!kido_vk_align_cache_resolve(&cache, 0x20u, buf_len, 16u, 64u, 64u, &tight_cursor, cap, &r1));

  free(src);
  free(stg);
}

int main(void) {
  test_ptr_pc_subalign_predicate();
  test_prim_restart_topology();
  test_align_cache_window_dedup_and_bytes();
  printf("vk_gfx_align_test: PASS\n");
  return 0;
}
